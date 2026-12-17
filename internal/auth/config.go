// Package auth 实现 HomeLink 的谷歌账号登录门禁：
// 谷歌 OAuth（PKCE）拿到 ID token 后交给后台判定账号状态
// （待同意 / 已同意 / 已停用 / 订阅过期），后台同意时签发
// 7 天有效的 Ed25519 断言，本机验签后放行；后台不可达时
// 凭未过期断言离线放行，断言也过期则阻止连接但不误报停用。
//
// 本包不记录任何日志，错误信息不包含 token / secret。
package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// 平台标识（与后台 /v1/session 的 platform 字段一致）。
const (
	PlatformWindows = "windows"
	PlatformAndroid = "android"
	PlatformIOS     = "ios"
)

// 登录状态（State.Status）。
const (
	StatusLoggedOut           = "logged_out"
	StatusPending             = "pending"
	StatusApproved            = "approved"
	StatusDisabled            = "disabled"
	StatusSubscriptionExpired = "subscription_expired"
	StatusExpiredOffline      = "expired_offline"
	StatusUnconfigured        = "unconfigured"
)

// 默认配置。Windows 的 client secret 未取用，只留环境变量配置位
// HL_GOOGLE_CLIENT_SECRET，不写任何假值。安卓与 iOS 共用同一个
// iOS 类型客户端 ID（见 DefaultConfig 里安卓分支的说明）。
const (
	DefaultBackendURL         = "https://homelink-api-0615.pages.dev"
	WindowsClientID           = "386396342342-mus2sd1ji41jfpmg6b8gqql3qof67jje.apps.googleusercontent.com"
	IOSClientID               = "386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si.apps.googleusercontent.com"
	AssertionPublicKeyBase64  = "vcJPx9E/4Fc0NyMJwl04CqSnkvyUmjgPFa1BcD8aVLg="
	DefaultAuthorizationURL   = "https://accounts.google.com/o/oauth2/v2/auth"
	DefaultTokenEndpoint      = "https://oauth2.googleapis.com/token"
	DefaultJWKSURL            = "https://www.googleapis.com/oauth2/v3/certs"
	sessionPath               = "/v1/session"
	assertionIssuer           = "homelink-backend"
	assertionMaxLifetime      = 7 * 24 * time.Hour
	clockSkew                 = 60 * time.Second
	defaultHTTPTimeout        = 15 * time.Second
	jwksCacheTTL              = time.Hour
	maxResponseBody           = 1 << 20
	sessionFileName           = "auth-session.json"
	envBackendURL             = "HL_BACKEND_URL"
	envGoogleClientID         = "HL_GOOGLE_CLIENT_ID"
	envGoogleClientSecret     = "HL_GOOGLE_CLIENT_SECRET"
	reasonNotLoggedIn         = "还没登录谷歌账号，请先登录"
	reasonPending             = "账号等待发布者同意，同意后才能连接"
	reasonDisabled            = "账号已被停用，不能连接，请联系发布者"
	reasonSubscriptionExpired = "订阅已到期，不能连接，请联系发布者续期"
	reasonExpiredOffline      = "登录状态已过期，请联网后重新检查或重新登录"
	reasonOfflineGrace        = "网络不可达，暂时按上次登录状态放行"
	reasonInvalidAssertion    = "登录状态校验失败，请重新登录"
	reasonLoginExpired        = "谷歌登录已失效，请重新登录"
	reasonUnreachable         = "网络不可达，无法联系后台，请联网后重试"
)

// ErrNotLoggedIn 表示本机还没有登录会话。
var ErrNotLoggedIn = errors.New(reasonNotLoggedIn)

// ErrUnreachable 表示登录网络请求联系不上（换令牌/验签/后台），
// 实际返回的是带阶段的 unreachableError，errors.Is 可判。
// 错误信息不包含 token / secret。
var ErrUnreachable = errors.New(reasonUnreachable)

// Config 是登录门禁配置。零值字段由 NewManager 补默认值；
// 一般用 DefaultConfig(platform) 构造。
type Config struct {
	Platform           string // windows / android / ios
	BackendURL         string // 后台基地址，如 https://homelink-api-0615.pages.dev
	GoogleClientID     string
	GoogleClientSecret string // 仅 Windows 桌面 OAuth 需要；来自 env，不写死
	// AssertionPublicKey 是后台 Ed25519 断言公钥；nil 用内置公钥。
	// 可注入以便测试。
	AssertionPublicKey ed25519.PublicKey
	// HTTPClient 可注入以便测试；nil 用带超时的默认客户端。
	HTTPClient *http.Client
	// 以下端点可注入以便测试；空用谷歌默认地址。
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURL               string
	// Now 可注入以便测试；nil 用 time.Now。
	Now func() time.Time
}

// DefaultConfig 按平台返回默认配置，并应用环境变量覆盖：
// HL_BACKEND_URL、HL_GOOGLE_CLIENT_ID、HL_GOOGLE_CLIENT_SECRET。
func DefaultConfig(platform string) Config {
	cfg := Config{
		Platform:              NormalizePlatform(platform),
		BackendURL:            DefaultBackendURL,
		AuthorizationEndpoint: DefaultAuthorizationURL,
		TokenEndpoint:         DefaultTokenEndpoint,
		JWKSURL:               DefaultJWKSURL,
	}
	switch cfg.Platform {
	case PlatformWindows:
		cfg.GoogleClientID = WindowsClientID
	case PlatformIOS:
		cfg.GoogleClientID = IOSClientID
	case PlatformAndroid:
		// 安卓不用 Android 类型 OAuth 客户端：真机实测（1.0.11）
		// Google 对 Android 类型客户端 + 系统浏览器 + 自定义
		// scheme 回跳直接返回 400 invalid_request。改用已有的
		// iOS 类型客户端 + reversed client ID scheme 回跳
		// （与 iosbridge 一致），后台 aud 白名单已包含该 ID。
		cfg.GoogleClientID = IOSClientID
	}
	if cfg.Platform == PlatformWindows {
		cfg.GoogleClientSecret = WindowsClientSecret // 构建时注入；为空表示尚未取用
	}
	if v := strings.TrimSpace(os.Getenv(envBackendURL)); v != "" {
		cfg.BackendURL = v
	}
	if v := strings.TrimSpace(os.Getenv(envGoogleClientID)); v != "" {
		cfg.GoogleClientID = v
	}
	if v := os.Getenv(envGoogleClientSecret); v != "" {
		cfg.GoogleClientSecret = v
	}
	return cfg
}

// NormalizePlatform 归一化平台名；未知平台原样返回（小写去空白），
// 由 ConfigError 报错。
func NormalizePlatform(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "windows", "win":
		return PlatformWindows
	case "android":
		return PlatformAndroid
	case "ios", "iphone", "ipad":
		return PlatformIOS
	default:
		return strings.ToLower(strings.TrimSpace(platform))
	}
}

// normalized 补齐默认值并归一化，返回副本。
func (c Config) normalized() Config {
	c.Platform = NormalizePlatform(c.Platform)
	c.BackendURL = strings.TrimRight(strings.TrimSpace(c.BackendURL), "/")
	c.GoogleClientID = strings.TrimSpace(c.GoogleClientID)
	if c.AuthorizationEndpoint == "" {
		c.AuthorizationEndpoint = DefaultAuthorizationURL
	}
	if c.TokenEndpoint == "" {
		c.TokenEndpoint = DefaultTokenEndpoint
	}
	if c.JWKSURL == "" {
		c.JWKSURL = DefaultJWKSURL
	}
	if c.AssertionPublicKey == nil {
		c.AssertionPublicKey = DefaultAssertionPublicKey()
	}
	if c.HTTPClient == nil {
		c.HTTPClient = defaultHTTPClient()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// DefaultAssertionPublicKey 返回内置的后台断言公钥。
func DefaultAssertionPublicKey() ed25519.PublicKey {
	key, err := base64.StdEncoding.DecodeString(AssertionPublicKeyBase64)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(key)
}

// ConfigError 返回配置问题（中文，可直接展示）；配置可用时返回 nil。
// 注意：Windows 缺 client secret 不算未配置——已有会话的检查与
// 离线放行仍可工作，只在走 OAuth 换 token 时才明确报错。
func (c Config) ConfigError() error {
	cfg := c.normalized()
	switch cfg.Platform {
	case PlatformWindows, PlatformAndroid, PlatformIOS:
	default:
		return fmt.Errorf("不支持的平台：%s", cfg.Platform)
	}
	if cfg.BackendURL == "" {
		return errors.New("后台地址还没配置好，暂时不能登录")
	}
	u, err := url.Parse(cfg.BackendURL)
	if err != nil || u.Host == "" {
		return errors.New("后台地址配置不正确，暂时不能登录")
	}
	// ID token 要发给后台，非本机地址必须走 https，避免明文泄漏。
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return errors.New("后台地址必须使用 https，暂时不能登录")
	}
	if cfg.GoogleClientID == "" {
		if cfg.Platform == PlatformAndroid {
			return errors.New("安卓版谷歌登录还没配置好（缺少 Google 客户端 ID），暂时不能登录")
		}
		return errors.New("谷歌登录还没配置好（缺少 Google 客户端 ID），暂时不能登录")
	}
	if len(cfg.AssertionPublicKey) != ed25519.PublicKeySize {
		return errors.New("登录校验公钥配置不正确，暂时不能登录")
	}
	return nil
}

// Configured 配置是否可用（平台、后台地址、客户端 ID、公钥齐全）。
func (c Config) Configured() bool { return c.ConfigError() == nil }

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sessionURL 拼后台会话接口地址；BackendURL 已含 /v1/session 时不重复拼。
func (c Config) sessionURL() string {
	base := strings.TrimRight(strings.TrimSpace(c.BackendURL), "/")
	if strings.HasSuffix(base, sessionPath) {
		return base
	}
	return base + sessionPath
}

// Tokens 是一次谷歌 OAuth 的结果。ExpiresAt 是 access token 过期时间
// （零值表示未知，Manager 会用 ID token 的 exp 兜底）。
type Tokens struct {
	IDToken      string
	RefreshToken string
	AccessToken  string
	ExpiresAt    time.Time
}

// State 是给 engine / iosbridge / 界面用的登录状态快照。
// 时间字段为 nil 表示无（JSON 为 null），非 nil 时 JSON 为 RFC3339。
type State struct {
	LoggedIn              bool       `json:"loggedIn"`
	Allowed               bool       `json:"allowed"`
	Status                string     `json:"status"` // 见 Status* 常量
	Email                 string     `json:"email"`
	Reason                string     `json:"reason"` // 不能连接时的中文原因；离线放行时为提示
	Plan                  string     `json:"plan"`
	SubscriptionExpiresAt *time.Time `json:"subscriptionExpiresAt"`
	AssertionExpiresAt    *time.Time `json:"assertionExpiresAt"`
	LastCheckedAt         *time.Time `json:"lastCheckedAt"` // 上次成功联系后台确认状态的时间
	Offline               bool       `json:"offline"`       // 上次检查没联系上后台
}
