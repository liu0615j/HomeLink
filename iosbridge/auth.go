package iosbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"homelink/internal/auth"
)

// 谷歌登录门禁：主 App 经 ASWebAuthenticationSession + PKCE 登录，
// 会话文件放 App Group 共享目录；PacketTunnel 扩展只读同一文件
// （只读 Manager，Check 结果只留内存、不落盘、不做 OAuth），
// 周期复查发现停用/到期立即断开。

const (
	authCheckPeriod  = 2 * time.Minute
	authCheckTimeout = 20 * time.Second
	oauthPendingTTL  = 15 * time.Minute // 与 engine 一致，给输密码/两步验证留足时间
	// iOS OAuth 回跳：reversed client ID scheme（Info.plist 同步登记）。
	iosRedirectURI = "com.googleusercontent.apps.386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si:/oauth2redirect"
)

type pendingOAuth struct {
	state, nonce, verifier, redirectURI string
	expiresAt                           time.Time
}

// authConfigOverride 测试接缝：注入测试公钥/后台地址。生产为 nil。
var authConfigOverride *auth.Config

func (c *core) initAuthLocked() {
	cfg := auth.DefaultConfig(auth.PlatformIOS)
	if authConfigOverride != nil {
		cfg = *authConfigOverride
	}
	if c.authReadOnly {
		c.authMgr = auth.NewReadOnlyManager(c.dir, cfg)
	} else {
		c.authMgr = auth.NewManager(c.dir, cfg)
	}
	_ = c.authMgr.Load()
}

func (c *core) authManager() *auth.Manager {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authMgr
}

func (c *core) authState() auth.State {
	m := c.authManager()
	if m == nil {
		return auth.State{Status: auth.StatusLoggedOut, Reason: "还没登录谷歌账号，请先登录"}
	}
	return m.State()
}

// authError 未登录/待同意/被停用/到期时返回中文原因，已同意返回 nil。
func (c *core) authError() error {
	m := c.authManager()
	if m == nil {
		return errors.New("还没登录谷歌账号，请先登录")
	}
	return m.Allowed()
}

func (c *core) authPhase() string {
	switch c.authState().Status {
	case auth.StatusPending:
		return "等待同意"
	case auth.StatusDisabled:
		return "账号已停用"
	case auth.StatusSubscriptionExpired:
		return "订阅已到期"
	case auth.StatusUnconfigured:
		return "登录未配置"
	default:
		return "未登录"
	}
}

// AuthStatusJSON 返回登录状态 JSON（auth.State）。
func AuthStatusJSON() string {
	data, _ := json.Marshal(g.authState())
	return string(data)
}

// IsAllowed 是否已登录且被同意（可以连接）。
func IsAllowed() bool { return g.authError() == nil }

// BeginGoogleLogin 生成谷歌授权 URL（PKCE/state/nonce 在 Go 侧保存），
// 返回 JSON：{"ok":true,"authUrl":...,"redirectURI":...} 或 {"ok":false,"error":...}。
// Swift 用 ASWebAuthenticationSession 打开，回调 URL 交 CompleteGoogleLogin。
func BeginGoogleLogin() string {
	fail := func(err error) string {
		data, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return string(data)
	}
	m := g.authManager()
	if m == nil {
		return fail(errors.New("登录服务未就绪"))
	}
	if err := m.LoginError(); err != nil {
		return fail(err)
	}
	verifier, _, err := auth.NewPKCE()
	if err != nil {
		return fail(errors.New("生成登录参数失败，请重试"))
	}
	state, err := auth.NewOAuthState()
	if err != nil {
		return fail(errors.New("生成登录参数失败，请重试"))
	}
	nonce, err := auth.NewOAuthState()
	if err != nil {
		return fail(errors.New("生成登录参数失败，请重试"))
	}
	authURL, err := m.AuthorizationURL(iosRedirectURI, state, nonce, verifier)
	if err != nil {
		return fail(err)
	}
	g.mu.Lock()
	g.authPending = &pendingOAuth{
		state: state, nonce: nonce, verifier: verifier,
		redirectURI: iosRedirectURI, expiresAt: time.Now().Add(oauthPendingTTL),
	}
	g.mu.Unlock()
	data, _ := json.Marshal(map[string]any{
		"ok": true, "authUrl": authURL, "redirectURI": iosRedirectURI,
	})
	return string(data)
}

// CompleteGoogleLogin 处理 ASWebAuthenticationSession 回调 URL：
// 校验 state 后换 token 并交后台判定。返回空串 = 完成（状态看
// AuthStatusJSON，pending 也是完成），非空 = 中文错误。code 不进日志。
func CompleteGoogleLogin(callbackURL string) string {
	u, err := url.Parse(strings.TrimSpace(callbackURL))
	if err != nil {
		return "登录回跳地址不对，请重新点谷歌登录"
	}
	q := u.Query()
	g.mu.Lock()
	p := g.authPending
	g.authPending = nil
	g.mu.Unlock()
	if p == nil || time.Now().After(p.expiresAt) {
		return "登录已过期，请重新点谷歌登录"
	}
	if q.Get("state") == "" || q.Get("state") != p.state {
		return "登录回跳校验失败，请重新点谷歌登录"
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		return "谷歌登录没有完成，请重新点谷歌登录"
	}
	m := g.authManager()
	if m == nil {
		return "登录服务未就绪"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := m.LoginWithCode(ctx, q.Get("code"), p.redirectURI, p.verifier, p.nonce)
	if err != nil {
		return err.Error()
	}
	g.logf("谷歌登录完成：%s（状态 %s）", st.Email, st.Status)
	g.enforceAuth()
	return ""
}

// CheckAuth 立即向后台复查一次（阻塞网络，Swift 放后台队列），
// 返回最新状态 JSON；被停用/到期会断开现有连接。
func CheckAuth() string {
	m := g.authManager()
	if m != nil {
		// 扩展只读：先重读共享文件（主 App 可能刚登录/退出），再复查。
		_ = m.Load()
		ctx, cancel := context.WithTimeout(context.Background(), authCheckTimeout)
		_, _ = m.Check(ctx)
		cancel()
		g.enforceAuth()
	}
	return AuthStatusJSON()
}

// LogoutAuth 退出谷歌登录（主 App 调用）：先断连接，再清会话文件。
func LogoutAuth() string {
	StopConnection()
	m := g.authManager()
	if m == nil {
		return ""
	}
	if err := m.Logout(); err != nil {
		return err.Error()
	}
	return ""
}

// enforceAuth 若当前不放行但连接开着或正在连，立即全断。
func (c *core) enforceAuth() {
	err := c.authError()
	if err == nil {
		return
	}
	c.stopLanShareServer()
	c.mu.Lock()
	connected := c.warpOn || c.homeOn || c.starting
	c.mu.Unlock()
	if !connected {
		return
	}
	c.logf("登录状态失效（%s），断开现有连接", err.Error())
	StopConnection()
	c.mu.Lock()
	c.lastError = err.Error()
	c.phase = "已断开"
	c.mu.Unlock()
}

// authLoop 周期复查：启动先查一次，之后每 2 分钟一次。
// 主 App 可写会话文件；扩展只读文件 + 内存判定，不做 OAuth。
func (c *core) authLoop() {
	check := func() {
		m := c.authManager()
		if m == nil {
			return
		}
		_ = m.Load() // 读主 App 最新登录/退出状态
		if !m.State().LoggedIn {
			c.enforceAuth()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), authCheckTimeout)
		_, _ = m.Check(ctx)
		cancel()
		c.enforceAuth()
	}
	check()
	ticker := time.NewTicker(authCheckPeriod)
	defer ticker.Stop()
	for range ticker.C {
		check()
	}
}
