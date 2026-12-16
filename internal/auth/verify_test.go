package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultConfigPlatformsAndEnv(t *testing.T) {
	t.Setenv("HL_BACKEND_URL", "")
	t.Setenv("HL_GOOGLE_CLIENT_ID", "")
	t.Setenv("HL_GOOGLE_CLIENT_SECRET", "")

	win := DefaultConfig("windows")
	if win.GoogleClientID != WindowsClientID || win.BackendURL != DefaultBackendURL ||
		win.GoogleClientSecret != "" || !win.Configured() {
		t.Fatalf("Windows 默认配置不对：%+v err=%v", win, win.ConfigError())
	}
	ios := DefaultConfig("ios")
	if ios.GoogleClientID != IOSClientID || !ios.Configured() {
		t.Fatalf("iOS 默认配置不对：%+v err=%v", ios, ios.ConfigError())
	}
	android := DefaultConfig("android")
	if android.GoogleClientID != "" || android.Configured() {
		t.Fatalf("安卓应未配置：%+v", android)
	}
	if err := android.ConfigError(); err == nil ||
		!strings.Contains(err.Error(), "安卓") || !strings.Contains(err.Error(), "还没配置好") {
		t.Fatalf("安卓未配置文案不对：%v", err)
	}
	if DefaultConfig("plan9").Configured() {
		t.Fatal("未知平台不应 configured")
	}
	// 内置断言公钥可解码
	if len(DefaultAssertionPublicKey()) != ed25519.PublicKeySize {
		t.Fatal("内置断言公钥不对")
	}

	// env 覆盖
	t.Setenv("HL_BACKEND_URL", "https://example.com/")
	t.Setenv("HL_GOOGLE_CLIENT_ID", "custom-client-id")
	t.Setenv("HL_GOOGLE_CLIENT_SECRET", "env-secret")
	cfg := DefaultConfig("android")
	if cfg.BackendURL != "https://example.com/" || cfg.GoogleClientID != "custom-client-id" ||
		cfg.GoogleClientSecret != "env-secret" || !cfg.Configured() {
		t.Fatalf("env 覆盖不对：%+v err=%v", cfg, cfg.ConfigError())
	}
	// 非 https 后台（非本机）拒绝，防 ID token 明文泄漏
	bad := DefaultConfig("ios")
	bad.BackendURL = "http://example.com"
	if bad.Configured() {
		t.Fatal("http 后台不应 configured")
	}
}

func TestAndroidManagerUnconfigured(t *testing.T) {
	t.Setenv("HL_GOOGLE_CLIENT_ID", "")
	m := NewManager(t.TempDir(), DefaultConfig("android"))
	if m.Configured() {
		t.Fatal("安卓 Manager 应未配置")
	}
	st := m.State()
	if st.Status != StatusUnconfigured || st.Allowed || !strings.Contains(st.Reason, "安卓") {
		t.Fatalf("安卓状态应 unconfigured：%+v", st)
	}
	if _, err := m.AuthorizationURL("com.example:/oauth", "s", "n", "v"); err == nil {
		t.Fatal("安卓未配置时授权 URL 应报错")
	}
	if _, err := m.LoginWithTokens(context.Background(), Tokens{IDToken: "x.y.z"}, "n"); err == nil ||
		!strings.Contains(err.Error(), "安卓") {
		t.Fatalf("安卓登录应明确报错：%v", err)
	}
	if _, err := m.Check(context.Background()); err == nil {
		t.Fatal("安卓 Check 应报错")
	}
	if err := m.Allowed(); err == nil || !strings.Contains(err.Error(), "安卓") {
		t.Fatalf("安卓 Allowed 应报未配置：%v", err)
	}
}

func TestOAuthURLAndPKCE(t *testing.T) {
	verifier, challenge, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if len(verifier) < 43 || challenge != PKCEChallenge(verifier) || strings.ContainsAny(verifier, "+/=") {
		t.Fatalf("PKCE 不对：verifier=%q challenge=%q", verifier, challenge)
	}
	verifier2, _, _ := NewPKCE()
	if verifier2 == verifier {
		t.Fatal("PKCE verifier 应随机")
	}

	m := NewManager(t.TempDir(), DefaultConfig("windows"))
	raw, err := m.AuthorizationURL("http://127.0.0.1:53123/callback", "state-1", "nonce-1", verifier)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"client_id":             WindowsClientID,
		"redirect_uri":          "http://127.0.0.1:53123/callback",
		"response_type":         "code",
		"scope":                 "openid email",
		"access_type":           "offline",
		"prompt":                "consent",
		"state":                 "state-1",
		"nonce":                 "nonce-1",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Fatalf("授权 URL 参数 %s=%q，应 %q（%s）", k, q.Get(k), v, raw)
		}
	}
	if _, err := m.AuthorizationURL("", "s", "n", verifier); err == nil {
		t.Fatal("缺 redirectURI 应报错")
	}
}

func TestExchangeAndRefreshNoLeak(t *testing.T) {
	env := newTestEnv(t)
	var mu sync.Mutex
	var lastForm url.Values
	fail := false
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		lastForm = r.Form
		shouldFail := fail
		mu.Unlock()
		if shouldFail {
			// 响应里故意带敏感值，错误信息绝不能透传
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":             "invalid_grant",
				"error_description": "code=SECRET-CODE secret=SECRET-VALUE token=SECRET-TOKEN",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token":      env.idToken(t, nil),
			"refresh_token": "refresh-new",
			"access_token":  "access-new",
			"expires_in":    3600,
		})
	}))
	defer tokenServer.Close()

	cfg := Config{
		Platform:           PlatformWindows,
		BackendURL:         DefaultBackendURL,
		GoogleClientID:     WindowsClientID,
		GoogleClientSecret: "SECRET-VALUE",
		TokenEndpoint:      tokenServer.URL,
		Now:                func() time.Time { return env.now },
	}
	m := NewManager(t.TempDir(), cfg)
	verifier, _, _ := NewPKCE()
	tokens, err := m.ExchangeCode(context.Background(), "SECRET-CODE", "http://127.0.0.1/cb", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if tokens.RefreshToken != "refresh-new" || tokens.AccessToken != "access-new" ||
		!tokens.ExpiresAt.Equal(env.now.Add(time.Hour)) {
		t.Fatalf("ExchangeCode 结果不对：%+v", tokens)
	}
	mu.Lock()
	form := lastForm
	mu.Unlock()
	if form.Get("grant_type") != "authorization_code" || form.Get("code_verifier") != verifier ||
		form.Get("client_secret") != "SECRET-VALUE" || form.Get("client_id") != WindowsClientID {
		t.Fatalf("ExchangeCode 表单不对：%v", form)
	}

	// 失败时错误不含 code/secret/token
	mu.Lock()
	fail = true
	mu.Unlock()
	_, err = m.ExchangeCode(context.Background(), "SECRET-CODE", "http://127.0.0.1/cb", verifier)
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("应报 invalid_grant：%v", err)
	}
	for _, leak := range []string{"SECRET-CODE", "SECRET-VALUE", "SECRET-TOKEN"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("错误泄漏 %s：%v", leak, err)
		}
	}
	_, err = m.RefreshTokens(context.Background(), "SECRET-TOKEN")
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("Refresh 错误不应泄漏：%v", err)
	}

	// Windows 缺 secret 明确报错（不写假值）
	cfg.GoogleClientSecret = ""
	m2 := NewManager(t.TempDir(), cfg)
	if _, err := m2.ExchangeCode(context.Background(), "code", "http://127.0.0.1/cb", verifier); err == nil ||
		!strings.Contains(err.Error(), "缺少客户端密钥") {
		t.Fatalf("Windows 缺 secret 应明确报错：%v", err)
	}
	// iOS 无 secret 可换（PKCE）
	cfg.Platform = PlatformIOS
	cfg.GoogleClientID = IOSClientID
	mu.Lock()
	fail = false
	mu.Unlock()
	m3 := NewManager(t.TempDir(), cfg)
	if _, err := m3.ExchangeCode(context.Background(), "code", "com.example:/oauth", verifier); err != nil {
		t.Fatalf("iOS 无 secret 应可 Exchange：%v", err)
	}
	mu.Lock()
	form = lastForm
	mu.Unlock()
	if form.Get("client_secret") != "" {
		t.Fatal("iOS 不应发送 client_secret")
	}
}

func TestGoogleVerifierAcceptAndReject(t *testing.T) {
	env := newTestEnv(t)
	verifier := NewGoogleVerifier(env.config(DefaultBackendURL))
	ctx := context.Background()

	claims, err := verifier.Verify(ctx, env.idToken(t, nil), "nonce-1")
	if err != nil || claims.Sub != "user-1" || claims.Email != "a@example.com" || !claims.EmailVerified {
		t.Fatalf("有效 token 应通过：%v %+v", err, claims)
	}
	// aud 数组形式、email_verified 字符串形式也接受
	if _, err := verifier.Verify(ctx, env.idToken(t, map[string]any{
		"aud": []string{IOSClientID}, "email_verified": "true",
	}), "nonce-1"); err != nil {
		t.Fatalf("aud 数组应通过：%v", err)
	}
	// 不传 nonce 时不校验（refresh 场景）
	if _, err := verifier.Verify(ctx, env.idToken(t, map[string]any{"nonce": nil}), ""); err != nil {
		t.Fatalf("无 nonce 校验应通过：%v", err)
	}

	rejects := map[string]map[string]any{
		"wrong aud":        {"aud": "other-client"},
		"wrong iss":        {"iss": "https://evil.example.com"},
		"expired":          {"exp": env.now.Add(-time.Hour).Unix(), "iat": env.now.Add(-2 * time.Hour).Unix()},
		"iat future":       {"iat": env.now.Add(time.Hour).Unix()},
		"nonce mismatch":   {"nonce": "other-nonce"},
		"email unverified": {"email_verified": false},
		"missing sub":      {"sub": nil},
		"missing email":    {"email": nil},
		"missing exp":      {"exp": nil},
		"azp mismatch":     {"azp": "other-client"},
	}
	for name, overrides := range rejects {
		if _, err := verifier.Verify(ctx, env.idToken(t, overrides), "nonce-1"); err == nil {
			t.Fatalf("%s 应被拒绝", name)
		}
	}
	// 篡改 payload
	parts := strings.Split(env.idToken(t, nil), ".")
	tampered := parts[0] + "." + flipFirst(parts[1]) + "." + parts[2]
	if _, err := verifier.Verify(ctx, tampered, "nonce-1"); err == nil {
		t.Fatal("篡改 payload 应被拒绝")
	}
	// 篡改签名
	tampered = parts[0] + "." + parts[1] + "." + flipFirst(parts[2])
	if _, err := verifier.Verify(ctx, tampered, "nonce-1"); err == nil {
		t.Fatal("篡改签名应被拒绝")
	}
	// alg 混淆：none / HS256
	for _, alg := range []string{"none", "HS256"} {
		header := b64JSON(t, map[string]any{"alg": alg, "typ": "JWT", "kid": env.kid})
		token := header + "." + parts[1] + "." + parts[2]
		if _, err := verifier.Verify(ctx, token, "nonce-1"); err == nil {
			t.Fatalf("alg=%s 应被拒绝", alg)
		}
	}
	// 格式垃圾
	for _, token := range []string{"", "a.b", "a.b.c.d", "!!!.@@@.###"} {
		if _, err := verifier.Verify(ctx, token, "nonce-1"); err == nil {
			t.Fatalf("垃圾 token %q 应被拒绝", token)
		}
	}
}

func TestGoogleVerifierJWKSCacheAndKidRotation(t *testing.T) {
	env := newTestEnv(t)
	var mu sync.Mutex
	fetches := 0
	kid := env.kid
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		currentKid := kid
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(jwksDoc(currentKid, &env.rsaPriv.PublicKey))
	}))
	defer jwks.Close()
	cfg := env.config(DefaultBackendURL)
	cfg.JWKSURL = jwks.URL
	verifier := NewGoogleVerifier(cfg)
	ctx := context.Background()

	if _, err := verifier.Verify(ctx, env.idToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(ctx, env.idToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if fetches != 1 {
		t.Fatalf("JWKS 应缓存只拉一次，实际 %d", fetches)
	}
	// 密钥轮换：新 kid 出现时强制刷新
	kid = "test-kid-2"
	mu.Unlock()
	env2 := *env
	env2.kid = "test-kid-2"
	if _, err := verifier.Verify(ctx, env2.idToken(t, nil), "nonce-1"); err != nil {
		t.Fatalf("kid 轮换后应刷新并通过：%v", err)
	}
	mu.Lock()
	if fetches != 2 {
		t.Fatalf("未知 kid 应触发刷新，实际拉取 %d 次", fetches)
	}
	mu.Unlock()
	// JWKS 里没有的 kid 拒绝
	env3 := *env
	env3.kid = "unknown-kid"
	if _, err := verifier.Verify(ctx, env3.idToken(t, nil), "nonce-1"); err == nil {
		t.Fatal("未知 kid 应被拒绝")
	}
}

func TestAssertionVerifyAcceptAndReject(t *testing.T) {
	env := newTestEnv(t)
	claims, err := VerifyAssertion(env.assertion(t, nil), env.edPub, env.now)
	if err != nil || claims.Sub != "user-1" || claims.Plan != "pro" ||
		!claims.ExpiresAt.Equal(env.now.Add(7*24*time.Hour)) {
		t.Fatalf("有效断言应通过：%v %+v", err, claims)
	}
	// subscription_expires_at 为 RFC3339 字符串、null 也接受
	if _, err := VerifyAssertion(env.assertion(t, map[string]any{
		"subscription_expires_at": env.now.Add(24 * time.Hour).Format(time.RFC3339),
	}), env.edPub, env.now); err != nil {
		t.Fatalf("RFC3339 订阅时间应通过：%v", err)
	}
	if _, err := VerifyAssertion(env.assertion(t, map[string]any{
		"subscription_expires_at": nil,
	}), env.edPub, env.now); err != nil {
		t.Fatalf("无订阅时间应通过：%v", err)
	}

	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = otherPub
	rejects := map[string]string{
		"wrong key": env.assertionWith(t, otherPriv,
			map[string]any{"alg": "EdDSA", "typ": "HLSESSION"}, nil),
		"alg wrong": env.assertionWith(t, env.edPriv,
			map[string]any{"alg": "none", "typ": "HLSESSION"}, nil),
		"typ wrong": env.assertionWith(t, env.edPriv,
			map[string]any{"alg": "EdDSA", "typ": "JWT"}, nil),
		"iss wrong":      env.assertion(t, map[string]any{"iss": "evil"}),
		"status pending": env.assertion(t, map[string]any{"status": "pending"}),
		"missing sub":    env.assertion(t, map[string]any{"sub": nil}),
		"missing email":  env.assertion(t, map[string]any{"email": nil}),
		"expired":        env.assertion(t, map[string]any{"iat": env.now.Add(-8 * 24 * time.Hour).Unix(), "exp": env.now.Add(-time.Hour).Unix()}),
		"iat future":     env.assertion(t, map[string]any{"iat": env.now.Add(time.Hour).Unix(), "exp": env.now.Add(time.Hour + 7*24*time.Hour).Unix()}),
		"lifetime too long": env.assertion(t, map[string]any{
			"exp": env.now.Add(30 * 24 * time.Hour).Unix(),
		}),
		"subscription expired": env.assertion(t, map[string]any{
			"subscription_expires_at": env.now.Add(-time.Hour).Unix(),
		}),
	}
	for name, assertion := range rejects {
		if _, err := VerifyAssertion(assertion, env.edPub, env.now); err == nil {
			t.Fatalf("%s 应被拒绝", name)
		}
	}
	// 篡改 payload / 签名
	parts := strings.Split(env.assertion(t, nil), ".")
	if _, err := VerifyAssertion(parts[0]+"."+flipFirst(parts[1])+"."+parts[2], env.edPub, env.now); err == nil {
		t.Fatal("篡改 payload 应被拒绝")
	}
	if _, err := VerifyAssertion(parts[0]+"."+parts[1]+"."+flipFirst(parts[2]), env.edPub, env.now); err == nil {
		t.Fatal("篡改签名应被拒绝")
	}
	for _, s := range []string{"", "a.b", "a.b.c.d"} {
		if _, err := VerifyAssertion(s, env.edPub, env.now); err == nil {
			t.Fatalf("垃圾断言 %q 应被拒绝", s)
		}
	}
	// 订阅过期错误文案可区分
	_, err = VerifyAssertion(rejects["subscription expired"], env.edPub, env.now)
	if err == nil || !strings.Contains(err.Error(), "订阅") {
		t.Fatalf("订阅过期应有订阅文案：%v", err)
	}
	// 公钥注入错误长度拒绝
	if _, err := VerifyAssertion(env.assertion(t, nil), ed25519.PublicKey{1, 2, 3}, env.now); err == nil {
		t.Fatal("坏公钥应被拒绝")
	}
	_ = base64.RawURLEncoding
}

func flipFirst(s string) string {
	if s == "" {
		return s
	}
	repl := byte('A')
	if s[0] == 'A' {
		repl = 'B'
	}
	return string(repl) + s[1:]
}
