package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type testEnv struct {
	now     time.Time
	rsaPriv *rsa.PrivateKey
	kid     string
	edPub   ed25519.PublicKey
	edPriv  ed25519.PrivateKey
	jwks    *httptest.Server
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{
		now:     time.Unix(1_800_000_000, 0).UTC(),
		rsaPriv: rsaPriv,
		kid:     "test-kid-1",
		edPub:   edPub,
		edPriv:  edPriv,
	}
	env.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwksDoc(env.kid, &rsaPriv.PublicKey))
	}))
	t.Cleanup(env.jwks.Close)
	return env
}

func jwksDoc(kid string, pub *rsa.PublicKey) map[string]any {
	e := big.NewInt(int64(pub.E)).Bytes()
	return map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}}}
}

func b64JSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

// idToken 生成谷歌式 ID token，overrides 覆盖默认 claims。
func (e *testEnv) idToken(t *testing.T, overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iss":            "https://accounts.google.com",
		"sub":            "user-1",
		"aud":            IOSClientID,
		"email":          "a@example.com",
		"email_verified": true,
		"nonce":          "nonce-1",
		"iat":            e.now.Add(-time.Minute).Unix(),
		"exp":            e.now.Add(time.Hour).Unix(),
	}
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	header := b64JSON(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": e.kid})
	payload := b64JSON(t, claims)
	digest := sha256.Sum256([]byte(header + "." + payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, e.rsaPriv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// assertion 生成后台式断言，overrides 覆盖默认 payload。
func (e *testEnv) assertion(t *testing.T, overrides map[string]any) string {
	t.Helper()
	return e.assertionWith(t, e.edPriv, map[string]any{"alg": "EdDSA", "typ": "HLSESSION"}, overrides)
}

func (e *testEnv) assertionWith(t *testing.T, priv ed25519.PrivateKey, header, overrides map[string]any) string {
	t.Helper()
	payload := map[string]any{
		"iss":                     "homelink-backend",
		"sub":                     "user-1",
		"email":                   "a@example.com",
		"status":                  "approved",
		"plan":                    "pro",
		"subscription_expires_at": e.now.Add(30 * 24 * time.Hour).Unix(),
		"iat":                     e.now.Unix(),
		"exp":                     e.now.Add(7 * 24 * time.Hour).Unix(),
	}
	for k, v := range overrides {
		if v == nil {
			delete(payload, k)
		} else {
			payload[k] = v
		}
	}
	h := b64JSON(t, header)
	p := b64JSON(t, payload)
	sig := ed25519.Sign(priv, []byte(h+"."+p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// backendStub 可切换模式的后台桩，记录收到的 id_token。
type backendStub struct {
	env    *testEnv
	mu     sync.Mutex
	mode   string // pending/approved/disabled/subscription_expired/invalid/down/bad_assertion/other_sub
	tokens []string
	server *httptest.Server
}

func newBackendStub(t *testing.T, env *testEnv, mode string) *backendStub {
	t.Helper()
	stub := &backendStub{env: env, mode: mode}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/session" {
			http.NotFound(w, r)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		stub.mu.Lock()
		mode := stub.mode
		stub.tokens = append(stub.tokens, req["id_token"])
		stub.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		subExp := env.now.Add(30 * 24 * time.Hour).Unix()
		switch mode {
		case "down":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		case "invalid":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"status":"invalid"}`))
		case "pending":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "pending", "email": "a@example.com", "plan": nil,
				"subscription_expires_at": nil,
			})
		case "disabled", "subscription_expired":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": mode, "email": "a@example.com", "plan": "pro",
				"subscription_expires_at": subExp,
			})
		case "bad_assertion", "other_sub":
			assertion := env.assertion(t, nil) + "x"
			if mode == "other_sub" {
				assertion = env.assertion(t, map[string]any{"sub": "someone-else", "email": "b@example.com"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "approved", "email": "a@example.com", "plan": "pro",
				"subscription_expires_at": subExp, "assertion": assertion,
				"assertion_expires_at": env.now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
			})
		default: // approved
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "approved", "email": "a@example.com", "plan": "pro",
				"subscription_expires_at": subExp,
				"assertion":               env.assertion(t, nil),
				"assertion_expires_at":    env.now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
			})
		}
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *backendStub) setMode(mode string) {
	s.mu.Lock()
	s.mode = mode
	s.mu.Unlock()
}

func (s *backendStub) lastToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tokens) == 0 {
		return ""
	}
	return s.tokens[len(s.tokens)-1]
}

func (e *testEnv) config(backendURL string) Config {
	return Config{
		Platform:           PlatformIOS,
		BackendURL:         backendURL,
		GoogleClientID:     IOSClientID,
		AssertionPublicKey: e.edPub,
		JWKSURL:            e.jwks.URL,
		Now:                func() time.Time { return e.now },
	}
}

func (e *testEnv) login(t *testing.T, m *Manager, tokens Tokens) State {
	t.Helper()
	st, err := m.LoginWithTokens(context.Background(), tokens, "nonce-1")
	if err != nil {
		t.Fatalf("登录应成功：%v（state=%+v）", err, st)
	}
	return st
}

func TestLoginApprovedPersistsAndReloads(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	dir := t.TempDir()
	cfg := env.config(backend.server.URL)
	cfg.GoogleClientSecret = "test-secret-value"
	m := NewManager(dir, cfg)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	if st := m.State(); st.Status != StatusLoggedOut || st.Allowed {
		t.Fatalf("初始应 logged_out：%+v", st)
	}
	idToken := env.idToken(t, nil)
	st := env.login(t, m, Tokens{IDToken: idToken, RefreshToken: "refresh-1", AccessToken: "access-1"})
	if !st.LoggedIn || !st.Allowed || st.Status != StatusApproved || st.Email != "a@example.com" || st.Plan != "pro" {
		t.Fatalf("approved 状态不对：%+v", st)
	}
	if st.AssertionExpiresAt == nil || st.SubscriptionExpiresAt == nil || st.LastCheckedAt == nil {
		t.Fatalf("时间字段应齐全：%+v", st)
	}
	if err := m.Allowed(); err != nil {
		t.Fatalf("应放行：%v", err)
	}
	// JSON 字段名核对
	data, _ := json.Marshal(st)
	for _, key := range []string{`"loggedIn"`, `"allowed"`, `"status"`, `"email"`, `"reason"`,
		`"plan"`, `"subscriptionExpiresAt"`, `"assertionExpiresAt"`, `"lastCheckedAt"`, `"offline"`} {
		if !strings.Contains(string(data), key) {
			t.Fatalf("State JSON 缺字段 %s：%s", key, data)
		}
	}
	// 文件权限 0600
	info, err := os.Stat(filepath.Join(dir, sessionFileName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("会话文件权限应 0600，实际 %o", info.Mode().Perm())
	}
	// Secrets 供脱敏：含 secret 与各 token
	secrets := strings.Join(m.Secrets(), " ")
	for _, want := range []string{"test-secret-value", idToken, "refresh-1", "access-1"} {
		if !strings.Contains(secrets, want) {
			t.Fatalf("Secrets 应包含 %q", want)
		}
	}
	// 重新 Load 后仍放行（断言离线验签）
	m2 := NewManager(dir, cfg)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if err := m2.Allowed(); err != nil {
		t.Fatalf("重载后应放行：%v（%+v）", err, m2.State())
	}
	// Logout 清除
	if err := m2.Logout(); err != nil {
		t.Fatal(err)
	}
	if st := m2.State(); st.Status != StatusLoggedOut || st.Allowed {
		t.Fatalf("退出后应 logged_out：%+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, sessionFileName)); !os.IsNotExist(err) {
		t.Fatalf("退出后会话文件应删除，err=%v", err)
	}
}

func TestPendingThenApprovedAndDisabled(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "pending")
	m := NewManager(t.TempDir(), env.config(backend.server.URL))
	st := env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})
	if st.Status != StatusPending || st.Allowed || !st.LoggedIn {
		t.Fatalf("应 pending 不放行：%+v", st)
	}
	if err := m.Allowed(); err == nil || !strings.Contains(err.Error(), "等待发布者同意") {
		t.Fatalf("pending 原因不对：%v", err)
	}
	// 管理员同意后 Check 放行
	backend.setMode("approved")
	st, err := m.Check(context.Background())
	if err != nil || !st.Allowed || st.Status != StatusApproved {
		t.Fatalf("同意后应放行：%v %+v", err, st)
	}
	// 被停用后立即不放行、清断言
	backend.setMode("disabled")
	st, err = m.Check(context.Background())
	if err != nil || st.Status != StatusDisabled || st.Allowed || st.AssertionExpiresAt != nil {
		t.Fatalf("停用后应 disabled 不放行：%v %+v", err, st)
	}
	if err := m.Allowed(); err == nil || !strings.Contains(err.Error(), "停用") {
		t.Fatalf("disabled 原因不对：%v", err)
	}
	// 订阅过期同样立即不放行
	backend.setMode("subscription_expired")
	st, err = m.Check(context.Background())
	if err != nil || st.Status != StatusSubscriptionExpired || st.Allowed {
		t.Fatalf("订阅过期应不放行：%v %+v", err, st)
	}
}

func TestOfflineGraceAndExpiredOffline(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	m := NewManager(t.TempDir(), env.config(backend.server.URL))
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil)}) // 无 refresh token

	backend.setMode("down")
	st, err := m.Check(context.Background())
	if err != nil || !st.Allowed || !st.Offline || st.Status != StatusApproved {
		t.Fatalf("后台不可达且断言有效应离线放行：%v %+v", err, st)
	}
	if !strings.Contains(st.Reason, "离线") && !strings.Contains(st.Reason, "网络不可达") {
		t.Fatalf("离线放行应有提示：%+v", st)
	}
	// 断言过期（7 天后）+ 后台不可达：expired_offline，不误报停用
	env.now = env.now.Add(8 * 24 * time.Hour)
	if st := m.State(); st.Status != StatusExpiredOffline || st.Allowed {
		t.Fatalf("断言过期后 State 应 expired_offline：%+v", st)
	}
	st, err = m.Check(context.Background())
	if err != nil || st.Status != StatusExpiredOffline || st.Allowed || !st.Offline {
		t.Fatalf("应 expired_offline 不放行：%v %+v", err, st)
	}
	if strings.Contains(st.Reason, "停用") {
		t.Fatalf("expired_offline 不能误报停用：%+v", st)
	}
}

func TestOfflinePendingStaysPending(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "pending")
	m := NewManager(t.TempDir(), env.config(backend.server.URL))
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})
	backend.setMode("down")
	st, err := m.Check(context.Background())
	if err != nil || st.Status != StatusPending || st.Allowed || !st.Offline {
		t.Fatalf("离线时 pending 应保持 pending：%v %+v", err, st)
	}
}

func TestRefreshFlow(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	var tokenCalls int
	var mu sync.Mutex
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		tokenCalls++
		mu.Unlock()
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "refresh-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		// refresh 换来的 token 没有 nonce，也不带新 refresh token
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token":     env.idToken(t, map[string]any{"nonce": nil}),
			"access_token": "access-2",
			"expires_in":   3600,
		})
	}))
	defer tokenServer.Close()

	dir := t.TempDir()
	cfg := env.config(backend.server.URL)
	cfg.TokenEndpoint = tokenServer.URL
	m := NewManager(dir, cfg)
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})

	// ID token 过期后 Check 应先 refresh 再问后台
	env.now = env.now.Add(2 * time.Hour)
	st, err := m.Check(context.Background())
	if err != nil || !st.Allowed {
		t.Fatalf("refresh 后应放行：%v %+v", err, st)
	}
	mu.Lock()
	calls := tokenCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("应调用一次 token 接口，实际 %d", calls)
	}
	if backend.lastToken() == "" || parseTokenExpiry(backend.lastToken()).Before(env.now) {
		t.Fatal("后台应收到换新后的 ID token")
	}
	// refresh token 被保留（谷歌未轮换）
	data, err := os.ReadFile(filepath.Join(dir, sessionFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "refresh-1") {
		t.Fatal("未轮换时应保留原 refresh token")
	}
}

func TestCheck401RefreshRetryAndLoginExpired(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "invalid")
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token":   env.idToken(t, map[string]any{"nonce": nil}),
			"expires_in": 3600,
		})
	}))
	defer tokenServer.Close()
	cfg := env.config(backend.server.URL)
	cfg.TokenEndpoint = tokenServer.URL
	dir := t.TempDir()
	m := NewManager(dir, cfg)

	// 先正常登录
	backend.setMode("approved")
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})

	// 后台 401，refresh 成功后重试仍被拒 → 登录失效清会话
	// （401 后重试成功见 TestCheck401ThenRefreshSucceeds）
	backend.setMode("invalid")
	st, err := m.Check(context.Background())
	if err != nil || st.Status != StatusLoggedOut || st.Allowed {
		t.Fatalf("401 且重试仍拒应 logged_out：%v %+v", err, st)
	}
	if !strings.Contains(st.Reason, "失效") {
		t.Fatalf("应提示登录失效：%+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, sessionFileName)); !os.IsNotExist(err) {
		t.Fatalf("登录失效后会话文件应清除，err=%v", err)
	}
}

func TestCheck401ThenRefreshSucceeds(t *testing.T) {
	env := newTestEnv(t)
	var mu sync.Mutex
	sessionCalls := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sessionCalls++
		call := sessionCalls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if call == 2 { // 登录是第 1 次，Check 第一次问后台被拒
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"status":"invalid"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "approved", "email": "a@example.com", "plan": "pro",
			"subscription_expires_at": env.now.Add(30 * 24 * time.Hour).Unix(),
			"assertion":               env.assertion(t, nil),
			"assertion_expires_at":    env.now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer backend.Close()
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token":   env.idToken(t, map[string]any{"nonce": nil}),
			"expires_in": 3600,
		})
	}))
	defer tokenServer.Close()
	cfg := env.config(backend.URL)
	cfg.TokenEndpoint = tokenServer.URL
	m := NewManager(t.TempDir(), cfg)
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})
	st, err := m.Check(context.Background())
	if err != nil || !st.Allowed || st.Status != StatusApproved {
		t.Fatalf("401 后 refresh 重试应放行：%v %+v", err, st)
	}
}

func TestLoginRejectsBadAssertionAndUnreachable(t *testing.T) {
	env := newTestEnv(t)
	for _, mode := range []string{"bad_assertion", "other_sub", "down", "invalid"} {
		backend := newBackendStub(t, env, mode)
		dir := t.TempDir()
		m := NewManager(dir, env.config(backend.server.URL))
		st, err := m.LoginWithTokens(context.Background(),
			Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"}, "nonce-1")
		if err == nil {
			t.Fatalf("mode=%s 登录应失败，state=%+v", mode, st)
		}
		if st.Allowed {
			t.Fatalf("mode=%s 不应放行：%+v", mode, st)
		}
		if _, statErr := os.Stat(filepath.Join(dir, sessionFileName)); !os.IsNotExist(statErr) {
			t.Fatalf("mode=%s 登录失败不应落盘", mode)
		}
	}
}

func TestCorruptSessionFileDegrades(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	dir := t.TempDir()
	for _, content := range []string{
		"not json{{{",
		`{"status":"weird","sub":"x","email":"a@example.com"}`,
		"",
		`{}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, sessionFileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		m := NewManager(dir, env.config(backend.server.URL))
		if err := m.Load(); err != nil {
			t.Fatalf("损坏文件应安全降级不报错：%v", err)
		}
		if st := m.State(); st.Status != StatusLoggedOut || st.Allowed {
			t.Fatalf("损坏文件应 logged_out：%+v", st)
		}
	}
}

func TestSubscriptionExpiryDerivation(t *testing.T) {
	env := newTestEnv(t)
	// 订阅 1 天后到期，断言 7 天：2 天后应 subscription_expired 不放行
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "approved", "email": "a@example.com", "plan": "pro",
			"subscription_expires_at": env.now.Add(24 * time.Hour).Unix(),
			"assertion": env.assertion(t, map[string]any{
				"subscription_expires_at": env.now.Add(24 * time.Hour).Unix(),
			}),
			"assertion_expires_at": env.now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer backend.Close()
	m := NewManager(t.TempDir(), env.config(backend.URL))
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})
	env.now = env.now.Add(48 * time.Hour)
	st := m.State()
	if st.Status != StatusSubscriptionExpired || st.Allowed {
		t.Fatalf("订阅到期应不放行：%+v", st)
	}
}

func TestCheckNotLoggedIn(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	m := NewManager(t.TempDir(), env.config(backend.server.URL))
	st, err := m.Check(context.Background())
	if err == nil || st.Status != StatusLoggedOut {
		t.Fatalf("未登录 Check 应报错 logged_out：%v %+v", err, st)
	}
}

func TestRefreshFailureOfflineGrace(t *testing.T) {
	env := newTestEnv(t)
	backend := newBackendStub(t, env, "approved")
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer tokenServer.Close()
	cfg := env.config(backend.server.URL)
	cfg.TokenEndpoint = tokenServer.URL
	m := NewManager(t.TempDir(), cfg)
	env.login(t, m, Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"})

	// ID token 过期、refresh 失败、断言仍有效：离线放行
	env.now = env.now.Add(2 * time.Hour)
	backend.setMode("down")
	st, err := m.Check(context.Background())
	if err != nil || !st.Allowed || !st.Offline {
		t.Fatalf("refresh 失败但断言有效应离线放行：%v %+v", err, st)
	}
	// 断言也过期：expired_offline，不误报停用
	env.now = env.now.Add(8 * 24 * time.Hour)
	st, err = m.Check(context.Background())
	if err != nil || st.Status != StatusExpiredOffline || st.Allowed {
		t.Fatalf("断言过期应 expired_offline：%v %+v", err, st)
	}
}

func TestLoginDisabledAndSubscriptionExpired(t *testing.T) {
	env := newTestEnv(t)
	for _, mode := range []string{"disabled", "subscription_expired"} {
		backend := newBackendStub(t, env, mode)
		m := NewManager(t.TempDir(), env.config(backend.server.URL))
		st, err := m.LoginWithTokens(context.Background(),
			Tokens{IDToken: env.idToken(t, nil), RefreshToken: "refresh-1"}, "nonce-1")
		if err != nil {
			t.Fatalf("mode=%s 登录应返回状态而非错误：%v", mode, err)
		}
		if st.Status != mode || st.Allowed || !st.LoggedIn {
			t.Fatalf("mode=%s 状态不对：%+v", mode, st)
		}
	}
}
