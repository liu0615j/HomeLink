package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelink/internal/androidengine"
	"homelink/internal/auth"
)

// allowTestAuth 给 App 装一个已同意的测试会话（测试钥匙签断言）。
func allowTestAuth(a *App) {
	writeTestAuthSession(a, auth.StatusApproved)
}

func writeTestAuthSession(a *App, status string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	assertion := ""
	if status == auth.StatusApproved {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"HLSESSION"}`))
		payload, _ := json.Marshal(map[string]any{
			"iss": "homelink-backend", "sub": "sub-test", "email": "user@example.com",
			"status": "approved", "plan": "free", "subscription_expires_at": nil,
			"iat": now.Unix(), "exp": now.Add(7 * 24 * time.Hour).Unix(),
		})
		body := base64.RawURLEncoding.EncodeToString(payload)
		sig := ed25519.Sign(priv, []byte(header+"."+body))
		assertion = header + "." + body + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	sess := map[string]any{
		"sub": "sub-test", "email": "user@example.com", "status": status,
		"plan": "free", "assertion": assertion,
		"lastCheckedAt": now.Format(time.RFC3339),
	}
	data, _ := json.Marshal(sess)
	if err := os.WriteFile(filepath.Join(a.dir, "auth-session.json"), data, 0o600); err != nil {
		panic(err)
	}
	cfg := auth.Config{
		Platform:           auth.PlatformWindows,
		BackendURL:         "https://example.com",
		GoogleClientID:     "test-client-id",
		AssertionPublicKey: pub,
	}
	a.authMgr = auth.NewManager(a.dir, cfg)
	_ = a.authMgr.Load()
}

func TestAuthGateBlocksConnectAndHunter(t *testing.T) {
	a := testApp(t)
	a.android = nil
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformWindows))
	_ = a.authMgr.Load()
	if a.authError() == nil {
		t.Fatal("未登录应被门禁")
	}
	mux := http.NewServeMux()
	a.routes(mux)
	for _, path := range []string{"/api/guardian/warp/start", "/api/guardian/home/start", "/api/guardian/start"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "登录") {
			t.Errorf("未登录 POST %s 应 403 并说明原因，得 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// status 能看，auth 字段如实报未登录，lanShare 默认关。
	s := a.statusData()
	st, ok := s["auth"].(auth.State)
	if !ok || st.Allowed || st.LoggedIn {
		t.Fatalf("status.auth 不对：%+v", s["auth"])
	}
	lan, _ := s["lanShare"].(map[string]any)
	if lan["on"] != false || lan["active"] != false {
		t.Fatalf("lanShare 默认应关闭：%v", lan)
	}
	// submitConnectOp 不受理，阶段显示未登录。
	a.submitConnectOp(connectOp{kind: "warp"})
	a.mu.Lock()
	starting, phase := a.warpStarting, a.warpPhase
	a.mu.Unlock()
	if starting || phase != "未登录" {
		t.Errorf("未登录 submitConnectOp 应拒绝：starting=%v phase=%q", starting, phase)
	}
	if err := a.startWarp(context.Background(), 0); err == nil ||
		!strings.Contains(err.Error(), "登录") {
		t.Errorf("startWarp 未登录应拒绝：%v", err)
	}
}

func TestAuthPendingAndDisabledGate(t *testing.T) {
	a := testApp(t)
	writeTestAuthSession(a, auth.StatusPending)
	if a.authState().Status != auth.StatusPending || a.authError() == nil {
		t.Fatalf("pending 应不放行：%+v", a.authState())
	}
	if a.authPhase() != "等待同意" {
		t.Fatalf("pending 阶段不对：%q", a.authPhase())
	}
	if !strings.Contains(a.authError().Error(), "等待发布者同意") {
		t.Fatalf("pending 原因不对：%v", a.authError())
	}

	writeTestAuthSession(a, auth.StatusDisabled)
	a.mu.Lock()
	a.warpOn = true
	a.mu.Unlock()
	a.enforceAuth()
	a.mu.Lock()
	warpOn := a.warpOn
	a.mu.Unlock()
	if warpOn {
		t.Fatal("被停用后 enforceAuth 应断开连接")
	}
}

func TestAuthApprovedAndResetClears(t *testing.T) {
	a := testApp(t)
	allowTestAuth(a)
	if err := a.authError(); err != nil {
		t.Fatalf("已同意应放行：%v", err)
	}
	if st := a.authState(); !st.Allowed || st.Email != "user@example.com" {
		t.Fatalf("approved 状态不对：%+v", st)
	}
	a.setLanShare(true)
	if !a.lanShareOn() {
		t.Fatal("代理共享开关应打开")
	}
	mux := http.NewServeMux()
	a.routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/guardian/reset",
		strings.NewReader(`{"confirm":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("reset 应 200，得 %d %s", rec.Code, rec.Body.String())
	}
	if a.authState().LoggedIn || a.authError() == nil {
		t.Fatalf("重置后应未登录：%+v", a.authState())
	}
	if a.lanShareOn() {
		t.Fatal("重置后代理共享应关闭")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "auth-session.json")); !os.IsNotExist(err) {
		t.Fatalf("重置后 auth-session.json 应删除，stat err=%v", err)
	}
}

func TestAuthLoginUnconfiguredMessages(t *testing.T) {
	a := testApp(t)
	a.android = nil
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformWindows))
	_ = a.authMgr.Load()
	// Windows 缺 client secret：明确报配置问题，不打开浏览器。
	if _, err := a.beginAuthLogin(); err == nil ||
		!strings.Contains(err.Error(), "客户端密钥") {
		t.Fatalf("Windows 缺 secret 应明确报错：%v", err)
	}
	// 安卓默认用内置 iOS 类型客户端 ID：已配置，授权 URL 带
	// reversed client ID scheme 回跳（Android 类型客户端 +
	// 自定义 scheme 被 Google 400 拒绝，真机实测后改此方案）。
	a.android = androidengine.New(a.dir, nil)
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformAndroid))
	_ = a.authMgr.Load()
	authURL, err := a.beginAuthLogin()
	if err != nil {
		t.Fatalf("安卓默认配置应能发起登录：%v", err)
	}
	if !strings.Contains(authURL, auth.IOSClientID) ||
		!strings.Contains(authURL, "com.googleusercontent.apps.386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si") {
		t.Fatalf("安卓授权 URL 应带 iOS 类型 client ID 与 reversed scheme 回跳：%s", authURL)
	}
	if a.authState().Status == auth.StatusUnconfigured {
		t.Fatalf("安卓状态不应 unconfigured：%+v", a.authState())
	}
}

func TestAuthCallbackStateMismatch(t *testing.T) {
	a := testApp(t)
	if _, err := a.completeAuthLogin(context.Background(), "code", "wrong", ""); err == nil ||
		!strings.Contains(err.Error(), "重新点谷歌登录") {
		t.Fatalf("无 pending 回跳应拒绝：%v", err)
	}
}

func TestLanShareRoutePersists(t *testing.T) {
	a := testApp(t)
	a.android = nil
	mux := http.NewServeMux()
	a.routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/guardian/lanshare",
		strings.NewReader(`{"on":true}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "防火墙") {
		t.Fatalf("打开共享应提示防火墙，得 %d %s", rec.Code, rec.Body.String())
	}
	if !a.lanShareOn() || a.readTextFile("lanshare.txt") != "1" {
		t.Fatal("共享开关应持久化")
	}
	lan := a.lanShareStatus()
	if lan["on"] != true || lan["active"] != false {
		t.Fatalf("未连接时共享应 on 但不 active：%v", lan)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/guardian/lanshare",
		strings.NewReader(`{"on":false}`)))
	if a.lanShareOn() || a.readTextFile("lanshare.txt") != "" {
		t.Fatal("关闭共享应持久化")
	}
}

// startTestCallbackServer 起一个真实的 loopback 回跳服务器，
// pending 的 server 指向它，模拟 Windows 谷歌登录回跳。
func startTestCallbackServer(t *testing.T, a *App, p *pendingOAuth) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2callback", a.oauthCallbackHandler)
	p.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	p.redirectURI = "http://" + ln.Addr().String() + "/oauth2callback"
	a.authMu.Lock()
	a.authPending = p
	a.authMu.Unlock()
	go func() { _ = p.server.Serve(ln) }()
	return "http://" + ln.Addr().String()
}

func getCallbackPage(t *testing.T, url string) string {
	t.Helper()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("回跳页面应能完整返回，不应连接失败：%v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读回跳页面失败：%v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("回跳页面状态不对：%d %s", resp.StatusCode, body)
	}
	return string(body)
}

func waitCallbackServerClosed(t *testing.T, base string) {
	t.Helper()
	client := &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(base + "/oauth2callback")
		if err != nil {
			return // 已关，连接被拒绝符合预期
		}
		resp.Body.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("回跳页面写完后服务器应在数秒内关闭")
}

// 回归：以前 completeAuthLogin 先 Close 服务器、handler 再写页面，
// 活跃连接被掐，浏览器只显示无法访问，真实原因被掩盖。
func TestOAuthCallbackHandlerWritesFailurePage(t *testing.T) {
	a := testApp(t)
	a.android = nil
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformWindows))
	_ = a.authMgr.Load()
	base := startTestCallbackServer(t, a, &pendingOAuth{
		state: "state-secret-value", nonce: "nonce-1", verifier: "verifier-1",
		expiresAt: time.Now().Add(oauthPendingTTL),
	})
	body := getCallbackPage(t, base+"/oauth2callback?state=state-secret-value&error=access_denied")
	if !strings.Contains(body, "登录没完成") || !strings.Contains(body, "谷歌登录没有完成") ||
		!strings.Contains(body, "</html>") {
		t.Fatalf("失败页应完整返回并说明原因，得：%s", body)
	}
	if strings.Contains(body, "state-secret-value") || strings.Contains(body, "access_denied") {
		t.Fatalf("失败页不应泄露 state/error 原文：%s", body)
	}
	// 失败原因进 status.auth.reason（面板弹窗显示）与日志，且不带秘密。
	st := a.authState()
	if !strings.Contains(st.Reason, "上次谷歌登录没完成") ||
		!strings.Contains(st.Reason, "谷歌登录没有完成") ||
		strings.Contains(st.Reason, "state-secret-value") {
		t.Fatalf("status 失败原因不对：%+v", st)
	}
	if tail := a.log.Tail(50); !strings.Contains(tail, "谷歌登录失败") ||
		strings.Contains(tail, "state-secret-value") {
		t.Fatalf("日志应记脱敏失败原因，得：%s", tail)
	}
	waitCallbackServerClosed(t, base)
}

// 回归：pending 过期时以前也会在写页面前关服务器，用户只看到拒绝连接。
func TestOAuthCallbackHandlerWritesExpiredPage(t *testing.T) {
	a := testApp(t)
	a.android = nil
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformWindows))
	_ = a.authMgr.Load()
	base := startTestCallbackServer(t, a, &pendingOAuth{
		state: "state-1", nonce: "nonce-1", verifier: "verifier-1",
		expiresAt: time.Now().Add(-time.Minute),
	})
	body := getCallbackPage(t, base+"/oauth2callback?state=state-1&code=code-1")
	if !strings.Contains(body, "登录没完成") || !strings.Contains(body, "登录已过期") ||
		!strings.Contains(body, "</html>") {
		t.Fatalf("过期页应完整返回并说明原因，得：%s", body)
	}
	if st := a.authState(); !strings.Contains(st.Reason, "登录已过期") {
		t.Fatalf("status 应显示过期原因：%+v", st)
	}
	waitCallbackServerClosed(t, base)
}

func TestOAuthPendingTTLAndLastErrorOverlay(t *testing.T) {
	if oauthPendingTTL != 15*time.Minute {
		t.Fatalf("回跳有效期应为 15 分钟，得 %v", oauthPendingTTL)
	}
	a := testApp(t)
	// pending 等正常状态的 reason 不被上次失败原因覆盖。
	writeTestAuthSession(a, auth.StatusPending)
	a.authMu.Lock()
	a.authLastError = "谷歌登录失败（invalid_grant），请重新登录"
	a.authMu.Unlock()
	st := a.authState()
	if st.Status != auth.StatusPending || strings.Contains(st.Reason, "invalid_grant") {
		t.Fatalf("pending reason 不应被失败原因覆盖：%+v", st)
	}
}
