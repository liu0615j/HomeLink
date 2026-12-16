package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
	// 安卓缺 client ID：明确报未配置。
	a.android = androidengine.New(a.dir, nil)
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(auth.PlatformAndroid))
	_ = a.authMgr.Load()
	if _, err := a.beginAuthLogin(); err == nil ||
		!strings.Contains(err.Error(), "缺少 Google 客户端 ID") {
		t.Fatalf("安卓未配置应明确报错：%v", err)
	}
	if a.authState().Status != auth.StatusUnconfigured {
		t.Fatalf("安卓状态应 unconfigured：%+v", a.authState())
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
