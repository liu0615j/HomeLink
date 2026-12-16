package iosbridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelink/internal/auth"
)

// setupTestCore 把全局核心重置到临时目录 + 测试断言钥匙，
// 返回写会话文件的函数（status: approved/pending/disabled）。
func setupTestCore(t *testing.T) func(status string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldOverride := authConfigOverride
	authConfigOverride = &auth.Config{
		Platform:           auth.PlatformIOS,
		BackendURL:         "https://example.com",
		GoogleClientID:     auth.IOSClientID,
		AssertionPublicKey: pub,
	}
	t.Cleanup(func() {
		StopConnection()
		authConfigOverride = oldOverride
	})
	StopConnection()
	dir := filepath.Join(t.TempDir(), "link")
	if msg := Configure(dir); msg != "" {
		t.Fatalf("Configure: %s", msg)
	}
	return func(status string) {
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
		if err := os.WriteFile(filepath.Join(dir, "auth-session.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if msg := Configure(dir); msg != "" {
			t.Fatal(msg)
		}
	}
}

func TestAuthGateBlocksConnection(t *testing.T) {
	setupTestCore(t)
	if IsAllowed() {
		t.Fatal("未登录不应放行")
	}
	if msg := StartConnection("JP"); !strings.Contains(msg, "登录") {
		t.Fatalf("未登录连接应被门禁拒绝，got %q", msg)
	}
	var s map[string]any
	if err := json.Unmarshal([]byte(StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	st, _ := s["auth"].(map[string]any)
	if st["allowed"] != false || s["warpOn"] != false {
		t.Fatalf("StatusJSON 异常: %v", s)
	}
	lan, _ := s["lanShare"].(map[string]any)
	if lan["on"] != false || lan["active"] != false {
		t.Fatalf("代理共享默认应关闭: %v", lan)
	}
	if InjectPacket([]byte{0x45}) {
		t.Fatal("未连接时 InjectPacket 应返回 false")
	}
}

func TestApprovedSessionAllowsAndPersists(t *testing.T) {
	writeSession := setupTestCore(t)
	writeSession(auth.StatusApproved)
	if !IsAllowed() {
		t.Fatalf("已同意会话应放行：%s", AuthStatusJSON())
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(AuthStatusJSON()), &st); err != nil {
		t.Fatal(err)
	}
	if st["allowed"] != true || st["email"] != "user@example.com" {
		t.Fatalf("AuthStatusJSON 异常: %v", st)
	}
	// 扩展只读模式重读同一文件仍放行，且不写文件。
	dir := g.dataDir()
	before, _ := os.ReadFile(filepath.Join(dir, "auth-session.json"))
	if msg := ConfigureExtension(dir); msg != "" {
		t.Fatal(msg)
	}
	if !IsAllowed() {
		t.Fatal("扩展只读重读后应仍放行")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "auth-session.json"))
	if string(before) != string(after) {
		t.Fatal("扩展只读模式不应改写会话文件")
	}
}

func TestPendingAndDisabledGateAndDisconnect(t *testing.T) {
	writeSession := setupTestCore(t)
	writeSession(auth.StatusPending)
	if IsAllowed() {
		t.Fatal("pending 不应放行")
	}
	if msg := StartConnection(""); !strings.Contains(msg, "等待发布者同意") {
		t.Fatalf("pending 连接应说明等待同意，got %q", msg)
	}
	writeSession(auth.StatusApproved)
	g.mu.Lock()
	g.warpOn = true
	g.mu.Unlock()
	writeSession(auth.StatusDisabled)
	g.enforceAuth()
	g.mu.Lock()
	warpOn := g.warpOn
	g.mu.Unlock()
	if warpOn {
		t.Fatal("被停用后 enforceAuth 应断开")
	}
	if msg := StartConnection(""); !strings.Contains(msg, "已被停用") {
		t.Fatalf("被停用连接应被拒绝，got %q", msg)
	}
}

func TestBeginGoogleLoginURLAndCallbackGuard(t *testing.T) {
	setupTestCore(t)
	var begin map[string]any
	if err := json.Unmarshal([]byte(BeginGoogleLogin()), &begin); err != nil {
		t.Fatal(err)
	}
	if begin["ok"] != true {
		t.Fatalf("BeginGoogleLogin 应成功：%v", begin)
	}
	authURL, _ := begin["authUrl"].(string)
	for _, want := range []string{
		"accounts.google.com", "code_challenge=", "code_challenge_method=S256",
		"state=", "nonce=", "com.googleusercontent.apps.386396342342-",
	} {
		if !strings.Contains(authURL, want) {
			t.Errorf("授权 URL 应含 %q：%s", want, authURL)
		}
	}
	if msg := CompleteGoogleLogin(iosRedirectURI + "?code=x&state=wrong"); !strings.Contains(msg, "校验失败") {
		t.Fatalf("state 不对的回跳应拒绝，got %q", msg)
	}
}

func TestLanShareSettingPersists(t *testing.T) {
	setupTestCore(t)
	if msg := SetLanShare(true); msg != "" {
		t.Fatal(msg)
	}
	var lan map[string]any
	if err := json.Unmarshal([]byte(LanShareStatusJSON()), &lan); err != nil {
		t.Fatal(err)
	}
	if lan["on"] != true || lan["active"] != false {
		t.Fatalf("未连接时共享应 on 但不 active：%v", lan)
	}
	if msg := SetLanShare(false); msg != "" {
		t.Fatal(msg)
	}
	_ = json.Unmarshal([]byte(LanShareStatusJSON()), &lan)
	if lan["on"] != false {
		t.Fatalf("关闭后应 off：%v", lan)
	}
}
