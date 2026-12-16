package iosbridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelink/internal/activation"
)

func setSeams(pub ed25519.PublicKey, url string) {
	seamMu.Lock()
	activationPubKey, revokedURL = pub, url
	seamMu.Unlock()
}

// setupTestCore 把全局核心重置到临时目录 + 测试钥匙，返回签发函数。
func setupTestCore(t *testing.T) func(id, name string, exp int64) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldURL := currentPubKey(), currentRevokedURL()
	setSeams(pub, "http://127.0.0.1:1/revoked.json") // 默认拉不到，走缓存/放行
	t.Cleanup(func() {
		StopConnection()
		setSeams(oldKey, oldURL)
	})
	StopConnection()
	g.actMu.Lock()
	g.actPayload, g.actReason, g.actRevoked = nil, reasonNotActivated, nil
	g.actMu.Unlock()
	dir := filepath.Join(t.TempDir(), "link")
	if msg := Configure(dir); msg != "" {
		t.Fatalf("Configure: %s", msg)
	}
	return func(id, name string, exp int64) string {
		code, err := activation.SignCode(priv, activation.Payload{
			ID: id, Name: name, Issued: time.Now().Unix(), Exp: exp,
		})
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
}

func TestActivationGateBlocksConnection(t *testing.T) {
	setupTestCore(t)
	if IsActivated() {
		t.Fatal("未输入激活码不应已激活")
	}
	if msg := StartConnection("JP"); !strings.Contains(msg, "尚未注册激活") {
		t.Fatalf("未激活连接应被门禁拒绝，got %q", msg)
	}
	var s map[string]any
	if err := json.Unmarshal([]byte(StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	act, _ := s["activation"].(map[string]any)
	if act["activated"] != false || s["warpOn"] != false {
		t.Fatalf("StatusJSON 异常: %v", s)
	}
	if InjectPacket([]byte{0x45}) {
		t.Fatal("未连接时 InjectPacket 应返回 false")
	}
}

func TestActivateValidCodePersists(t *testing.T) {
	sign := setupTestCore(t)
	code := sign("id-1", "测试用户", 0)
	if msg := Activate("  " + code + "\n"); msg != "" { // 容忍空格换行
		t.Fatalf("Activate: %s", msg)
	}
	if !IsActivated() {
		t.Fatal("激活后 IsActivated 应为 true")
	}
	var act map[string]any
	if err := json.Unmarshal([]byte(ActivationStatusJSON()), &act); err != nil {
		t.Fatal(err)
	}
	if act["activated"] != true || act["name"] != "测试用户" {
		t.Fatalf("ActivationStatusJSON 异常: %v", act)
	}
	// 落盘且权限 0600，重新 Configure（模拟扩展进程启动）仍已激活
	dir := g.dataDir()
	info, err := os.Stat(filepath.Join(dir, activationFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("activation.json 权限 %v, want 0600", info.Mode().Perm())
	}
	g.actMu.Lock()
	g.actPayload, g.actReason = nil, reasonNotActivated
	g.actMu.Unlock()
	if msg := Configure(dir); msg != "" {
		t.Fatal(msg)
	}
	if !IsActivated() {
		t.Fatal("重读数据目录后应仍已激活")
	}
}

func TestActivateRejectsExpiredAndTampered(t *testing.T) {
	sign := setupTestCore(t)
	expired := sign("id-2", "过期用户", time.Now().Add(-time.Hour).Unix())
	if msg := Activate(expired); !strings.Contains(msg, "已过期") {
		t.Fatalf("过期码应被拒绝，got %q", msg)
	}
	valid := sign("id-3", "正常用户", 0)
	tampered := valid[:len(valid)-2] + "AA"
	if msg := Activate(tampered); msg == "" {
		t.Fatal("篡改码应被拒绝")
	}
	if IsActivated() {
		t.Fatal("拒绝后不应已激活")
	}
}

func TestRevokedListBlocksAndDisconnects(t *testing.T) {
	// 先用默认 setup 拿到签发函数，再单独起停用名单服务器。
	// 注意 setupTestCore 已把 revokedURL 指向拉不到的地址，
	// 这里换成测试服务器后手动 fetchRevoked。
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldURL := currentPubKey(), currentRevokedURL()
	t.Cleanup(func() {
		StopConnection()
		setSeams(oldKey, oldURL)
	})
	list := activation.SignRevoked(priv, activation.RevokedList{
		Version: 1, Updated: "2026-12-16", Revoked: []string{"id-revoked"},
	})
	data, _ := json.Marshal(list)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	setSeams(pub, srv.URL)

	StopConnection()
	g.actMu.Lock()
	g.actPayload, g.actReason, g.actRevoked = nil, reasonNotActivated, nil
	g.actMu.Unlock()
	dir := filepath.Join(t.TempDir(), "link")
	if msg := Configure(dir); msg != "" {
		t.Fatal(msg)
	}
	code, err := activation.SignCode(priv, activation.Payload{
		ID: "id-revoked", Name: "被停用用户", Issued: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg := Activate(code); msg != "" {
		t.Fatalf("停用名单拉到前激活应成功: %s", msg)
	}
	// 拉到停用名单后：状态变未激活，连接被门禁拒绝
	g.fetchRevoked()
	if IsActivated() {
		t.Fatal("被停用后 IsActivated 应为 false")
	}
	if msg := StartConnection(""); !strings.Contains(msg, "已被发布者停用") {
		t.Fatalf("被停用连接应被拒绝，got %q", msg)
	}
	// 已知停用后再输入同一码也拒绝
	if msg := Activate(code); !strings.Contains(msg, "已被发布者停用") {
		t.Fatalf("停用码再次激活应被拒绝，got %q", msg)
	}
	// 停用缓存已落盘
	if _, err := os.Stat(filepath.Join(dir, revokedCacheFile)); err != nil {
		t.Fatalf("停用名单缓存未落盘: %v", err)
	}
}
