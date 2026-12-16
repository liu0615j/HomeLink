package engine

import (
	"context"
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

// withTestActivationKey 把引擎验签公钥换成测试钥匙，测完恢复。
func withTestActivationKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := activationPubKey
	activationPubKey = pub
	t.Cleanup(func() { activationPubKey = old })
	return priv
}

func setActRevokedURL(a *App, url string) {
	a.actMu.Lock()
	a.actRevokedURL = url
	a.actMu.Unlock()
}

func signTestCode(t *testing.T, priv ed25519.PrivateKey, id, name string) string {
	t.Helper()
	code, err := activation.SignCode(priv, activation.Payload{
		ID: id, Name: name, Issued: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func activateTestApp(t *testing.T, a *App, priv ed25519.PrivateKey, id, name string) string {
	t.Helper()
	setActRevokedURL(a, "http://127.0.0.1:1/revoked.json") // 测试不拉真实名单
	code := signTestCode(t, priv, id, name)
	if _, err := a.saveActivation(code); err != nil {
		t.Fatalf("测试激活应成功：%v", err)
	}
	return code
}

func TestActivationGateBlocksConnectAndHunter(t *testing.T) {
	a := testApp(t)
	mux := http.NewServeMux()
	a.routes(mux)

	// 连接入口：403 + 中文原因
	for _, path := range []string{
		"/api/guardian/warp/start", "/api/guardian/home/start", "/api/guardian/start",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "注册激活") {
			t.Errorf("未激活 POST %s 应 403 并说明原因，得 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// hunter 下载类 API：403 + 中文原因
	for _, path := range []string{
		"/api/nodes", "/api/freesub", "/api/solproxy", "/api/ovpn?id=1", "/api/zip",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "注册激活") {
			t.Errorf("未激活 GET %s 应 403 并说明原因，得 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/refresh", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("未激活 POST /api/refresh 应 403，得 %d", rec.Code)
	}
	// 刷新端点/家宽也拒绝（errJSON 形式，ok=false + 原因）
	for _, path := range []string{"/api/guardian/warp/refresh", "/api/guardian/home/refresh"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if !strings.Contains(rec.Body.String(), "注册激活") {
			t.Errorf("未激活 POST %s 应说明原因，得 %s", path, rec.Body.String())
		}
	}
	// 不门禁：状态、断开、一键恢复
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/guardian/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"activated":false`) {
		t.Errorf("未激活应能看状态且 activated=false，得 %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{
		"/api/guardian/warp/stop", "/api/guardian/home/stop", "/api/guardian/recover",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Errorf("未激活 POST %s 不应被门禁，得 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// 引擎内部入口同样拒绝（注册后自动连接、守护恢复都走这里）
	a.submitConnectOp(connectOp{kind: "warp"})
	a.mu.Lock()
	starting, warpErr := a.warpStarting, a.warpError
	a.mu.Unlock()
	if starting || !strings.Contains(warpErr, "注册激活") {
		t.Errorf("submitConnectOp 未激活应拒绝：starting=%v err=%q", starting, warpErr)
	}
	if err := a.startWarp(context.Background(), 0); err == nil ||
		!strings.Contains(err.Error(), "注册激活") {
		t.Errorf("startWarp 未激活应拒绝：%v", err)
	}
	if err := a.startHome(context.Background(), 0, connectOp{kind: "home", cc: "JP"}); err == nil ||
		!strings.Contains(err.Error(), "注册激活") {
		t.Errorf("startHome 未激活应拒绝：%v", err)
	}
}

func TestActivationSaveStatusAndReload(t *testing.T) {
	priv := withTestActivationKey(t)
	a := testApp(t)
	setActRevokedURL(a, "http://127.0.0.1:1/revoked.json")

	// 无效码拒绝
	if _, err := a.saveActivation("HL1.bad.bad"); err == nil {
		t.Fatal("无效激活码应被拒绝")
	}
	code := signTestCode(t, priv, "id-tai", "tai")
	// 带空格换行粘贴也要能激活
	messy := " " + code[:12] + "\n" + code[12:] + " "
	payload, err := a.saveActivation(messy)
	if err != nil || payload.Name != "tai" {
		t.Fatalf("有效码应激活成功：%v %+v", err, payload)
	}
	ok, name, _ := a.activationStatus()
	if !ok || name != "tai" {
		t.Fatalf("激活状态不对：%v %q", ok, name)
	}
	s := a.statusData()
	act, _ := s["activation"].(map[string]any)
	if act["activated"] != true || act["name"] != "tai" {
		t.Fatalf("status.activation 不对：%v", act)
	}
	info, err := os.Stat(filepath.Join(a.dir, activationFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("activation.json 权限应 0600，得 %o", info.Mode().Perm())
	}
	// 重启（同数据目录新建 App）应恢复激活状态
	a2 := NewApp()
	ok, name, _ = a2.activationStatus()
	if !ok || name != "tai" {
		t.Fatalf("重启后应保持激活：%v %q", ok, name)
	}
}

func TestRevokedFetchDisconnectsAndBlocks(t *testing.T) {
	priv := withTestActivationKey(t)
	a := testApp(t)
	code := activateTestApp(t, a, priv, "id-bad", "小明")

	// 模拟正在连接
	a.mu.Lock()
	a.warpOn, a.homeOn = true, true
	a.mu.Unlock()

	list := activation.SignRevoked(priv, activation.RevokedList{
		Version: 1, Updated: time.Now().UTC().Format(time.RFC3339),
		Revoked: []string{"id-bad"},
	})
	data, _ := json.Marshal(list)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	setActRevokedURL(a, srv.URL)
	a.fetchRevoked()

	a.mu.Lock()
	warpOn, homeOn := a.warpOn, a.homeOn
	a.mu.Unlock()
	if warpOn || homeOn {
		t.Fatal("被停用后应立即断开现有连接")
	}
	ok, _, reason := a.activationStatus()
	if ok || !strings.Contains(reason, "停用") {
		t.Fatalf("被停用状态不对：%v %q", ok, reason)
	}
	if _, err := os.Stat(filepath.Join(a.dir, revokedCacheFile)); err != nil {
		t.Fatalf("停用名单应缓存到数据目录：%v", err)
	}
	// 再连接、再输入同一码都被拒绝
	a.submitConnectOp(connectOp{kind: "home", cc: "JP"})
	a.mu.Lock()
	homeStarting, lastErr := a.homeStarting, a.lastError
	a.mu.Unlock()
	if homeStarting || !strings.Contains(lastErr, "停用") {
		t.Errorf("被停用后家宽连接应拒绝：starting=%v err=%q", homeStarting, lastErr)
	}
	if _, err := a.saveActivation(code); err == nil || !strings.Contains(err.Error(), "停用") {
		t.Errorf("被停用的码重新输入应拒绝：%v", err)
	}
	// 重启后靠缓存仍判定停用（离线也生效）
	a2 := NewApp()
	if ok, _, reason := a2.activationStatus(); ok || !strings.Contains(reason, "停用") {
		t.Errorf("重启后应靠缓存判定停用：%v %q", ok, reason)
	}
}

func TestRevokedFetchFailureAndTamperKeepActivation(t *testing.T) {
	priv := withTestActivationKey(t)
	a := testApp(t)
	activateTestApp(t, a, priv, "id-ok", "小红")
	a.mu.Lock()
	a.warpOn = true
	a.mu.Unlock()

	// 拉不到名单：按激活码本身放行，不锁死、不误断
	setActRevokedURL(a, "http://127.0.0.1:1/revoked.json")
	a.fetchRevoked()
	if ok, _, _ := a.activationStatus(); !ok {
		t.Fatal("拉不到停用名单时不应锁死已激活用户")
	}
	a.mu.Lock()
	warpOn := a.warpOn
	a.mu.Unlock()
	if !warpOn {
		t.Fatal("拉不到名单时不应误断连接")
	}

	// 验签不过的名单（别人钥匙签的）忽略
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := activation.SignRevoked(otherPriv, activation.RevokedList{
		Version: 1, Updated: time.Now().UTC().Format(time.RFC3339),
		Revoked: []string{"id-ok"},
	})
	data, _ := json.Marshal(forged)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	setActRevokedURL(a, srv.URL)
	a.fetchRevoked()
	if ok, _, _ := a.activationStatus(); !ok {
		t.Fatal("验签不过的停用名单应被忽略")
	}
}

func TestResetClearsActivation(t *testing.T) {
	priv := withTestActivationKey(t)
	a := testApp(t)
	activateTestApp(t, a, priv, "id-reset", "tai")
	if ok, _, _ := a.activationStatus(); !ok {
		t.Fatal("重置前应已激活")
	}
	mux := http.NewServeMux()
	a.routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/api/guardian/reset", strings.NewReader(`{"confirm":true}`)))
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("重置应成功：%s", rec.Body.String())
	}
	if ok, _, _ := a.activationStatus(); ok {
		t.Fatal("重置后应回到未激活，需重新输入激活码")
	}
	if _, err := os.Stat(filepath.Join(a.dir, activationFile)); !os.IsNotExist(err) {
		t.Fatalf("重置后 activation.json 应删除，stat err=%v", err)
	}
}
