package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelink/internal/model"
)

func genAccount(t *testing.T) model.WarpAccount {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64, err := marshalECPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return model.WarpAccount{
		PrivateKey: privB64,
		PublicKey:  base64.StdEncoding.EncodeToString(spki),
		V4:         "172.16.0.2",
		V6:         "2606:4700:110::2",
	}
}

func TestAccountStoreCRUDAndMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := genAccount(t)
	data, _ := json.Marshal(legacy)
	legacyPath := filepath.Join(dir, legacyFile)
	if err := os.WriteFile(legacyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(legacyPath, old, old)

	s, err := OpenAccountStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.FirstRun() || len(s.List()) != 1 {
		t.Fatalf("迁移失败: %+v", s.List())
	}
	cur, ok := s.Current()
	if !ok || cur.Name != "默认账户" || cur.Account.PrivateKey != legacy.PrivateKey {
		t.Errorf("迁移当前账户错: %+v", cur)
	}
	if !cur.CreatedAt.Before(time.Now().Add(-24 * time.Hour)) {
		t.Errorf("迁移创建时间应取文件 mtime: %v", cur.CreatedAt)
	}

	second, err := s.Add("", genAccount(t), true)
	if err != nil {
		t.Fatal(err)
	}
	if second.Name != "账户 2" {
		t.Errorf("自动命名 = %s", second.Name)
	}
	// 同步写回旧文件应为当前账户。
	raw, _ := os.ReadFile(legacyPath)
	var synced model.WarpAccount
	if json.Unmarshal(raw, &synced) != nil || synced.PrivateKey != second.Account.PrivateKey {
		t.Error("masque.json 未同步当前账户")
	}

	if err := s.Rename(second.ID, "  主力  "); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(second.ID, " "); err == nil {
		t.Error("空名改名应报错")
	}
	if err := s.Switch(cur.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Switch("nope"); err == nil {
		t.Error("切换不存在账户应报错")
	}
	// 删当前 → 切到列表第一个。
	if err := s.Delete(cur.ID); err != nil {
		t.Fatal(err)
	}
	if cur2, _ := s.Current(); cur2.ID != second.ID {
		t.Errorf("删当前后应切到第一个，got %s", cur2.Name)
	}
	// 删光 → 旧文件删除、回到首次。
	if err := s.Delete(second.ID); err != nil {
		t.Fatal(err)
	}
	if !s.FirstRun() {
		t.Error("删光应为首次运行")
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Error("删光应删除 masque.json")
	}
	// 重开仍为空。
	s2, err := OpenAccountStore(dir)
	if err != nil || !s2.FirstRun() {
		t.Errorf("重开空存储错: %v", err)
	}
}

func TestExportJSON(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenAccountStore(dir)
	a, _ := s.Add("我的/账户:1", genAccount(t), true)
	_, _ = s.Add("备用", genAccount(t), false)

	filename, data, err := s.ExportJSON(a.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filename, "家链-WARP-") || !strings.HasSuffix(filename, ".json") {
		t.Errorf("导出文件名 = %s", filename)
	}
	if strings.ContainsAny(filename, "/:") {
		t.Errorf("文件名未净化: %s", filename)
	}
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		t.Fatal("导出 JSON 不合法")
	}
	for _, key := range []string{
		"type", "version", "name", "createdAt",
		"privateKey", "private_key", "publicKey", "public_key",
		"peerPublicKey", "endpoint_pub_key", "v4", "ipv4", "v6", "ipv6",
	} {
		if _, ok := doc[key]; !ok {
			t.Errorf("导出缺字段 %s", key)
		}
	}
	if doc["privateKey"] != a.Account.PrivateKey || doc["endpoint_pub_key"] != a.Account.PublicKey {
		t.Error("导出双写字段值错")
	}

	filename, data, err = s.ExportJSON("", true)
	if err != nil || !strings.Contains(filename, "全部账户") {
		t.Errorf("全部导出错: %s %v", filename, err)
	}
	var all struct {
		Type     string           `json:"type"`
		Accounts []map[string]any `json:"accounts"`
	}
	if json.Unmarshal(data, &all) != nil || len(all.Accounts) != 2 {
		t.Errorf("全部导出内容错: %s", data)
	}
	if _, _, err := s.ExportJSON("missing", false); err == nil {
		t.Error("导出不存在账户应报错")
	}
}

func TestImportNormalization(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	peer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	peerB64 := base64.StdEncoding.EncodeToString(spki)
	scalar := priv.D.FillBytes(make([]byte, 32))

	variants := []struct {
		name string
		priv string
		pub  string
	}{
		{"pem", string(pem.EncodeToMemory(&pem.Block{
			Type: "EC PRIVATE KEY", Bytes: mustSEC1(t, priv),
		})), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))},
		{"pkcs8", func() string {
			der, _ := x509.MarshalPKCS8PrivateKey(priv)
			return base64.StdEncoding.EncodeToString(der)
		}(), peerB64},
		{"hex-scalar", hex.EncodeToString(scalar),
			base64.StdEncoding.EncodeToString(elliptic.MarshalCompressed(elliptic.P256(), peer.X, peer.Y))},
		{"b64-scalar", base64.StdEncoding.EncodeToString(scalar),
			base64.StdEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), peer.X, peer.Y))},
	}
	for _, v := range variants {
		gotPriv, err := normalizePrivateKey(v.priv)
		if err != nil {
			t.Errorf("%s 私钥归一化失败: %v", v.name, err)
			continue
		}
		der, _ := base64.StdEncoding.DecodeString(gotPriv)
		key, err := x509.ParseECPrivateKey(der)
		if err != nil || key.D.Cmp(priv.D) != 0 {
			t.Errorf("%s 私钥归一化结果错", v.name)
		}
		gotPub, err := normalizePublicKey(v.pub)
		if err != nil || gotPub != peerB64 {
			t.Errorf("%s 公钥归一化错: %v", v.name, err)
		}
	}
}

func mustSEC1(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestImportJSON(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenAccountStore(dir)
	acct := genAccount(t)

	// usque 风格别名 + 带前缀 IP。
	text := fmt.Sprintf(`{"private_key":%q,"endpoint_pub_key":%q,"ipv4":"172.16.0.2/32","ipv6":"2606:4700:110::2/128","name":"导入的"}`,
		acct.PrivateKey, acct.PublicKey)
	n, err := s.ImportJSON(text, "", true)
	if err != nil || n != 1 {
		t.Fatalf("导入失败: %d %v", n, err)
	}
	cur, _ := s.Current()
	if cur.Name != "导入的" || cur.Account.V4 != "172.16.0.2" || cur.Account.V6 != "2606:4700:110::2" {
		t.Errorf("导入归一化错: %+v", cur)
	}
	// 同私钥重复导入跳过。
	if n, err := s.ImportJSON(text, "", true); err != nil || n != 0 {
		t.Errorf("重复导入应跳过: %d %v", n, err)
	}
	// 多账户：一条坏、一条好，继续导入好的；v4 缺失兜底。
	acct2 := genAccount(t)
	multi := fmt.Sprintf(`{"accounts":[{"privateKey":"bad"},{"account":{"privateKey":%q,"peerPublicKey":%q}}]}`,
		acct2.PrivateKey, acct2.PublicKey)
	n, err = s.ImportJSON(multi, "", false)
	if err != nil || n != 1 {
		t.Fatalf("多账户导入失败: %d %v", n, err)
	}
	list := s.List()
	if len(list) != 2 || list[1].Account.V4 != "172.16.0.2" || list[1].Name == "" {
		t.Errorf("多账户导入结果错: %+v", list)
	}
	if _, err := s.ImportJSON("not json", "", false); err == nil {
		t.Error("坏 JSON 应报错")
	}
	if _, err := s.ImportJSON(`{"foo":"bar"}`, "", false); err == nil {
		t.Error("缺密钥应报错")
	}
}

func TestParseEndpointLines(t *testing.T) {
	text := strings.Join([]string{
		"1.2.3.4:443",
		"1.2.3.4:443", // 重复
		"[2606:4700::1]:8443",
		"[2606:4700::2]",
		"5.6.7.8:443@comment",
		"9.10.11.12:443|note",
		"example.com:443",
		"bad:0",
		"bad:notaport",
		"# comment",
		"",
	}, "\n")
	eps := ParseEndpointLines(text, "自定义")
	if len(eps) != 6 {
		t.Fatalf("解析数 = %d: %+v", len(eps), eps)
	}
	if eps[1].Host != "2606:4700::1" || eps[1].Port != 8443 || eps[1].Addr() != "[2606:4700::1]:8443" {
		t.Errorf("IPv6 解析错: %+v", eps[1])
	}
	if eps[2].Port != 443 {
		t.Errorf("[ipv6] 默认端口错: %+v", eps[2])
	}
	if eps[0].Label != "自定义" {
		t.Errorf("标签错: %+v", eps[0])
	}
}

func TestFilterOfficialAndExpand(t *testing.T) {
	eps := []model.Endpoint{
		{Host: "162.159.192.1", Port: 443, Label: "投稿中继"},
		{Host: "162.159.207.255", Port: 443, Label: "投稿中继"},
		{Host: "162.159.208.1", Port: 443, Label: "投稿中继"},
		{Host: "1.2.3.4", Port: 443, Label: "官方"},
		{Host: "5.6.7.8", Port: 443, Label: "优选"},
	}
	got := FilterOfficial(eps)
	if len(got) != 2 || got[0].Host != "162.159.208.1" {
		t.Errorf("官方段过滤错: %+v", got)
	}

	expanded := ExpandAltPorts([]model.Endpoint{
		{Host: "5.6.7.8", Port: 443, Label: "优选"},
		{Host: "5.6.7.8", Port: 8443, Label: "优选"},
		{Host: "9.9.9.9", Port: 8443, Label: "优选"},
	})
	// 原 3 + 变体 4443/8095（8443 已存在去重）= 5
	if len(expanded) != 5 {
		t.Fatalf("扩端口数 = %d: %+v", len(expanded), expanded)
	}
	ports := map[int]bool{}
	for _, e := range expanded {
		if e.Host == "5.6.7.8" {
			ports[e.Port] = true
		}
	}
	for _, p := range []int{443, 4443, 8443, 8095} {
		if !ports[p] {
			t.Errorf("扩端口缺 %d", p)
		}
	}
}

func TestEndpointSettingsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := LoadEndpointSettings(dir)
	if s.AccountType != "warp" || s.IPPref != "auto" || !s.UseV6 || len(s.Links) != 4 {
		t.Errorf("默认设置错: %+v", s)
	}
	s.AccountType = "zt"
	s.IPPref = "v6"
	s.UseV6 = false
	s.Manual = "1.2.3.4:443"
	s.Subs = []string{"https://example.com/eps.txt"}
	if err := SaveEndpointSettings(dir, s); err != nil {
		t.Fatal(err)
	}
	got := LoadEndpointSettings(dir)
	if got.AccountType != "zt" || got.IPPref != "v6" || got.UseV6 ||
		got.Manual != s.Manual || len(got.Subs) != 1 {
		t.Errorf("设置往返错: %+v", got)
	}

	// 旧版 mode 迁移。
	legacy := `{"accountType":"warp","mode":"v4","manual":"","subs":[],"links":{}}`
	if err := os.WriteFile(filepath.Join(dir, "endpoint.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadEndpointSettings(dir); got.IPPref != "v4" {
		t.Errorf("旧 mode 迁移错: %+v", got)
	}
}

func TestFetchPool(t *testing.T) {
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "203.0.113.10:443")
		fmt.Fprintln(w, "162.159.193.1:443") // 官方段应过滤
		fmt.Fprintln(w, "203.0.113.11:443")
		fmt.Fprintln(w, "203.0.113.12:443")
	}))
	defer relay.Close()
	v6srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "[2606:4700::10]:443")
	}))
	defer v6srv.Close()

	dir := t.TempDir()
	s := defaultEndpointSettings()
	s.Links["relay"] = relay.URL
	s.Links["ipv6"] = v6srv.URL
	s.Manual = "198.51.100.1:443"
	pool := FetchPool(context.Background(), dir, s, true)
	if len(pool.Endpoints) != 5 {
		t.Fatalf("池大小 = %d: %+v (%s)", len(pool.Endpoints), pool.Endpoints, pool.Info)
	}
	if pool.Endpoints[0].Label != "手动" {
		t.Errorf("手动应最前: %+v", pool.Endpoints[0])
	}
	for _, e := range pool.Endpoints {
		if isOfficialHost(e.Host) {
			t.Errorf("官方段漏入池: %+v", e)
		}
	}
	// 缓存已写（不含手动）。
	cache, ok := readEndpointCache(dir)
	if !ok || len(cache.Endpoints) != 4 {
		t.Errorf("端点缓存错: %+v", cache)
	}

	// 缓存命中：无手动、不强制，直接用缓存。
	bgRefreshMu.Lock()
	bgRefreshLast = time.Now() // 抑制后台刷新干扰
	bgRefreshMu.Unlock()
	s.Manual = ""
	pool = FetchPool(context.Background(), dir, s, false)
	if len(pool.Endpoints) != 4 || !strings.Contains(pool.Info, "缓存") {
		t.Errorf("缓存命中错: %+v %s", pool.Endpoints, pool.Info)
	}
	// v4 偏好过滤掉 v6。
	s.IPPref = "v4"
	pool = FetchPool(context.Background(), dir, s, false)
	if len(pool.Endpoints) != 3 {
		t.Errorf("v4 偏好过滤错: %+v", pool.Endpoints)
	}
}

func TestFetchPoolFallbackAndTopUp(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	// 全失败 → 内置快照兜底。
	s := defaultEndpointSettings()
	s.Links["relay"] = deadURL
	s.Links["ipv6"] = deadURL
	s.IPPref = "v4"
	pool := FetchPool(context.Background(), t.TempDir(), s, true)
	if len(pool.Endpoints) != 4 || !strings.Contains(pool.Info, "快照") {
		t.Errorf("快照兜底错: %+v %s", pool.Endpoints, pool.Info)
	}

	// 只拉到 1 条 IPv4 → 补齐到至少 4 条。
	one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "203.0.113.20:443")
	}))
	defer one.Close()
	s.Links["relay"] = one.URL
	pool = FetchPool(context.Background(), t.TempDir(), s, true)
	if countFamily(pool.Endpoints, false) < 4 || !strings.Contains(pool.Info, "补齐") {
		t.Errorf("IPv4 补齐错: %+v %s", pool.Endpoints, pool.Info)
	}
}

func TestPlanCandidates(t *testing.T) {
	old := hasGlobalIPv6
	hasGlobalIPv6 = func() bool { return true }
	defer func() { hasGlobalIPv6 = old }()

	eps := []model.Endpoint{
		{Host: "203.0.113.1", Port: 443, Label: "投稿中继"},
		{Host: "203.0.113.2", Port: 443, Label: "优选"},
		{Host: "2606:4700::2", Port: 443, Label: "IPv6"},
		{Host: "203.0.113.3", Port: 4443, Label: "优选"},
		{Host: "162.159.200.1", Port: 443, Label: "优选"}, // 官方段
		{Host: "198.51.100.9", Port: 443, Label: "手动"},
	}
	manualName := model.EndpointName(eps[5], "H2")
	lastGood := model.EndpointName(eps[1], "H3")
	cands := PlanCandidates(eps, "auto", manualName, lastGood)
	if len(cands) == 0 || cands[0].Name != manualName {
		t.Fatalf("手动指定协议应最前: %+v", cands)
	}
	if cands[1].Endpoint.Host != "198.51.100.9" || cands[1].Proto != "H3" {
		t.Errorf("手动同地址另一协议应紧随: %+v", cands[1])
	}
	if cands[2].Name != lastGood || cands[3].Proto != "H2" {
		t.Errorf("上次成功应随后: %+v", cands[2:4])
	}
	seen := map[string]bool{}
	for _, c := range cands {
		seen[c.Name] = true
		if isOfficialHost(c.Endpoint.Host) {
			t.Errorf("官方段进了候选: %s", c.Name)
		}
		if c.Endpoint.Port == 4443 && c.Proto != "H3" {
			t.Errorf("扩端口变体只应出 H3: %s", c.Name)
		}
	}
	// 交错：投稿中继的 H3 不应在主源 v6 之前抢跑太多——
	// 首波顺序应包含 H2 与 v6。
	firstWave := cands[4:]
	hasH2, hasV6 := false, false
	for _, c := range firstWave[:min(4, len(firstWave))] {
		if c.Proto == "H2" {
			hasH2 = true
		}
		if strings.Contains(c.Endpoint.Host, ":") {
			hasV6 = true
		}
	}
	if !hasH2 || !hasV6 {
		t.Errorf("首波交错缺 H2/v6: %+v", firstWave)
	}

	// auto 且本机无全球 IPv6 → 跳过 v6。
	hasGlobalIPv6 = func() bool { return false }
	for _, c := range PlanCandidates(eps, "auto", "", "") {
		if strings.Contains(c.Endpoint.Host, ":") {
			t.Errorf("无 v6 环境不应规划 v6 候选: %s", c.Name)
		}
	}
	// 显式 v6 偏好尊重用户。
	v6cands := PlanCandidates(eps, "v6", "", "")
	if len(v6cands) != 2 {
		t.Errorf("v6 偏好候选数 = %d: %+v", len(v6cands), v6cands)
	}
}

func TestLastGood(t *testing.T) {
	dir := t.TempDir()
	SaveLastGood(dir, "优选·H3 203.0.113.2:443", 123)
	name, delay := LoadLastGood(dir)
	if name != "优选·H3 203.0.113.2:443" || delay != 123 {
		t.Errorf("LastGood 往返错: %s %d", name, delay)
	}
	SaveLastGood(dir, "官方·H3 162.159.200.1:443", 10)
	if name, _ := LoadLastGood(dir); name != "" {
		t.Errorf("官方段不应记录: %s", name)
	}
}
