package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// 安卓 Java 壳把 Wi-Fi 私有 IPv4 写进 HL_DATA_DIR/lan-ip.txt，
// Go 侧 net.Interfaces() 被系统限制拿不到时读它兜底。
func TestReadLanIPFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, lanIPFileName)

	// 文件缺失返回空（Windows/iOS 原行为）。
	if got := readLanIPFile(path); got != "" {
		t.Fatalf("文件缺失应返回空，得 %q", got)
	}

	cases := []struct {
		content string
		want    string
	}{
		{"192.168.1.23\n", "192.168.1.23"},
		{" 10.0.0.5 ", "10.0.0.5"},
		{"172.16.3.4", "172.16.3.4"},
		{"172.31.255.254", "172.31.255.254"},
		{"", ""},
		{"不是IP", ""},
		{"192.168.1.999", ""},
		{"8.8.8.8", ""},           // 公网 IP 不采用
		{"172.32.0.1", ""},        // 172 私有段之外
		{"127.0.0.1", ""},         // 回环不采用
		{"169.254.1.1", ""},       // 链路本地不采用
		{"::1", ""},               // IPv6 不采用
		{"192.168.1.2:17890", ""}, // 带端口不采用
	}
	for _, tc := range cases {
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readLanIPFile(path); got != tc.want {
			t.Errorf("readLanIPFile(%q) = %q，应为 %q", tc.content, got, tc.want)
		}
	}
}

func TestLanShareDesktopActive(t *testing.T) {
	cases := []struct {
		name                              string
		on, cfgOn, connected, running, ok bool
		want                              bool
	}{
		{"全满足", true, true, true, true, true, true},
		{"开关开但内核配置没带上（热重载假生效）", true, false, true, true, true, false},
		{"开关关", false, true, true, true, true, false},
		{"未连接", true, true, false, true, true, false},
		{"内核没跑", true, true, true, false, true, false},
		{"未登录放行", true, true, true, true, false, false},
	}
	for _, c := range cases {
		if got := lanShareDesktopActive(c.on, c.cfgOn, c.connected, c.running, c.ok); got != c.want {
			t.Errorf("%s: lanShareDesktopActive=%v want %v", c.name, got, c.want)
		}
	}
}

func TestSetLanShareKernelNotRunningSavesOnly(t *testing.T) {
	a := testApp(t)
	a.android = nil
	note := a.setLanShare(true)
	if !a.lanShareOn() {
		t.Fatal("开关应保存为开")
	}
	if note == "" {
		t.Fatal("应返回说明")
	}
	st := a.lanShareStatus()
	if st["on"] != true || st["active"] != false {
		t.Fatalf("内核没跑时不应报 active: %+v", st)
	}
	a.setLanShare(false)
	if a.lanShareOn() {
		t.Fatal("开关应保存为关")
	}
}
