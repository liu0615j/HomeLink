package diag

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogRingZeroLog(t *testing.T) {
	dir := t.TempDir()
	r := NewLogRing(dir, true)
	r.Logf("第一行")
	r.Logf("第二行")
	if tail := r.Tail(1); !strings.Contains(tail, "第二行") || strings.Contains(tail, "第一行") {
		t.Fatalf("Tail(1) = %q", tail)
	}
	if _, err := os.Stat(filepath.Join(dir, "homelink.log")); !os.IsNotExist(err) {
		t.Fatal("零日志开启时不应有日志文件")
	}
	r.SetZeroLog(false)
	r.Logf("诊断行")
	if _, err := os.Stat(filepath.Join(dir, "homelink.log")); err != nil {
		t.Fatal("诊断模式应写日志文件")
	}
	r.SetZeroLog(true)
	if _, err := os.Stat(filepath.Join(dir, "homelink.log")); !os.IsNotExist(err) {
		t.Fatal("切回零日志应删日志文件")
	}
	if !strings.Contains(r.Tail(10), "诊断行") {
		t.Fatal("内存环应保留当前会话日志")
	}
	r.Close()
	if r.Tail(10) != "" {
		t.Fatal("零日志退出应清内存")
	}
}

func TestLogRingCap(t *testing.T) {
	r := NewLogRing(t.TempDir(), true)
	big := strings.Repeat("x", 300*1024) + "\n尾行\n"
	_, _ = r.Write([]byte(big))
	if got := len(r.Tail(0)); got > ringCap {
		t.Fatalf("内存环超上限：%d", got)
	}
	if !strings.Contains(r.Tail(1), "尾行") {
		t.Fatal("应保留尾部")
	}
}

func TestPrivacyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	zeroLog, guideDone := LoadPrivacy(dir)
	if !zeroLog || guideDone {
		t.Fatalf("缺省应零日志开、引导未完成：%v %v", zeroLog, guideDone)
	}
	if err := SavePrivacy(dir, false, true); err != nil {
		t.Fatal(err)
	}
	zeroLog, guideDone = LoadPrivacy(dir)
	if zeroLog || !guideDone {
		t.Fatalf("往返不一致：%v %v", zeroLog, guideDone)
	}
}

func TestRedact(t *testing.T) {
	secret := "supersecretvalue123"
	text := "key=" + secret + "\n" +
		"Authorization: Bearer abcdef123456\n" +
		`{"private_key":"abc123","token":"xyz"}` + "\n" +
		"https://user:pass123@example.com/sub?token=deadbeef&x=1\n" +
		"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" +
		strings.Repeat("Ab1+", 20) + "\n" +
		`{"id_token":"header.payload.signature","refresh_token":"refresh-secret-value","client_secret":"oauth-secret-value"}` + "\n" +
		"id_token=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart\n"
	out := Redact(text, []string{secret, "short"})
	for _, leaked := range []string{secret, "abcdef123456", "abc123", "pass123", "deadbeef", "BEGIN PRIVATE", "refresh-secret-value", "oauth-secret-value", "eyJhbGciOiJSUzI1NiJ9"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("脱敏泄漏 %q：\n%s", leaked, out)
		}
	}
}

func TestResetDataValidation(t *testing.T) {
	if _, err := ValidateDataDir("/tmp/notlink"); err == nil {
		t.Fatal("不以 link 结尾应拒绝")
	}
	if _, err := ValidateDataDir("/link"); err == nil {
		t.Fatal("过浅应拒绝")
	}
	base := filepath.Join(t.TempDir(), "HomeLink", "link")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"warp-accounts.json", "mihomo-v1.19.34", "endpoints-cache.json", "warp-last-good.json", "config.yaml"} {
		if err := os.WriteFile(filepath.Join(base, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// 符号链接指向外部，重置不得跟随删除外部文件
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("keep"), 0o600)
	_ = os.Symlink(outside, filepath.Join(base, "evil-link"))
	if err := ResetData(base, true); err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"mihomo-v1.19.34", "endpoints-cache.json", "warp-last-good.json"} {
		if _, err := os.Stat(filepath.Join(base, keep)); err != nil {
			t.Fatalf("重置应保留 %s", keep)
		}
	}
	for _, gone := range []string{"warp-accounts.json", "config.yaml", "evil-link"} {
		if _, err := os.Stat(filepath.Join(base, gone)); !os.IsNotExist(err) {
			t.Fatalf("重置应删除 %s", gone)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("不得跟随链接删外部文件")
	}
	if err := ResetData(base, false); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(base)
	if len(entries) != 0 {
		t.Fatalf("卸载应全清，剩 %d", len(entries))
	}
}

func TestBuildReportRedacts(t *testing.T) {
	report := BuildReport(ReportInput{
		Version: "v1", Platform: "windows", AccountCount: 1,
		LogTail: "日志含秘密 mysecretvalue99", Secrets: []string{"mysecretvalue99"},
		RankTotal: 25, StatusJSON: "{}",
	})
	if strings.Contains(report, "mysecretvalue99") {
		t.Fatal("报告泄漏秘密")
	}
	if !strings.Contains(report, "前 10 条") {
		t.Fatal("应注明排名精简")
	}
}
