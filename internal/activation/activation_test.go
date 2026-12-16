package activation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestValidCodeAndWhitespaceTolerance(t *testing.T) {
	pub, priv := testKeyPair(t)
	now := time.Unix(1_800_000_000, 0)
	code, err := SignCode(priv, Payload{ID: "abc123", Name: "小明", Issued: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "HL1.") {
		t.Fatalf("激活码应以 HL1. 开头：%s", code)
	}
	p, err := ParseAndVerifyWithKey(code, pub, now)
	if err != nil {
		t.Fatalf("有效码应通过：%v", err)
	}
	if p.ID != "abc123" || p.Name != "小明" || p.Exp != 0 {
		t.Fatalf("载荷不对：%+v", p)
	}
	// 粘贴时带空格/换行/制表符也要能用。
	messy := "  " + code[:10] + " \n\t" + code[10:30] + "\r\n " + code[30:] + "  \n"
	p2, err := ParseAndVerifyWithKey(messy, pub, now)
	if err != nil || p2.ID != "abc123" {
		t.Fatalf("带空白的激活码应通过：%v %+v", err, p2)
	}
}

func TestTamperedAndForgedCodeRejected(t *testing.T) {
	pub, priv := testKeyPair(t)
	now := time.Unix(1_800_000_000, 0)
	code, _ := SignCode(priv, Payload{ID: "abc123", Name: "小明", Issued: now.Unix()})

	// 改载荷一个字符（名字冒充）。
	parts := strings.Split(code, ".")
	tampered := "HL1." + flipFirst(parts[1]) + "." + parts[2]
	if _, err := ParseAndVerifyWithKey(tampered, pub, now); err == nil {
		t.Fatal("篡改载荷应被拒绝")
	}
	// 改签名一个字符。
	tamperedSig := "HL1." + parts[1] + "." + flipFirst(parts[2])
	if _, err := ParseAndVerifyWithKey(tamperedSig, pub, now); err == nil {
		t.Fatal("篡改签名应被拒绝")
	}
	// 别人自己生成的钥匙签的码（伪造）。
	_, otherPriv := testKeyPair(t)
	forged, _ := SignCode(otherPriv, Payload{ID: "abc123", Name: "小明", Issued: now.Unix()})
	if _, err := ParseAndVerifyWithKey(forged, pub, now); err == nil {
		t.Fatal("非发布者私钥签的码应被拒绝")
	}
	// 格式错误。
	for _, bad := range []string{"", "  ", "hello", "HL1.only", "HL2." + parts[1] + "." + parts[2]} {
		if _, err := ParseAndVerifyWithKey(bad, pub, now); err == nil {
			t.Fatalf("格式错误应被拒绝：%q", bad)
		}
	}
}

func flipFirst(s string) string {
	b := []byte(s)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func TestExpiredCodeRejected(t *testing.T) {
	pub, priv := testKeyPair(t)
	now := time.Unix(1_800_000_000, 0)
	code, _ := SignCode(priv, Payload{
		ID: "old1", Name: "小明", Issued: now.Unix() - 86400, Exp: now.Unix() - 1,
	})
	p, err := ParseAndVerifyWithKey(code, pub, now)
	if err == nil || !strings.Contains(err.Error(), "已过期") {
		t.Fatalf("过期码应被拒绝并说明：%v", err)
	}
	if !p.Expired(now) {
		t.Fatal("Expired 应为 true")
	}
	// 未过期。
	code2, _ := SignCode(priv, Payload{
		ID: "ok1", Name: "小明", Issued: now.Unix(), Exp: now.Unix() + 86400,
	})
	if _, err := ParseAndVerifyWithKey(code2, pub, now); err != nil {
		t.Fatalf("未过期码应通过：%v", err)
	}
}

func TestRevokedListVerifyAndMembership(t *testing.T) {
	pub, priv := testKeyPair(t)
	list := SignRevoked(priv, RevokedList{
		Version: 1, Updated: "2026-12-16T02:00:00Z",
		Revoked: []string{"id-b", "id-a"},
	})
	data, _ := json.Marshal(list)
	parsed, err := ParseRevokedWithKey(data, pub)
	if err != nil {
		t.Fatalf("有效名单应通过验签：%v", err)
	}
	if !parsed.IsRevoked("id-a") || !parsed.IsRevoked("id-b") || parsed.IsRevoked("id-c") {
		t.Fatalf("停用判定不对：%+v", parsed)
	}
	if set := parsed.RevokedSet(); !set["id-a"] || set["id-c"] {
		t.Fatalf("RevokedSet 不对：%v", set)
	}

	// 篡改名单（偷偷加一个 id）验签应失败。
	var tampered RevokedList
	_ = json.Unmarshal(data, &tampered)
	tampered.Revoked = append(tampered.Revoked, "id-c")
	bad, _ := json.Marshal(tampered)
	if _, err := ParseRevokedWithKey(bad, pub); err == nil {
		t.Fatal("篡改停用名单应验签失败")
	}
	// 别人钥匙签的名单。
	_, otherPriv := testKeyPair(t)
	forged := SignRevoked(otherPriv, RevokedList{
		Version: 1, Updated: "2026-12-16T02:00:00Z", Revoked: []string{"id-a"},
	})
	forgedData, _ := json.Marshal(forged)
	if _, err := ParseRevokedWithKey(forgedData, pub); err == nil {
		t.Fatal("非发布者签的名单应被拒绝")
	}
	// 空名单。
	empty := SignRevoked(priv, RevokedList{Version: 1, Updated: "2026-12-16T02:00:00Z"})
	emptyData, _ := json.Marshal(empty)
	parsedEmpty, err := ParseRevokedWithKey(emptyData, pub)
	if err != nil || len(parsedEmpty.Revoked) != 0 || parsedEmpty.IsRevoked("id-a") {
		t.Fatalf("空名单应通过且无人被停用：%v %+v", err, parsedEmpty)
	}
}

func TestEmbeddedPublicKeyValid(t *testing.T) {
	if len(PublicKey()) != ed25519.PublicKeySize {
		t.Fatal("嵌入公钥应为 32 字节")
	}
	if !strings.HasPrefix(RevokedURL, "https://raw.githubusercontent.com/liu0615j/HomeLink/") {
		t.Fatalf("停用名单地址不对：%s", RevokedURL)
	}
}
