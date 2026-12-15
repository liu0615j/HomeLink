package ovpnclient

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"strings"
	"testing"
)

const sampleConfig = `client
dev tun
proto tcp
remote 203.0.113.10 1194
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-128-CBC
auth SHA1
comp-lzo
verb 3
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQKEwd0ZXN0
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIBATANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQKEwd0ZXN0
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA
-----END PRIVATE KEY-----
</key>
`

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig(sampleConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RemoteHost != "203.0.113.10" || cfg.RemotePort != 1194 {
		t.Errorf("remote = %s:%d", cfg.RemoteHost, cfg.RemotePort)
	}
	if cfg.Proto != "tcp" || cfg.Dev != "tun" {
		t.Errorf("proto/dev = %s/%s", cfg.Proto, cfg.Dev)
	}
	if cfg.Cipher != "AES-128-CBC" || cfg.Auth != "SHA1" || !cfg.CompLZO {
		t.Errorf("cipher/auth/comp = %s/%s/%v", cfg.Cipher, cfg.Auth, cfg.CompLZO)
	}
	for name, pem := range map[string][]byte{"ca": cfg.CA, "cert": cfg.Cert, "key": cfg.Key} {
		if !strings.Contains(string(pem), "BEGIN") {
			t.Errorf("%s 块未解析: %q", name, pem)
		}
	}
	if _, err := ParseConfig("client\ndev tun\n"); err == nil {
		t.Error("缺 remote 应报错")
	}
	udp, err := ParseConfig("remote example.com 443 udp\nproto udp4\n")
	if err != nil || udp.Proto != "udp" || udp.RemotePort != 443 {
		t.Errorf("udp 解析 = %+v, %v", udp, err)
	}
}

// manualPRF 在测试里独立重算 TLS PRF，与实现互验。
func manualPRF(secret []byte, label string, outLen int, seeds ...[]byte) []byte {
	seed := append([]byte(label), bytes.Join(seeds, nil)...)
	half := (len(secret) + 1) / 2
	expand := func(newHash func() interface{ Write([]byte) (int, error) }, s []byte) []byte { return nil }
	_ = expand
	pHash := func(md5Mode bool, s []byte) []byte {
		var out []byte
		a := seed
		for len(out) < outLen {
			var m interface {
				Write([]byte) (int, error)
				Sum([]byte) []byte
			}
			if md5Mode {
				m = hmac.New(md5.New, s)
			} else {
				m = hmac.New(sha1.New, s)
			}
			m.Write(a)
			a = m.Sum(nil)
			if md5Mode {
				m = hmac.New(md5.New, s)
			} else {
				m = hmac.New(sha1.New, s)
			}
			m.Write(a)
			m.Write(seed)
			out = append(out, m.Sum(nil)...)
		}
		return out[:outLen]
	}
	a := pHash(true, secret[:half])
	b := pHash(false, secret[len(secret)-half:])
	out := make([]byte, outLen)
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func TestPRFAndKeyDerivation(t *testing.T) {
	preMaster := bytes.Repeat([]byte{0x11}, 48)
	clientR1 := bytes.Repeat([]byte{0x22}, 32)
	serverR1 := bytes.Repeat([]byte{0x33}, 32)
	clientR2 := bytes.Repeat([]byte{0x44}, 32)
	serverR2 := bytes.Repeat([]byte{0x55}, 32)
	clientSID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	serverSID := []byte{8, 7, 6, 5, 4, 3, 2, 1}

	// PRF 与独立重算一致。
	got := tlsPRF(preMaster, "OpenVPN master secret", 48, clientR1, serverR1)
	want := manualPRF(preMaster, "OpenVPN master secret", 48, clientR1, serverR1)
	if !bytes.Equal(got, want) {
		t.Fatalf("PRF 不一致:\n got %x\nwant %x", got, want)
	}

	block := deriveKeyBlock(preMaster, clientR1, serverR1, clientR2, serverR2, clientSID, serverSID)
	if len(block) != 256 {
		t.Fatalf("key block 长度 %d", len(block))
	}
	// 确定性 + 种子顺序敏感。
	again := deriveKeyBlock(preMaster, clientR1, serverR1, clientR2, serverR2, clientSID, serverSID)
	if !bytes.Equal(block, again) {
		t.Error("派生不确定")
	}
	swappedSeeds := deriveKeyBlock(preMaster, serverR1, clientR1, clientR2, serverR2, clientSID, serverSID)
	if bytes.Equal(block, swappedSeeds) {
		t.Error("种子顺序不应可交换")
	}

	keys, err := keysFromBlock(block, "AES-128-CBC", "SHA1", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.encCipher) != 16 || len(keys.encHMAC) != sha1.Size {
		t.Errorf("密钥长度 cipher=%d hmac=%d", len(keys.encCipher), len(keys.encHMAC))
	}
	if bytes.Equal(keys.encCipher, keys.decCipher) {
		t.Error("收发 cipher 密钥不应相同")
	}
	keys256, err := keysFromBlock(block, "AES-256-CBC", "SHA256", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys256.encCipher) != 32 || len(keys256.encHMAC) != 32 {
		t.Errorf("AES-256/SHA256 密钥长度 cipher=%d hmac=%d", len(keys256.encCipher), len(keys256.encHMAC))
	}
	if _, err := keysFromBlock(block, "AES-256-GCM", "SHA1", false); err == nil {
		t.Error("GCM 应报错不支持")
	}
}

func TestDataChannelRoundTrip(t *testing.T) {
	block := deriveKeyBlock(
		bytes.Repeat([]byte{1}, 48), bytes.Repeat([]byte{2}, 32),
		bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32),
		bytes.Repeat([]byte{5}, 32), []byte{1, 1, 1, 1, 1, 1, 1, 1},
		[]byte{2, 2, 2, 2, 2, 2, 2, 2})
	for _, tc := range []struct {
		cipher, auth string
		comp         bool
		peerID       int32
	}{
		{"AES-128-CBC", "SHA1", false, -1},
		{"AES-128-CBC", "SHA1", true, -1},
		{"AES-256-CBC", "SHA256", true, 7},
	} {
		client, err := keysFromBlock(block, tc.cipher, tc.auth, tc.comp)
		if err != nil {
			t.Fatal(err)
		}
		server := client.swapped()
		payload := []byte{0x45, 0, 0, 40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
		wire, err := client.encryptData(42, tc.peerID, payload)
		if err != nil {
			t.Fatal(err)
		}
		id, got, err := server.decryptData(wire)
		if err != nil {
			t.Fatalf("%s/%s comp=%v 解密失败: %v", tc.cipher, tc.auth, tc.comp, err)
		}
		if id != 42 || !bytes.Equal(got, payload) {
			t.Errorf("往返不一致 id=%d payload=%x", id, got)
		}
		// 反方向。
		wire2, err := server.encryptData(43, -1, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, got2, err := client.decryptData(wire2); err != nil || !bytes.Equal(got2, payload) {
			t.Errorf("反方向往返失败: %v %x", err, got2)
		}
		// 篡改密文应被 HMAC 拦下。
		wire[len(wire)-1] ^= 0xFF
		if _, _, err := server.decryptData(wire); err == nil {
			t.Error("篡改包应校验失败")
		}
	}
}

func TestStripCompressionMarkers(t *testing.T) {
	if out, err := stripCompression(append([]byte{compByteNone}, 0x45, 0x00)); err != nil || len(out) != 2 {
		t.Errorf("未压缩标记直通失败: %x %v", out, err)
	}
	if out, err := stripCompression([]byte{compByteV2Esc, 0, 0x45}); err != nil || len(out) != 1 {
		t.Errorf("stub-v2 未压缩直通失败: %x %v", out, err)
	}
	// LZO1X 字面量流：首字节 17+len，后跟字面量，17,0,0 结尾。
	lit := []byte("hello homelink hello homelink")
	stream := append([]byte{byte(17 + len(lit))}, lit...)
	stream = append(stream, 17, 0, 0)
	out, err := stripCompression(append([]byte{compByteLZO}, stream...))
	if err != nil || !bytes.Equal(out, lit) {
		t.Errorf("LZO 解压失败: %q %v", out, err)
	}
	if _, err := stripCompression([]byte{0x01, 0x02}); err == nil {
		t.Error("未知标记应报错")
	}
}

func TestControlPacketCodec(t *testing.T) {
	p := &ctrlPacket{
		opcode: opControlV1, sessionID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		acks: []uint32{3, 5}, remoteSessionID: [8]byte{8, 7, 6, 5, 4, 3, 2, 1},
		hasRemoteSID: true, packetID: 9, hasPacketID: true,
		payload: []byte("tls-bytes"),
	}
	got, err := decodeCtrlPacket(p.encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.opcode != opControlV1 || got.packetID != 9 ||
		len(got.acks) != 2 || got.acks[0] != 3 || got.acks[1] != 5 ||
		got.sessionID != p.sessionID || got.remoteSessionID != p.remoteSessionID ||
		string(got.payload) != "tls-bytes" {
		t.Errorf("控制包往返不一致: %+v", got)
	}
	ack := &ctrlPacket{opcode: opAckV1, sessionID: p.sessionID,
		acks: []uint32{9}, remoteSessionID: p.remoteSessionID, hasRemoteSID: true}
	gotAck, err := decodeCtrlPacket(ack.encode())
	if err != nil || gotAck.hasPacketID || len(gotAck.acks) != 1 {
		t.Errorf("ack 包往返失败: %+v %v", gotAck, err)
	}
	hr := &ctrlPacket{opcode: opHardResetClientV2, sessionID: p.sessionID,
		packetID: 0, hasPacketID: true}
	wire := hr.encode()
	if wire[0] != opHardResetClientV2<<3 {
		t.Errorf("hard reset 首字节 %x", wire[0])
	}
	if gotHR, err := decodeCtrlPacket(wire); err != nil || gotHR.packetID != 0 {
		t.Errorf("hard reset 往返失败: %+v %v", gotHR, err)
	}
	if _, err := decodeCtrlPacket([]byte{0x20, 0x01}); err == nil {
		t.Error("过短控制包应报错")
	}
	// packet-id 大端序。
	var idb [4]byte
	binary.BigEndian.PutUint32(idb[:], 0x01020304)
	if idb != [4]byte{1, 2, 3, 4} {
		t.Error("大端序异常")
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, id := range []uint32{1, 2, 3, 5, 4, 100} {
		if !w.check(id) {
			t.Errorf("新包 id=%d 应接受", id)
		}
	}
	for _, id := range []uint32{1, 5, 100, 0} {
		if w.check(id) {
			t.Errorf("重放 id=%d 应拒绝", id)
		}
	}
	if !w.check(101) || w.check(101) {
		t.Error("窗口推进后行为异常")
	}
	// 大跳跃后旧包过旧拒绝，跳跃点附近乱序接受。
	if !w.check(1000) {
		t.Error("大跳跃新包应接受")
	}
	if w.check(500) {
		t.Error("过旧包应拒绝")
	}
	if !w.check(999) || w.check(999) {
		t.Error("跳跃后乱序包行为异常")
	}
}

func TestParsePushReply(t *testing.T) {
	msg := "PUSH_REPLY,route-gateway 10.211.0.1,topology subnet,ping 10,ping-restart 120," +
		"ifconfig 10.211.1.6 255.255.255.0,peer-id 3,cipher AES-128-CBC,comp-lzo"
	p := parsePushReply(msg)
	if p.ifconfig.String() != "10.211.1.6" || p.peerID != 3 ||
		p.ping.Seconds() != 10 || p.pingRestart.Seconds() != 120 ||
		p.cipher != "AES-128-CBC" || !p.compLZO {
		t.Errorf("PUSH 解析不一致: %+v", p)
	}
}
