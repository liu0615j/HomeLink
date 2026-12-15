package ovpnclient

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
	"sync"

	lzo "github.com/anchore/go-lzo"
)

// 数据通道压缩标记字节（comp-lzo v1 framing）。
const (
	compByteLZO   = 0x66 // 载荷经 LZO 压缩
	compByteNone  = 0xFA // 载荷未压缩
	compByteV2Esc = 0x50 // stub-v2 转义，后跟 0=未压缩 2=LZO
)

// pingMagic 是 OpenVPN 数据通道 ping 包的固定载荷。
var pingMagic = []byte{
	0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
	0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
}

func cipherKeyLen(name string) (int, error) {
	switch strings.ToUpper(name) {
	case "AES-128-CBC":
		return 16, nil
	case "AES-192-CBC":
		return 24, nil
	case "AES-256-CBC":
		return 32, nil
	case "NONE":
		return 0, nil
	default:
		return 0, fmt.Errorf("不支持的数据通道 cipher %q（仅 AES-128/192/256-CBC）", name)
	}
}

func authHash(name string) (func() hash.Hash, int, error) {
	switch strings.ToUpper(name) {
	case "SHA1":
		return sha1.New, sha1.Size, nil
	case "SHA256":
		return sha256.New, sha256.Size, nil
	case "SHA512":
		return sha512.New, sha512.Size, nil
	case "MD5":
		return md5.New, md5.Size, nil
	case "NONE":
		return nil, 0, nil
	default:
		return nil, 0, fmt.Errorf("不支持的数据通道 auth %q", name)
	}
}

// tlsPRF 是 TLS 1.0 风格 PRF：secret 分两半，MD5 与 SHA1 的 P_hash 异或。
// seed = label || seeds 依次拼接。
func tlsPRF(secret []byte, label string, outLen int, seeds ...[]byte) []byte {
	seed := make([]byte, 0, len(label)+128)
	seed = append(seed, label...)
	for _, s := range seeds {
		seed = append(seed, s...)
	}
	half := (len(secret) + 1) / 2
	s1 := secret[:half]
	s2 := secret[len(secret)-half:]
	a := pHash(md5.New, s1, seed, outLen)
	b := pHash(sha1.New, s2, seed, outLen)
	out := make([]byte, outLen)
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func pHash(newHash func() hash.Hash, secret, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	a := seed
	for len(out) < outLen {
		m := hmac.New(newHash, secret)
		m.Write(a)
		a = m.Sum(nil)
		m2 := hmac.New(newHash, secret)
		m2.Write(a)
		m2.Write(seed)
		out = append(out, m2.Sum(nil)...)
	}
	return out[:outLen]
}

// deriveKeyBlock 按 key-method 2 派生 256 字节密钥材料：
// master = PRF(preMaster, "OpenVPN master secret", clientR1, serverR1)
// block  = PRF(master, "OpenVPN key expansion", clientR2, serverR2,
//
//	clientSessionID, serverSessionID)
//
// block 布局：[0:64] 客户端 cipher、[64:128] 客户端 HMAC、
// [128:192] 服务端 cipher、[192:256] 服务端 HMAC。
func deriveKeyBlock(preMaster, clientR1, serverR1, clientR2, serverR2, clientSID, serverSID []byte) []byte {
	master := tlsPRF(preMaster, "OpenVPN master secret", 48, clientR1, serverR1)
	return tlsPRF(master, "OpenVPN key expansion", 256, clientR2, serverR2, clientSID, serverSID)
}

// dataKeys 是一组已按 cipher/auth 截取长度的数据通道密钥（客户端视角）。
type dataKeys struct {
	cipherName string
	authName   string
	compLZO    bool
	encCipher  []byte
	encHMAC    []byte
	decCipher  []byte
	decHMAC    []byte
}

func keysFromBlock(block []byte, cipherName, authName string, compLZO bool) (*dataKeys, error) {
	if len(block) < 256 {
		return nil, errors.New("密钥材料不足 256 字节")
	}
	ckLen, err := cipherKeyLen(cipherName)
	if err != nil {
		return nil, err
	}
	_, hLen, err := authHash(authName)
	if err != nil {
		return nil, err
	}
	// HMAC 密钥长度等于摘要长度（OpenVPN hmac_ctx_init 行为），
	// 取 64 字节槽位的前 hLen 字节。
	return &dataKeys{
		cipherName: strings.ToUpper(cipherName),
		authName:   strings.ToUpper(authName),
		compLZO:    compLZO,
		encCipher:  append([]byte(nil), block[0:ckLen]...),
		encHMAC:    append([]byte(nil), block[64:64+hLen]...),
		decCipher:  append([]byte(nil), block[128:128+ckLen]...),
		decHMAC:    append([]byte(nil), block[192:192+hLen]...),
	}, nil
}

// swapped 返回对端视角的密钥（测试与自洽校验用）。
func (k *dataKeys) swapped() *dataKeys {
	return &dataKeys{
		cipherName: k.cipherName, authName: k.authName, compLZO: k.compLZO,
		encCipher: k.decCipher, encHMAC: k.decHMAC,
		decCipher: k.encCipher, decHMAC: k.encHMAC,
	}
}

// encryptData 把一个 IP 包（或 ping 载荷）封装为 P_DATA 包。
// peerID >= 0 时用 P_DATA_V2（3 字节 peer id），否则 P_DATA_V1。
func (k *dataKeys) encryptData(packetID uint32, peerID int32, payload []byte) ([]byte, error) {
	plain := make([]byte, 0, 4+1+len(payload)+aes.BlockSize)
	var idb [4]byte
	binary.BigEndian.PutUint32(idb[:], packetID)
	plain = append(plain, idb[:]...)
	if k.compLZO {
		// 主动发送不压缩帧（标记直通），服务端按标记接受。
		plain = append(plain, compByteNone)
	}
	plain = append(plain, payload...)

	var body []byte // IV || ciphertext
	if len(k.encCipher) == 0 {
		body = plain
	} else {
		block, err := aes.NewCipher(k.encCipher)
		if err != nil {
			return nil, err
		}
		pad := aes.BlockSize - len(plain)%aes.BlockSize
		for i := 0; i < pad; i++ {
			plain = append(plain, byte(pad))
		}
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		ct := make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
		body = append(iv, ct...)
	}

	out := make([]byte, 0, 1+4+32+len(body))
	if peerID >= 0 {
		out = append(out, opDataV2<<3)
		out = append(out, byte(peerID>>16), byte(peerID>>8), byte(peerID))
	} else {
		out = append(out, opDataV1<<3)
	}
	if hf, _, _ := authHash(k.authName); hf != nil {
		m := hmac.New(hf, k.encHMAC)
		m.Write(body)
		out = append(out, m.Sum(nil)...)
	}
	out = append(out, body...)
	return out, nil
}

// decryptData 解开一个 P_DATA 包，返回 packet-id 与原始载荷。
func (k *dataKeys) decryptData(pkt []byte) (uint32, []byte, error) {
	if len(pkt) < 1 {
		return 0, nil, errors.New("数据包过短")
	}
	op := pkt[0] >> 3
	rest := pkt[1:]
	switch op {
	case opDataV1:
	case opDataV2:
		if len(rest) < 3 {
			return 0, nil, errors.New("P_DATA_V2 包过短")
		}
		rest = rest[3:]
	default:
		return 0, nil, fmt.Errorf("非数据包 opcode %d", op)
	}
	if hf, hLen, _ := authHash(k.authName); hf != nil {
		if len(rest) < hLen {
			return 0, nil, errors.New("数据包缺少 HMAC")
		}
		want := rest[:hLen]
		body := rest[hLen:]
		m := hmac.New(hf, k.decHMAC)
		m.Write(body)
		if !hmac.Equal(want, m.Sum(nil)) {
			return 0, nil, errors.New("数据包 HMAC 校验失败")
		}
		rest = body
	}
	var plain []byte
	if len(k.decCipher) == 0 {
		plain = rest
	} else {
		if len(rest) < aes.BlockSize*2 || (len(rest)-aes.BlockSize)%aes.BlockSize != 0 {
			return 0, nil, errors.New("数据包密文长度非法")
		}
		block, err := aes.NewCipher(k.decCipher)
		if err != nil {
			return 0, nil, err
		}
		iv, ct := rest[:aes.BlockSize], rest[aes.BlockSize:]
		plain = make([]byte, len(ct))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
		pad := int(plain[len(plain)-1])
		if pad < 1 || pad > aes.BlockSize || pad > len(plain) {
			return 0, nil, errors.New("数据包填充非法")
		}
		for _, b := range plain[len(plain)-pad:] {
			if int(b) != pad {
				return 0, nil, errors.New("数据包填充非法")
			}
		}
		plain = plain[:len(plain)-pad]
	}
	if len(plain) < 4 {
		return 0, nil, errors.New("数据包明文过短")
	}
	packetID := binary.BigEndian.Uint32(plain[:4])
	payload := plain[4:]
	if k.compLZO && len(payload) > 0 {
		out, err := stripCompression(payload)
		if err != nil {
			// 对端可能未启用压缩标记：IP 包直接直通。
			if v := payload[0] >> 4; v == 4 || v == 6 {
				return packetID, append([]byte(nil), payload...), nil
			}
			return 0, nil, err
		}
		payload = out
	}
	return packetID, append([]byte(nil), payload...), nil
}

// stripCompression 处理 comp-lzo / stub 压缩标记。
func stripCompression(payload []byte) ([]byte, error) {
	switch payload[0] {
	case compByteNone:
		return payload[1:], nil
	case compByteLZO:
		dst := make([]byte, 65536)
		n, err := lzo.Decompress(payload[1:], dst)
		if err != nil {
			return nil, fmt.Errorf("LZO 解压失败: %w", err)
		}
		return dst[:n], nil
	case compByteV2Esc:
		if len(payload) < 2 {
			return nil, errors.New("stub-v2 标记不完整")
		}
		switch payload[1] {
		case 0:
			return payload[2:], nil
		case 2:
			dst := make([]byte, 65536)
			n, err := lzo.Decompress(payload[2:], dst)
			if err != nil {
				return nil, fmt.Errorf("LZO 解压失败: %w", err)
			}
			return dst[:n], nil
		default:
			return nil, fmt.Errorf("不支持的 stub-v2 压缩类型 %d", payload[1])
		}
	default:
		return nil, fmt.Errorf("未知压缩标记 0x%02x", payload[0])
	}
}

func isPing(payload []byte) bool { return bytes.Equal(payload, pingMagic) }

// replayWindow 是数据通道 packet-id 防重放滑动窗口（256 位）。
type replayWindow struct {
	mu     sync.Mutex
	seen   bool
	max    uint32
	bitmap [4]uint64 // bit i 表示 max-i 已收到
}

// check 记录并判断 packet-id 是否可接受（新包 true，重放/过旧 false）。
func (w *replayWindow) check(id uint32) bool {
	if id == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.seen {
		w.seen, w.max = true, id
		w.bitmap[0] = 1
		return true
	}
	if id > w.max {
		shift := id - w.max
		if shift >= 256 {
			w.bitmap = [4]uint64{}
		} else {
			// 整体左移 shift 位（bit 位置 = 与 max 的距离）。
			wordShift, bitShift := int(shift/64), uint(shift%64)
			var nb [4]uint64
			for i := 3; i >= 0; i-- {
				var v uint64
				if i-wordShift >= 0 {
					v = w.bitmap[i-wordShift] << bitShift
					if bitShift > 0 && i-wordShift-1 >= 0 {
						v |= w.bitmap[i-wordShift-1] >> (64 - bitShift)
					}
				}
				nb[i] = v
			}
			w.bitmap = nb
		}
		w.max = id
		w.bitmap[0] |= 1
		return true
	}
	diff := w.max - id
	if diff >= 256 {
		return false
	}
	word, bit := diff/64, diff%64
	if w.bitmap[word]&(1<<bit) != 0 {
		return false
	}
	w.bitmap[word] |= 1 << bit
	return true
}
