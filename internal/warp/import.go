package warp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"

	"homelink/internal/model"
)

// ImportJSON 导入单账户或 {accounts:[...]} 多账户 JSON，兼容
// usque/masque 常见字段别名与密钥编码。同私钥已存在则跳过；
// 多账户时单条失败但已有成功则继续。返回实际新增个数。
func (s *AccountStore) ImportJSON(text, name string, makeCurrent bool) (int, error) {
	candidates, err := importCandidates(text)
	if err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		return 0, fmt.Errorf("导入内容里没有账户")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	existing := make(map[string]bool, len(s.accounts))
	for _, a := range s.accounts {
		existing[a.Account.PrivateKey] = true
	}
	origLen := len(s.accounts)
	origCurrent := s.currentID
	added := 0
	var firstAddedID string
	var lastErr error
	for _, cand := range candidates {
		acct, fileName, created, cerr := normalizeCandidate(cand)
		if cerr != nil {
			lastErr = cerr
			continue
		}
		if existing[acct.PrivateKey] {
			continue
		}
		existing[acct.PrivateKey] = true
		entryName := fileName
		if added == 0 && strings.TrimSpace(name) != "" {
			entryName = strings.TrimSpace(name)
		}
		if entryName == "" {
			entryName = fmt.Sprintf("导入账户 %d", len(s.accounts)+1)
		}
		if created.IsZero() {
			created = time.Now()
		}
		entry := model.AccountEntry{
			ID:        newAccountID(),
			Name:      entryName,
			CreatedAt: created,
			Account:   acct,
		}
		s.accounts = append(s.accounts, entry)
		if firstAddedID == "" {
			firstAddedID = entry.ID
		}
		added++
	}
	if added == 0 {
		if lastErr != nil {
			return 0, lastErr
		}
		return 0, nil // 全部是已存在的重复账户
	}
	if makeCurrent || s.currentID == "" {
		s.currentID = firstAddedID
	}
	if err := s.saveLocked(); err != nil {
		s.accounts = s.accounts[:origLen]
		s.currentID = origCurrent
		return 0, err
	}
	return added, nil
}

// orderedObject 保留 JSON 键序，保证别名查找确定性。
type orderedObject []orderedPair

type orderedPair struct {
	key string
	val any
}

func parseOrderedJSON(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	v, err := readJSONValue(dec)
	if err != nil {
		return nil, err
	}
	// 尾部只允许空白。
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("JSON 尾部有多余内容")
		}
		return nil, err
	}
	return v, nil
}

func readJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		var obj orderedObject
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, _ := ktok.(string)
			val, err := readJSONValue(dec)
			if err != nil {
				return nil, err
			}
			obj = append(obj, orderedPair{key, val})
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := readJSONValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("意外的 JSON 定界符 %q", delim)
	}
}

// importCandidates 拆出候选账户对象：顶层 accounts 数组、顶层数组，
// 或整个文档作为单账户。
func importCandidates(text string) ([]any, error) {
	root, err := parseOrderedJSON(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("导入 JSON 解析失败: %w", err)
	}
	if arr, ok := root.([]any); ok {
		return arr, nil
	}
	if obj, ok := root.(orderedObject); ok {
		for _, p := range obj {
			if normalizeKey(p.key) == "accounts" {
				if arr, ok := p.val.([]any); ok {
					return arr, nil
				}
			}
		}
	}
	return []any{root}, nil
}

func normalizeKey(key string) string {
	key = strings.ToLower(key)
	replacer := strings.NewReplacer("_", "", "-", "", " ", "")
	return replacer.Replace(key)
}

// collectStrings 递归收集全部字符串字段，键名归一化，先到先得。
func collectStrings(v any, out map[string]string) {
	switch t := v.(type) {
	case orderedObject:
		for _, p := range t {
			if s, ok := p.val.(string); ok {
				k := normalizeKey(p.key)
				if _, exists := out[k]; !exists {
					out[k] = s
				}
			}
			collectStrings(p.val, out)
		}
	case []any:
		for _, item := range t {
			collectStrings(item, out)
		}
	}
}

func pickField(fields map[string]string, aliases ...string) string {
	for _, a := range aliases {
		if v := strings.TrimSpace(fields[a]); v != "" {
			return v
		}
	}
	return ""
}

// normalizeCandidate 把一个候选对象归一化为 WarpAccount。
func normalizeCandidate(cand any) (model.WarpAccount, string, time.Time, error) {
	fields := make(map[string]string)
	collectStrings(cand, fields)

	privRaw := pickField(fields, "privatekey", "privkey", "secretkey", "ecprivatekey")
	if privRaw == "" {
		return model.WarpAccount{}, "", time.Time{}, fmt.Errorf("导入账户缺私钥")
	}
	priv, err := normalizePrivateKey(privRaw)
	if err != nil {
		return model.WarpAccount{}, "", time.Time{}, fmt.Errorf("私钥无法识别: %w", err)
	}
	pubRaw := pickField(fields, "peerpublickey", "endpointpubkey", "endpointpublickey", "publickey", "peerpubkey")
	if pubRaw == "" {
		return model.WarpAccount{}, "", time.Time{}, fmt.Errorf("导入账户缺对方公钥")
	}
	pub, err := normalizePublicKey(pubRaw)
	if err != nil {
		return model.WarpAccount{}, "", time.Time{}, fmt.Errorf("对方公钥无法识别: %w", err)
	}
	v4 := cleanIP(pickField(fields, "v4", "ipv4", "addressv4", "clientipv4"), true)
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	v6 := cleanIP(pickField(fields, "v6", "ipv6", "addressv6", "clientipv6"), false)
	name := pickField(fields, "name", "accountname")
	var created time.Time
	if raw := pickField(fields, "createdat", "created"); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			created = t
		}
	}
	return model.WarpAccount{PrivateKey: priv, PublicKey: pub, V4: v4, V6: v6}, name, created, nil
}

// decodeKeyMaterial 把 PEM / hex / base64（四种变体）/ 原始字节
// 统一解成字节。
func decodeKeyMaterial(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, fmt.Errorf("PEM 解码失败")
		}
		return block.Bytes, nil
	}
	compact := strings.Join(strings.Fields(raw), "")
	hexText := strings.TrimPrefix(strings.TrimPrefix(compact, "0x"), "0X")
	if len(hexText) >= 64 && len(hexText)%2 == 0 && isHex(hexText) {
		if decoded, err := hex.DecodeString(hexText); err == nil {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(compact); err == nil && len(decoded) > 0 {
			return decoded, nil
		}
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("不是 PEM/hex/base64")
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return len(s) > 0
}

// normalizePrivateKey 归一化为 base64 SEC1：接受 PEM、base64 SEC1、
// PKCS8（须 ECDSA）、hex、原始 32 字节标量。
func normalizePrivateKey(raw string) (string, error) {
	der, err := decodeKeyMaterial(raw)
	if err != nil {
		return "", err
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return marshalECPrivate(key)
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("PKCS8 私钥不是 ECDSA")
		}
		return marshalECPrivate(key)
	}
	if len(der) == 32 {
		curve := elliptic.P256()
		d := new(big.Int).SetBytes(der)
		if d.Sign() == 0 || d.Cmp(curve.Params().N) >= 0 {
			return "", fmt.Errorf("EC 标量越界")
		}
		x, y := curve.ScalarBaseMult(der)
		key := &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
			D:         d,
		}
		return marshalECPrivate(key)
	}
	return "", fmt.Errorf("私钥字节无法解析（%d 字节）", len(der))
}

func marshalECPrivate(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// normalizePublicKey 归一化为 base64 SPKI DER：接受 PEM SPKI、
// base64 SPKI、65 字节未压缩 / 33 字节压缩 EC 点。
func normalizePublicKey(raw string) (string, error) {
	der, err := decodeKeyMaterial(raw)
	if err != nil {
		return "", err
	}
	if parsed, err := x509.ParsePKIXPublicKey(der); err == nil {
		if _, ok := parsed.(*ecdsa.PublicKey); !ok {
			return "", fmt.Errorf("SPKI 公钥不是 ECDSA")
		}
		return base64.StdEncoding.EncodeToString(der), nil
	}
	curve := elliptic.P256()
	var x, y *big.Int
	switch {
	case len(der) == 65 && der[0] == 0x04:
		x, y = elliptic.Unmarshal(curve, der)
	case len(der) == 33 && (der[0] == 0x02 || der[0] == 0x03):
		x, y = elliptic.UnmarshalCompressed(curve, der)
	}
	if x == nil || y == nil {
		return "", fmt.Errorf("公钥字节无法解析（%d 字节）", len(der))
	}
	spki, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: curve, X: x, Y: y})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(spki), nil
}

// cleanIP 剥前缀长度并校验地址族；不合法返回空串。
func cleanIP(raw string, wantV4 bool) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "/"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.Trim(raw, "[]")
	ip := net.ParseIP(raw)
	if ip == nil {
		return ""
	}
	isV4 := ip.To4() != nil
	if wantV4 != isV4 {
		return ""
	}
	return ip.String()
}
