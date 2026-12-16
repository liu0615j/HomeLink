// Package activation 实现 HomeLink 的注册激活：
// Ed25519 签名激活码在本机离线验签，停用名单从 GitHub 拉取并验签。
// 私钥只在发布者本机（仓库外），这里只有公钥。
package activation

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// PublicKeyBase64 是发布者公钥（标准 base64，32 字节 Ed25519 公钥）。
const PublicKeyBase64 = "z3rdP6doxYSjxRz1ab4/7jE+MoxjxXIJKT3zOKlAUok="

// RevokedURL 是公开停用名单地址。App 只拉取这个文件，不发送激活码。
const RevokedURL = "https://raw.githubusercontent.com/liu0615j/HomeLink/main/activation/revoked.json"

// Payload 是激活码载荷。
type Payload struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Issued int64  `json:"issued"`
	Exp    int64  `json:"exp"` // 0 = 不过期
}

// PublicKey 返回嵌入的发布者公钥。
func PublicKey() ed25519.PublicKey {
	key, err := base64.StdEncoding.DecodeString(PublicKeyBase64)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(key)
}

// NormalizeCode 去掉输入里的全部空白（空格/换行/制表符），容忍粘贴变形。
func NormalizeCode(code string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, code)
}

func decodeSegment(s string) ([]byte, error) {
	if data, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// SignCode 用私钥签发激活码。App 本身不用（没有私钥），
// 供测试与发布者工具复用同一格式。
func SignCode(priv ed25519.PrivateKey, p Payload) (string, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, append([]byte("homelink-activation-v1\x00"), body...))
	enc := base64.RawURLEncoding
	return "HL1." + enc.EncodeToString(body) + "." + enc.EncodeToString(sig), nil
}

// ParseAndVerify 验签并解析激活码（用嵌入公钥），同时检查过期。
func ParseAndVerify(code string) (Payload, error) {
	return ParseAndVerifyWithKey(code, PublicKey(), time.Now())
}

// ParseAndVerifyWithKey 是可测版本：指定公钥与当前时间。
func ParseAndVerifyWithKey(code string, pub ed25519.PublicKey, now time.Time) (Payload, error) {
	var p Payload
	normalized := NormalizeCode(code)
	if normalized == "" {
		return p, errors.New("请先输入激活码")
	}
	parts := strings.Split(normalized, ".")
	if len(parts) != 3 || parts[0] != "HL1" {
		return p, errors.New("激活码格式不对，请检查有没有复制完整（应以 HL1. 开头）")
	}
	body, err := decodeSegment(parts[1])
	if err != nil {
		return p, errors.New("激活码格式不对，请检查有没有复制完整")
	}
	sig, err := decodeSegment(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return p, errors.New("激活码格式不对，请检查有没有复制完整")
	}
	if len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, append([]byte("homelink-activation-v1\x00"), body...), sig) {
		return p, errors.New("激活码无效：不是发布者发放的，或已被改动")
	}
	if err := json.Unmarshal(body, &p); err != nil || p.ID == "" || p.Name == "" {
		return Payload{}, errors.New("激活码无效：内容不完整")
	}
	if p.Exp != 0 && now.Unix() > p.Exp {
		return p, fmt.Errorf("这个激活码已过期（到期 %s），请找发布者重新领取",
			time.Unix(p.Exp, 0).Format("2006-01-02"))
	}
	return p, nil
}

// Expired 判断载荷在给定时间是否已过期（0 = 不过期）。
func (p Payload) Expired(now time.Time) bool {
	return p.Exp != 0 && now.Unix() > p.Exp
}

// RevokedList 是公开停用名单（仓库 activation/revoked.json）。
type RevokedList struct {
	Version   int      `json:"version"`
	Updated   string   `json:"updated"`
	Revoked   []string `json:"revoked"`
	Signature string   `json:"signature"`
}

// RevokedCanonical 是停用名单签名覆盖的规范化内容。
func RevokedCanonical(version int, updated string, revoked []string) []byte {
	sorted := append([]string(nil), revoked...)
	sort.Strings(sorted)
	return []byte(fmt.Sprintf("homelink-revoked-v1\n%d\n%s\n%s",
		version, updated, strings.Join(sorted, "\n")))
}

// SignRevoked 用私钥给停用名单签名（发布者工具/测试用）。
func SignRevoked(priv ed25519.PrivateKey, list RevokedList) RevokedList {
	if list.Revoked == nil {
		list.Revoked = []string{}
	}
	sig := ed25519.Sign(priv, RevokedCanonical(list.Version, list.Updated, list.Revoked))
	list.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return list
}

// ParseRevoked 解析并验签停用名单（用嵌入公钥）。验签不过返回错误，调用方应忽略该名单。
func ParseRevoked(data []byte) (RevokedList, error) {
	return ParseRevokedWithKey(data, PublicKey())
}

// ParseRevokedWithKey 是可测版本。
func ParseRevokedWithKey(data []byte, pub ed25519.PublicKey) (RevokedList, error) {
	var list RevokedList
	if err := json.Unmarshal(data, &list); err != nil {
		return list, errors.New("停用名单不是有效 JSON")
	}
	if list.Version != 1 {
		return list, fmt.Errorf("停用名单版本不支持：%d", list.Version)
	}
	sig, err := decodeSegment(list.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return list, errors.New("停用名单签名格式不对")
	}
	if len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, RevokedCanonical(list.Version, list.Updated, list.Revoked), sig) {
		return list, errors.New("停用名单验签失败，已忽略")
	}
	if list.Revoked == nil {
		list.Revoked = []string{}
	}
	return list, nil
}

// IsRevoked 判断 id 是否在停用名单里。
func (l RevokedList) IsRevoked(id string) bool {
	for _, r := range l.Revoked {
		if r == id {
			return true
		}
	}
	return false
}

// RevokedSet 把名单转成集合方便查询。
func (l RevokedList) RevokedSet() map[string]bool {
	set := make(map[string]bool, len(l.Revoked))
	for _, id := range l.Revoked {
		set[id] = true
	}
	return set
}
