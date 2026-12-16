package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// AssertionClaims 是后台签发的登录断言载荷（已验签）。
type AssertionClaims struct {
	Sub                   string
	Email                 string
	Status                string
	Plan                  string
	SubscriptionExpiresAt *time.Time
	IssuedAt              time.Time
	ExpiresAt             time.Time
}

type assertionHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type assertionPayload struct {
	Iss                   string   `json:"iss"`
	Sub                   string   `json:"sub"`
	Email                 string   `json:"email"`
	Status                string   `json:"status"`
	Plan                  string   `json:"plan"`
	SubscriptionExpiresAt flexTime `json:"subscription_expires_at"`
	IssuedAt              flexTime `json:"iat"`
	ExpiresAt             flexTime `json:"exp"`
}

func decodeSegment(s string) ([]byte, error) {
	if data, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// VerifyAssertion 校验后台断言：b64url(header).b64url(payload).b64url(sig)，
// header 须 alg=EdDSA、typ=HLSESSION；payload 须 iss=homelink-backend、
// status=approved、sub/email 非空、iat/exp 合理（exp=iat+7 天内）、
// 订阅未到期。公钥可注入以便测试。错误不包含断言内容。
func VerifyAssertion(assertion string, pub ed25519.PublicKey, now time.Time) (AssertionClaims, error) {
	if len(pub) != ed25519.PublicKeySize {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	parts := strings.Split(strings.TrimSpace(assertion), ".")
	if len(parts) != 3 {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	headerRaw, err := decodeSegment(parts[0])
	if err != nil {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	var header assertionHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil ||
		header.Alg != "EdDSA" || header.Typ != "HLSESSION" {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	sig, err := decodeSegment(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	payloadRaw, err := decodeSegment(parts[1])
	if err != nil {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	var p assertionPayload
	if err := json.Unmarshal(payloadRaw, &p); err != nil {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	if p.Iss != assertionIssuer || p.Status != StatusApproved ||
		strings.TrimSpace(p.Sub) == "" || strings.TrimSpace(p.Email) == "" ||
		p.IssuedAt.Time == nil || p.ExpiresAt.Time == nil {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	iat, exp := *p.IssuedAt.Time, *p.ExpiresAt.Time
	if !exp.After(iat) || exp.Sub(iat) > assertionMaxLifetime+clockSkew ||
		iat.After(now.Add(clockSkew)) || !exp.After(now) {
		return AssertionClaims{}, errors.New(reasonInvalidAssertion)
	}
	if p.SubscriptionExpiresAt.Time != nil && !p.SubscriptionExpiresAt.Time.After(now) {
		return AssertionClaims{}, errors.New(reasonSubscriptionExpired)
	}
	return AssertionClaims{
		Sub:                   p.Sub,
		Email:                 p.Email,
		Status:                p.Status,
		Plan:                  p.Plan,
		SubscriptionExpiresAt: p.SubscriptionExpiresAt.Time,
		IssuedAt:              iat,
		ExpiresAt:             exp,
	}, nil
}

// flexTime 容忍后台时间字段的多种写法：RFC3339 字符串、
// Unix 秒 / 毫秒数字、数字字符串、null / 空串。
type flexTime struct {
	Time *time.Time
}

func (f *flexTime) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "null" || s == `""` || s == "" {
		f.Time = nil
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		str = strings.TrimSpace(str)
		if str == "" {
			f.Time = nil
			return nil
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05Z07:00",
			"2006-01-02",
		} {
			if t, err := time.Parse(layout, str); err == nil {
				t = t.UTC()
				f.Time = &t
				return nil
			}
		}
		if n, err := strconv.ParseInt(str, 10, 64); err == nil {
			t := unixFlex(n)
			f.Time = &t
			return nil
		}
		return errors.New("时间格式无法识别")
	}
	var n float64
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	t := unixFlex(int64(n))
	f.Time = &t
	return nil
}

func unixFlex(n int64) time.Time {
	// 13 位左右按毫秒处理，其余按秒。
	if n > 1_000_000_000_000 || n < -1_000_000_000_000 {
		return time.UnixMilli(n).UTC()
	}
	return time.Unix(n, 0).UTC()
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}
