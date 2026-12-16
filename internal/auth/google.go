package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IDTokenClaims 是已验签的谷歌 ID token 载荷。
type IDTokenClaims struct {
	Sub           string
	Email         string
	EmailVerified bool
	Nonce         string
	Issuer        string
	Audience      string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

var errInvalidIDToken = errors.New("谷歌登录凭证校验失败，请重新登录")

// GoogleVerifier 校验谷歌 ID token（RS256 + JWKS）。
// JWKS 有缓存；遇到未知 kid 时强制刷新一次（谷歌轮换密钥）。
// HTTPClient / JWKSURL 可注入以便测试。
type GoogleVerifier struct {
	ClientID   string
	HTTPClient *http.Client
	JWKSURL    string
	Now        func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

// NewGoogleVerifier 用配置构造校验器。
func NewGoogleVerifier(cfg Config) *GoogleVerifier {
	cfg = cfg.normalized()
	return &GoogleVerifier{
		ClientID:   cfg.GoogleClientID,
		HTTPClient: cfg.HTTPClient,
		JWKSURL:    cfg.JWKSURL,
		Now:        cfg.Now,
	}
}

func (v *GoogleVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

type idTokenHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type idTokenPayload struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	Nonce         string          `json:"nonce"`
	IssuedAt      flexTime        `json:"iat"`
	ExpiresAt     flexTime        `json:"exp"`
}

// Verify 校验 ID token 的签名与 iss/aud/exp/iat/nonce/email_verified/sub/email。
// expectedNonce 为空时不校验 nonce（refresh 换来的 token 没有 nonce）。
// 错误不包含 token 内容。
func (v *GoogleVerifier) Verify(ctx context.Context, idToken, expectedNonce string) (IDTokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) != 3 {
		return IDTokenClaims{}, errInvalidIDToken
	}
	headerRaw, err := decodeSegment(parts[0])
	if err != nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	var header idTokenHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil ||
		header.Alg != "RS256" || header.Kid == "" ||
		(header.Typ != "" && !strings.EqualFold(header.Typ, "JWT")) {
		return IDTokenClaims{}, errInvalidIDToken
	}
	key, err := v.keyFor(ctx, header.Kid)
	if err != nil || key == nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	payloadRaw, err := decodeSegment(parts[1])
	if err != nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	var p idTokenPayload
	if err := json.Unmarshal(payloadRaw, &p); err != nil {
		return IDTokenClaims{}, errInvalidIDToken
	}
	now := v.now()
	if p.Iss != "https://accounts.google.com" && p.Iss != "accounts.google.com" {
		return IDTokenClaims{}, errInvalidIDToken
	}
	audiences := parseAudience(p.Aud)
	audOK := false
	for _, aud := range audiences {
		if aud == v.ClientID && v.ClientID != "" {
			audOK = true
		}
	}
	if !audOK || (p.Azp != "" && p.Azp != v.ClientID) {
		return IDTokenClaims{}, errInvalidIDToken
	}
	if strings.TrimSpace(p.Sub) == "" || strings.TrimSpace(p.Email) == "" ||
		!parseEmailVerified(p.EmailVerified) {
		return IDTokenClaims{}, errInvalidIDToken
	}
	if p.IssuedAt.Time == nil || p.ExpiresAt.Time == nil ||
		!p.ExpiresAt.Time.After(now.Add(-clockSkew)) ||
		p.IssuedAt.Time.After(now.Add(clockSkew)) ||
		!p.ExpiresAt.Time.After(*p.IssuedAt.Time) {
		return IDTokenClaims{}, errInvalidIDToken
	}
	if expectedNonce != "" && p.Nonce != expectedNonce {
		return IDTokenClaims{}, errInvalidIDToken
	}
	return IDTokenClaims{
		Sub:           p.Sub,
		Email:         p.Email,
		EmailVerified: true,
		Nonce:         p.Nonce,
		Issuer:        p.Iss,
		Audience:      v.ClientID,
		IssuedAt:      *p.IssuedAt.Time,
		ExpiresAt:     *p.ExpiresAt.Time,
	}, nil
}

func parseAudience(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	return nil
}

func parseEmailVerified(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "true" {
		return true
	}
	if unquoted, err := strconv.Unquote(s); err == nil {
		return unquoted == "true"
	}
	return false
}

// keyFor 取 kid 对应公钥：缓存命中且未过期直接用；
// 未知 kid 或缓存过期时刷新 JWKS；刷新失败时若缓存里有该 kid 则用旧的。
func (v *GoogleVerifier) keyFor(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	cached := v.keys[kid]
	fresh := !v.fetchedAt.IsZero() && v.now().Sub(v.fetchedAt) < jwksCacheTTL
	v.mu.Unlock()
	if cached != nil && fresh {
		return cached, nil
	}
	keys, err := v.fetchJWKS(ctx)
	if err != nil {
		if cached != nil {
			return cached, nil
		}
		return nil, err
	}
	v.mu.Lock()
	v.keys = keys
	v.fetchedAt = v.now()
	key := v.keys[kid]
	v.mu.Unlock()
	if key == nil {
		return nil, errInvalidIDToken
	}
	return key, nil
}

type jwksDocument struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func (v *GoogleVerifier) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	url := v.JWKSURL
	if url == "" {
		url = DefaultJWKSURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, unreachableKind(stageVerify, "bad_response")
	}
	req.Header.Set("Accept", "application/json")
	client := v.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, unreachable(stageVerify, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, unreachableKind(stageVerify, "http_5xx")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, unreachable(stageVerify, err)
	}
	var doc jwksDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, unreachableKind(stageVerify, "bad_response")
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			continue
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		n := new(big.Int).SetBytes(nBytes)
		if e < 3 || n.Sign() <= 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	if len(keys) == 0 {
		return nil, unreachableKind(stageVerify, "bad_response")
	}
	return keys, nil
}

// parseTokenExpiry 只读 ID token 的 exp（不验签），
// 用于判断存量 token 是否还值得发给后台；解析不了返回零值。
func parseTokenExpiry(idToken string) time.Time {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payloadRaw, err := decodeSegment(parts[1])
	if err != nil {
		return time.Time{}
	}
	var p struct {
		ExpiresAt flexTime `json:"exp"`
	}
	if err := json.Unmarshal(payloadRaw, &p); err != nil || p.ExpiresAt.Time == nil {
		return time.Time{}
	}
	return *p.ExpiresAt.Time
}
