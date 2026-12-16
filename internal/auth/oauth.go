package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// NewPKCE 生成 PKCE verifier 与 S256 challenge。
func NewPKCE() (verifier, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", errors.New("生成登录校验参数失败，请重试")
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	return verifier, PKCEChallenge(verifier), nil
}

// PKCEChallenge 计算 verifier 的 S256 challenge。
func PKCEChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// NewOAuthState 生成随机 state / nonce（调用方保存并在回调时核对）。
func NewOAuthState() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", errors.New("生成登录校验参数失败，请重试")
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// AuthorizationURL 拼谷歌授权地址：openid email、access_type=offline、
// prompt=consent（保证拿到 refresh token）、PKCE S256。
// redirectURI 由调用方决定（Windows 本机回环、iOS 自定义 scheme 等）。
func (m *Manager) AuthorizationURL(redirectURI, state, nonce, verifier string) (string, error) {
	if err := m.ConfigError(); err != nil {
		return "", err
	}
	if strings.TrimSpace(redirectURI) == "" || state == "" || nonce == "" || verifier == "" {
		return "", errors.New("登录参数不完整，请重新发起登录")
	}
	q := url.Values{}
	q.Set("client_id", m.cfg.GoogleClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid email")
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", PKCEChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	return m.cfg.AuthorizationEndpoint + "?" + q.Encode(), nil
}

// ExchangeCode 用授权码换 token（PKCE）。Windows 需要 client secret
// （env HL_GOOGLE_CLIENT_SECRET），未配置时明确报错，不用假值。
// 错误不包含 code / token / secret。
func (m *Manager) ExchangeCode(ctx context.Context, code, redirectURI, verifier string) (Tokens, error) {
	if err := m.ConfigError(); err != nil {
		return Tokens{}, err
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(redirectURI) == "" || verifier == "" {
		return Tokens{}, errors.New("登录参数不完整，请重新发起登录")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", m.cfg.GoogleClientID)
	form.Set("code_verifier", verifier)
	if err := m.addClientSecret(form); err != nil {
		return Tokens{}, err
	}
	return m.tokenRequest(ctx, form, "")
}

// RefreshTokens 用 refresh token 换新 ID token。
// 谷歌不轮换时响应不带 refresh token，此时保留传入的那个。
func (m *Manager) RefreshTokens(ctx context.Context, refreshToken string) (Tokens, error) {
	if err := m.ConfigError(); err != nil {
		return Tokens{}, err
	}
	if strings.TrimSpace(refreshToken) == "" {
		return Tokens{}, errors.New(reasonLoginExpired)
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", m.cfg.GoogleClientID)
	if err := m.addClientSecret(form); err != nil {
		return Tokens{}, err
	}
	return m.tokenRequest(ctx, form, refreshToken)
}

func (m *Manager) addClientSecret(form url.Values) error {
	if m.cfg.GoogleClientSecret != "" {
		form.Set("client_secret", m.cfg.GoogleClientSecret)
		return nil
	}
	if m.cfg.Platform == PlatformWindows {
		return errors.New("Windows 谷歌登录还没配置好（缺少客户端密钥），暂时不能登录")
	}
	return nil
}

type tokenResponseBody struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
}

var oauthErrorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

func (m *Manager) tokenRequest(ctx context.Context, form url.Values, keepRefreshToken string) (Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		m.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Tokens{}, unreachableKind(stageToken, "bad_response")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := m.cfg.HTTPClient.Do(req)
	if err != nil {
		return Tokens{}, unreachable(stageToken, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return Tokens{}, unreachable(stageToken, err)
	}
	var parsed tokenResponseBody
	_ = json.Unmarshal(data, &parsed)
	if resp.StatusCode != http.StatusOK {
		// 只回传谷歌的错误码（如 invalid_grant），不回传响应原文，
		// 避免把 code / token / secret 带进错误信息。
		code := strings.TrimSpace(parsed.Error)
		if oauthErrorCodePattern.MatchString(code) {
			return Tokens{}, fmt.Errorf("谷歌登录失败（%s），请重新登录", code)
		}
		return Tokens{}, fmt.Errorf("谷歌登录失败（HTTP %d），请重新登录", resp.StatusCode)
	}
	if strings.TrimSpace(parsed.IDToken) == "" {
		return Tokens{}, errors.New("谷歌登录失败（没有返回登录凭证），请重新登录")
	}
	tokens := Tokens{
		IDToken:      parsed.IDToken,
		RefreshToken: parsed.RefreshToken,
		AccessToken:  parsed.AccessToken,
	}
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = keepRefreshToken
	}
	if parsed.ExpiresIn > 0 {
		tokens.ExpiresAt = m.cfg.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	}
	return tokens, nil
}
