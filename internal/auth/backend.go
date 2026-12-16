package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// SessionResponse 是后台 POST /v1/session 的判定结果。
// HTTPStatus 保留原始状态码：pending/approved 为 200，
// disabled/subscription_expired 为 403，ID token 无效为 401。
type SessionResponse struct {
	HTTPStatus            int
	Status                string
	Email                 string
	Plan                  string
	SubscriptionExpiresAt *time.Time
	Assertion             string
	AssertionExpiresAt    *time.Time
}

type sessionResponseBody struct {
	Status                string   `json:"status"`
	Email                 string   `json:"email"`
	Plan                  string   `json:"plan"`
	SubscriptionExpiresAt flexTime `json:"subscription_expires_at"`
	Assertion             string   `json:"assertion"`
	AssertionExpiresAt    flexTime `json:"assertion_expires_at"`
}

// BackendClient 是后台会话接口客户端。HTTPClient 可注入以便测试。
type BackendClient struct {
	BackendURL string
	Platform   string
	HTTPClient *http.Client
}

// NewBackendClient 用配置构造后台客户端。
func NewBackendClient(cfg Config) *BackendClient {
	cfg = cfg.normalized()
	return &BackendClient{
		BackendURL: cfg.BackendURL,
		Platform:   cfg.Platform,
		HTTPClient: cfg.HTTPClient,
	}
}

// Session 把谷歌 ID token 交给后台判定账号状态。
// 200 / 401 / 403 且响应可解析时返回 SessionResponse（error 为 nil），
// 由调用方按 Status 处理；网络失败、5xx、响应不可解析时返回
// ErrUnreachable 类错误，调用方据此走离线宽限。错误不包含 ID token。
func (c *BackendClient) Session(ctx context.Context, idToken string) (SessionResponse, error) {
	if strings.TrimSpace(idToken) == "" {
		return SessionResponse{}, errors.New(reasonLoginExpired)
	}
	body, err := json.Marshal(map[string]string{
		"id_token": idToken,
		"platform": NormalizePlatform(c.Platform),
	})
	if err != nil {
		return SessionResponse{}, unreachableKind(stageBackend, "bad_response")
	}
	cfg := Config{BackendURL: c.BackendURL}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.sessionURL(), bytes.NewReader(body))
	if err != nil {
		return SessionResponse{}, unreachableKind(stageBackend, "bad_response")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := c.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return SessionResponse{}, unreachable(stageBackend, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return SessionResponse{}, unreachable(stageBackend, err)
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusUnauthorized, http.StatusForbidden:
	default:
		return SessionResponse{}, unreachableKind(stageBackend, "http_5xx")
	}
	var parsed sessionResponseBody
	if err := json.Unmarshal(data, &parsed); err != nil {
		// 401 即使响应体不可解析也明确是 token 无效；
		// 200/403 解析不了则按联系不上处理，走离线宽限不误报。
		if resp.StatusCode == http.StatusUnauthorized {
			return SessionResponse{HTTPStatus: resp.StatusCode, Status: "invalid"}, nil
		}
		return SessionResponse{}, unreachableKind(stageBackend, "bad_response")
	}
	status := strings.TrimSpace(parsed.Status)
	if resp.StatusCode == http.StatusUnauthorized && status == "" {
		status = "invalid"
	}
	return SessionResponse{
		HTTPStatus:            resp.StatusCode,
		Status:                status,
		Email:                 strings.TrimSpace(parsed.Email),
		Plan:                  strings.TrimSpace(parsed.Plan),
		SubscriptionExpiresAt: parsed.SubscriptionExpiresAt.Time,
		Assertion:             strings.TrimSpace(parsed.Assertion),
		AssertionExpiresAt:    parsed.AssertionExpiresAt.Time,
	}, nil
}
