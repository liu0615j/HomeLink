package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"homelink/internal/model"
)

// 注册 API 基址依次尝试，任一成功即用。
var registerBases = []string{
	"https://api.cloudflareclient.com",
	"https://api.devices.cloudflare.com",
	"https://edge-client-api.vercel.app",
}

// Register 两步注册一个 WARP MASQUE 账户：先以占位 key 注册拿
// id/token，再 PATCH 换成本机 P-256 公钥并切到 masque 隧道类型。
// name 为空时用 HomeLink。
func Register(ctx context.Context, name string) (model.WarpAccount, error) {
	if strings.TrimSpace(name) == "" {
		name = "HomeLink"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return model.WarpAccount{}, err
	}
	privB64, err := marshalECPrivate(priv)
	if err != nil {
		return model.WarpAccount{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return model.WarpAccount{}, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(spki)

	var lastErr error
	for _, base := range registerBases {
		acct, err := registerAt(ctx, base, name, privB64, pubB64)
		if err == nil {
			return acct, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("注册失败")
	}
	return model.WarpAccount{}, lastErr
}

type registerResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
	} `json:"config"`
}

func registerAt(ctx context.Context, base, name, privB64, pubB64 string) (model.WarpAccount, error) {
	placeholder := make([]byte, 32)
	if _, err := rand.Read(placeholder); err != nil {
		return model.WarpAccount{}, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return model.WarpAccount{}, err
	}
	step1 := map[string]any{
		"key":           base64.StdEncoding.EncodeToString(placeholder),
		"serial_number": base64.StdEncoding.EncodeToString(serial),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format(time.RFC3339),
		"model":         "PC",
		"os_version":    "10",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	}
	var first registerResponse
	if err := registerRequest(ctx, http.MethodPost, base+"/v0a4471/reg", "", step1, 25*time.Second, &first); err != nil {
		return model.WarpAccount{}, err
	}
	if first.ID == "" || first.Token == "" {
		return model.WarpAccount{}, fmt.Errorf("注册响应缺 id/token")
	}

	step2 := map[string]any{
		"key":         pubB64,
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
		"name":        name,
	}
	var second registerResponse
	var patchErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return model.WarpAccount{}, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		patchErr = registerRequest(ctx, http.MethodPatch,
			base+"/v0a4471/reg/"+first.ID, first.Token, step2, 40*time.Second, &second)
		if patchErr == nil {
			break
		}
	}
	if patchErr != nil {
		return model.WarpAccount{}, patchErr
	}

	peerPub := ""
	if len(second.Config.Peers) > 0 {
		peerPub = normalizePeerKey(second.Config.Peers[0].PublicKey)
	}
	v4 := cleanIP(second.Config.Interface.Addresses.V4, true)
	v6 := cleanIP(second.Config.Interface.Addresses.V6, false)
	if peerPub == "" || v4 == "" {
		return model.WarpAccount{}, fmt.Errorf("注册响应不完整（缺对方公钥或 IPv4）")
	}
	return model.WarpAccount{
		PrivateKey: privB64,
		PublicKey:  peerPub,
		V4:         v4,
		V6:         v6,
	}, nil
}

// normalizePeerKey：PEM 则解码取 DER 再 base64，否则原样去空白。
func normalizePeerKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return ""
		}
		return base64.StdEncoding.EncodeToString(block.Bytes)
	}
	return strings.Join(strings.Fields(raw), "")
}

func registerRequest(ctx context.Context, method, url, token string, payload map[string]any, timeout time.Duration, out *registerResponse) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("User-Agent", "WARP for Android")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("注册接口 HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("注册响应解析失败: %w", err)
	}
	return nil
}
