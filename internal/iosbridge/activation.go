package iosbridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"homelink/internal/activation"
)

// 注册激活：与 Windows/安卓同一套门禁（见 engine/activation.go）。
// 激活码本机离线验签，只向 GitHub 拉公开停用名单（不发送激活码）；
// 拉不到名单时用本机缓存，没有缓存则按激活码本身有效放行，
// 避免 raw 打不开时把正常用户锁死。

// Activate 输入激活码：验签 + 查停用缓存，通过后存数据目录（0600）。
// 返回空串 = 成功，非空 = 中文失败原因。
func Activate(code string) string {
	if err := g.requireConfigured(); err != nil {
		return err.Error()
	}
	payload, err := activation.ParseAndVerifyWithKey(code, currentPubKey(), time.Now())
	if err != nil {
		return err.Error()
	}
	g.actMu.Lock()
	revoked := g.actRevoked[payload.ID]
	g.actMu.Unlock()
	if revoked {
		return reasonRevoked
	}
	data, _ := json.Marshal(map[string]string{"code": activation.NormalizeCode(code)})
	path := filepath.Join(g.dataDir(), activationFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return "保存激活码失败：" + err.Error()
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		return "保存激活码失败：" + err.Error()
	}
	g.actMu.Lock()
	p := payload
	g.actPayload = &p
	g.actReason = ""
	g.actMu.Unlock()
	g.logf("注册激活成功：%s", payload.Name)
	go g.fetchRevoked() // 激活后顺手拉一次最新停用名单
	return ""
}

// IsActivated 当前是否已激活（未过期、未停用）。
func IsActivated() bool {
	ok, _, _ := g.activationStatus()
	return ok
}

// ActivationStatusJSON 返回 {"activated":bool,"name":string,"reason":string}。
func ActivationStatusJSON() string {
	ok, name, reason := g.activationStatus()
	data, _ := json.Marshal(map[string]any{
		"activated": ok, "name": name, "reason": reason,
	})
	return string(data)
}

// activationStatus 每次现算过期与停用，运行中到期/被停用也能及时反映。
func (c *core) activationStatus() (bool, string, string) {
	c.actMu.Lock()
	defer c.actMu.Unlock()
	if c.actPayload == nil {
		reason := c.actReason
		if reason == "" {
			reason = reasonNotActivated
		}
		return false, "", reason
	}
	if c.actRevoked[c.actPayload.ID] {
		return false, c.actPayload.Name, reasonRevoked
	}
	if c.actPayload.Expired(time.Now()) {
		return false, c.actPayload.Name, reasonExpired
	}
	return true, c.actPayload.Name, ""
}

// activationError 未激活/已停用/已过期时返回中文原因，已激活返回 nil。
func (c *core) activationError() error {
	if ok, _, reason := c.activationStatus(); !ok {
		return errors.New(reason)
	}
	return nil
}

// loadActivation 启动时读本机保存的激活码与停用名单缓存。
func (c *core) loadActivation() {
	dir := c.dataDir()
	if data, err := os.ReadFile(filepath.Join(dir, revokedCacheFile)); err == nil {
		if list, err := activation.ParseRevokedWithKey(data, currentPubKey()); err == nil {
			c.actMu.Lock()
			c.actRevoked = list.RevokedSet()
			c.actMu.Unlock()
		}
		// 缓存验签不过就忽略（当作没有缓存），不锁死用户。
	}
	data, err := os.ReadFile(filepath.Join(dir, activationFile))
	if err != nil {
		c.actMu.Lock()
		c.actPayload = nil
		c.actReason = reasonNotActivated
		c.actMu.Unlock()
		return
	}
	var saved struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(data, &saved) != nil || saved.Code == "" {
		c.actMu.Lock()
		c.actPayload = nil
		c.actReason = reasonInvalidSaved
		c.actMu.Unlock()
		return
	}
	payload, err := activation.ParseAndVerifyWithKey(saved.Code, currentPubKey(), time.Now())
	c.actMu.Lock()
	defer c.actMu.Unlock()
	if err != nil {
		if payload.ID != "" { // 过期码保留载荷，状态里能显示是谁的码
			p := payload
			c.actPayload = &p
			c.actReason = reasonExpired
		} else {
			c.actPayload = nil
			c.actReason = reasonInvalidSaved
		}
		return
	}
	p := payload
	c.actPayload = &p
	c.actReason = ""
}

// fetchRevoked 拉取公开停用名单：验签通过才更新内存与缓存；
// 拉不到/验签不过都保留旧缓存。更新后若本机码被停用，立即断开。
func (c *core) fetchRevoked() {
	ctx, cancel := context.WithTimeout(context.Background(), revokedFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, currentRevokedURL(), nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "HomeLink")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return // 拉不到：用缓存/放行，不锁死
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return
	}
	list, err := activation.ParseRevokedWithKey(data, currentPubKey())
	if err != nil {
		c.logf("停用名单验签失败，已忽略：%v", err)
		return
	}
	c.actMu.Lock()
	c.actRevoked = list.RevokedSet()
	c.actMu.Unlock()
	if dir := c.dataDir(); dir != "" {
		path := filepath.Join(dir, revokedCacheFile)
		tmp := path + ".tmp"
		if os.WriteFile(tmp, data, 0o600) == nil {
			_ = os.Chmod(tmp, 0o600)
			_ = os.Rename(tmp, path)
		}
	}
	c.enforceActivation()
}

// enforceActivation 若当前未激活（被停用/过期）但连接开着或正在连，
// 立即断开并阻止再连（与 Windows/安卓一致）。
func (c *core) enforceActivation() {
	ok, _, reason := c.activationStatus()
	if ok {
		return
	}
	c.mu.Lock()
	connected := c.warpOn || c.homeOn || c.starting
	c.mu.Unlock()
	if !connected {
		return
	}
	c.logf("激活状态失效（%s），断开现有连接", reason)
	StopConnection()
	c.mu.Lock()
	c.lastError = reason
	c.phase = "已断开"
	c.mu.Unlock()
}

// activationLoop 后台周期拉停用名单：启动后先拉一次，之后每 2 分钟一次；
// 每轮也检查过期并强制断开。主 App 与扩展进程都跑（各自一份）。
func (c *core) activationLoop() {
	c.fetchRevoked()
	ticker := time.NewTicker(revokedFetchPeriod)
	defer ticker.Stop()
	for range ticker.C {
		c.fetchRevoked()
		c.enforceActivation()
	}
}
