package engine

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

// 注册激活状态。家链免费公开，但连接功能需要发布者发放的激活码；
// 激活码在本机离线验签，只向 GitHub 拉取公开停用名单（不发送激活码）。
// 拉不到名单时用本机缓存；没有缓存则按激活码本身有效放行，
// 避免国内 raw 打不开时把正常用户（含发布者自己）锁死。

// activationPubKey 默认是嵌入的发布者公钥；变量形式方便测试换成测试钥匙。
var activationPubKey = activation.PublicKey()

const (
	activationFile      = "activation.json"
	revokedCacheFile    = "revoked-cache.json"
	revokedFetchPeriod  = 2 * time.Minute
	revokedFetchTimeout = 8 * time.Second
)

const (
	reasonNotActivated = "尚未注册激活：家链免费公开，但需要先输入发布者发放的激活码才能连接。没有激活码请找发布者领取"
	reasonRevoked      = "这个激活码已被发布者停用，不能再连接。如有疑问请联系发布者"
	reasonExpired      = "这个激活码已过期，请找发布者重新领取"
	reasonInvalidSaved = "本机保存的激活码无效，请重新输入发布者发放的激活码"
)

// activationStatus 返回当前激活状态（activated/name/reason）。
// 每次现算过期与停用，运行中到期/被停用也能及时反映。
func (a *App) activationStatus() (bool, string, string) {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	if a.actPayload == nil {
		reason := a.actReason
		if reason == "" {
			reason = reasonNotActivated
		}
		return false, "", reason
	}
	if a.actRevoked[a.actPayload.ID] {
		return false, a.actPayload.Name, reasonRevoked
	}
	if a.actPayload.Expired(time.Now()) {
		return false, a.actPayload.Name, reasonExpired
	}
	return true, a.actPayload.Name, ""
}

// activationError 未激活/已停用/已过期时返回中文原因，已激活返回 nil。
func (a *App) activationError() error {
	if ok, _, reason := a.activationStatus(); !ok {
		return errors.New(reason)
	}
	return nil
}

// requireActivation HTTP 门禁：未激活时写 403 + 中文原因并返回 false。
func (a *App) requireActivation(w http.ResponseWriter) bool {
	if err := a.activationError(); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return false
	}
	return true
}

// loadActivation 启动时读本机保存的激活码与停用名单缓存。
func (a *App) loadActivation() {
	// 先读停用缓存，激活判定要用到。
	if data, err := os.ReadFile(filepath.Join(a.dir, revokedCacheFile)); err == nil {
		if list, err := activation.ParseRevokedWithKey(data, activationPubKey); err == nil {
			a.actMu.Lock()
			a.actRevoked = list.RevokedSet()
			a.actMu.Unlock()
		}
		// 缓存验签不过就忽略（当作没有缓存），不锁死用户。
	}
	data, err := os.ReadFile(filepath.Join(a.dir, activationFile))
	if err != nil {
		a.actMu.Lock()
		a.actReason = reasonNotActivated
		a.actMu.Unlock()
		return
	}
	var saved struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(data, &saved) != nil || saved.Code == "" {
		a.actMu.Lock()
		a.actReason = reasonInvalidSaved
		a.actMu.Unlock()
		return
	}
	payload, err := activation.ParseAndVerifyWithKey(saved.Code, activationPubKey, time.Now())
	a.actMu.Lock()
	defer a.actMu.Unlock()
	if err != nil {
		// 过期码也保留载荷，状态里能显示是谁的码过期了；
		// 签名无效的码不保留。
		if payload.ID != "" {
			p := payload
			a.actPayload = &p
			a.actReason = reasonExpired
		} else {
			a.actReason = reasonInvalidSaved
		}
		return
	}
	p := payload
	a.actPayload = &p
	a.actReason = ""
}

// saveActivation 验签 + 查停用缓存，通过后落盘（0600）并更新状态。
func (a *App) saveActivation(code string) (activation.Payload, error) {
	payload, err := activation.ParseAndVerifyWithKey(code, activationPubKey, time.Now())
	if err != nil {
		return payload, err
	}
	a.actMu.Lock()
	revoked := a.actRevoked[payload.ID]
	a.actMu.Unlock()
	if revoked {
		return payload, errors.New(reasonRevoked)
	}
	data, _ := json.Marshal(map[string]string{"code": activation.NormalizeCode(code)})
	path := filepath.Join(a.dir, activationFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return payload, errors.New("保存激活码失败：" + err.Error())
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		return payload, errors.New("保存激活码失败：" + err.Error())
	}
	a.actMu.Lock()
	p := payload
	a.actPayload = &p
	a.actReason = ""
	a.actMu.Unlock()
	a.log.Logf("注册激活成功：%s", payload.Name)
	// 激活后顺手拉一次最新停用名单（后台，不阻塞面板）。
	go a.fetchRevoked()
	return payload, nil
}

// clearActivationState 重置/卸载后清内存激活状态（文件已被 ResetData 删除）。
func (a *App) clearActivationState() {
	a.actMu.Lock()
	a.actPayload = nil
	a.actReason = reasonNotActivated
	a.actRevoked = nil
	a.actMu.Unlock()
}

// fetchRevoked 拉取公开停用名单：验签通过才更新内存与缓存；
// 拉不到/验签不过都保留旧缓存（没有缓存就按激活码本身放行）。
// 更新后若本机码被停用，立即断开现有连接。
func (a *App) fetchRevoked() {
	a.actMu.Lock()
	url := a.actRevokedURL
	a.actMu.Unlock()
	if url == "" {
		url = activation.RevokedURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), revokedFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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
	list, err := activation.ParseRevokedWithKey(data, activationPubKey)
	if err != nil {
		a.log.Logf("停用名单验签失败，已忽略：%v", err)
		return
	}
	a.actMu.Lock()
	a.actRevoked = list.RevokedSet()
	a.actMu.Unlock()
	// 缓存到数据目录，下次启动/离线时用。
	path := filepath.Join(a.dir, revokedCacheFile)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Rename(tmp, path)
	}
	a.enforceActivation()
}

// enforceActivation 若当前未激活（被停用/过期）但连接开着或正在连，
// 走正常强制断开路径（停内核、拆接管、恢复系统代理/VPN），不留残留。
func (a *App) enforceActivation() {
	ok, _, reason := a.activationStatus()
	if ok {
		return
	}
	a.mu.Lock()
	connected := a.connectedLocked()
	a.mu.Unlock()
	if !connected {
		return
	}
	a.log.Logf("激活状态失效（%s），断开现有连接", reason)
	a.forceStopAll()
	a.mu.Lock()
	a.warpError = reason
	a.warpPhase = "已断开"
	a.lastError = reason
	a.homePhase = "已断开"
	a.mu.Unlock()
}

// activationLoop 后台周期拉停用名单（Windows 与安卓都跑，不依赖桌面守护循环）。
// 启动后先拉一次，之后每 2 分钟一次；每轮也检查过期并强制断开。
func (a *App) activationLoop() {
	a.fetchRevoked()
	ticker := time.NewTicker(revokedFetchPeriod)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		exiting := a.exiting
		a.mu.Unlock()
		if exiting {
			return
		}
		a.fetchRevoked()
		a.enforceActivation()
	}
}
