package iosbridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"homelink/internal/lanshare"
	"homelink/internal/model"
)

// 局域网代理共享（iOS）：监听只能在 PacketTunnel 扩展进程内起，
// 连接成功后按开关启动、断开/被停用时关闭并断现有共享连接。
// 默认关闭、不用密码、只允许私有网段；并发压低适配扩展内存上限。

const lanShareFile = "lanshare.txt"

func (c *core) loadLanShareSetting() {
	data, err := os.ReadFile(filepath.Join(c.dataDir(), lanShareFile))
	c.mu.Lock()
	c.lanShare = err == nil && strings.TrimSpace(string(data)) == "1"
	c.mu.Unlock()
}

// SetLanShare 保存代理共享开关（主 App 与扩展共用数据目录文件），
// 扩展连接中会立即起停监听。返回空串 = 成功。
func SetLanShare(on bool) string {
	dir := g.dataDir()
	if dir == "" {
		return "数据目录未配置"
	}
	val := ""
	if on {
		val = "1"
	}
	if err := os.WriteFile(filepath.Join(dir, lanShareFile), []byte(val), 0o600); err != nil {
		return "保存代理共享设置失败"
	}
	g.mu.Lock()
	g.lanShare = on
	g.mu.Unlock()
	g.syncLanShareServer()
	return ""
}

// LanShareStatusJSON 返回 {"on":bool,"active":bool,"addr":string,"note":string}。
func LanShareStatusJSON() string {
	data, _ := json.Marshal(g.lanShareStatus())
	return string(data)
}

func (c *core) lanShareStatus() map[string]any {
	c.loadLanShareSetting()
	c.mu.Lock()
	on, connected := c.lanShare, c.warpOn || c.homeOn
	c.mu.Unlock()
	c.lanMu.Lock()
	active, note := c.lanServer != nil, c.lanNote
	c.lanMu.Unlock()
	addr := ""
	if on {
		if ip := lanshare.LocalIPv4(); ip != "" {
			addr = fmt.Sprintf("%s:%d", ip, model.DefaultMixedPort)
		}
	}
	if note == "" {
		switch {
		case !on:
			note = "已关闭。打开后同一 Wi-Fi 的设备填局域网地址就能走家链，不用密码，只在自己家 Wi-Fi 打开"
		case !connected:
			note = "已打开，连接成功后开始共享"
		case addr == "":
			note = "没找到局域网地址，请确认已连上 Wi-Fi，并允许家链访问本地网络"
		case active:
			note = "共享中：同一 Wi-Fi 的设备填这个地址走家链。只在自己家 Wi-Fi 打开，公共 Wi-Fi 不要开"
		default:
			note = "已打开，正在准备共享"
		}
	}
	return map[string]any{"on": on, "active": active, "addr": addr, "note": note}
}

// syncLanShareServer 开关开 + 已连接 + 登录放行才监听，否则关闭。
func (c *core) syncLanShareServer() {
	c.loadLanShareSetting()
	c.mu.Lock()
	on, connected, backend := c.lanShare, c.warpOn || c.homeOn, c.backend
	c.mu.Unlock()
	if !on || !connected || backend == nil || c.authError() != nil {
		c.stopLanShareServer()
		return
	}
	c.lanMu.Lock()
	defer c.lanMu.Unlock()
	if c.lanServer != nil {
		return
	}
	srv, err := lanshare.NewServer(lanshare.Options{
		Addr:     fmt.Sprintf("0.0.0.0:%d", model.DefaultMixedPort),
		Dial:     backend.DialContext,
		MaxConns: 16, // PacketTunnel 扩展内存上限约 50MB，并发压低
		Logf:     func(s string) { c.logf("%s", s) },
	})
	if err != nil {
		c.lanNote = "代理共享启动失败：" + err.Error()
		return
	}
	if err := srv.Start(); err != nil {
		c.lanNote = "代理共享监听失败：" + err.Error() + "（请确认已允许本地网络权限）"
		c.logf("%s", c.lanNote)
		return
	}
	c.lanServer = srv
	c.lanNote = ""
	c.logf("代理共享已监听 %s", srv.Addr().String())
}

func (c *core) stopLanShareServer() {
	c.lanMu.Lock()
	srv := c.lanServer
	c.lanServer = nil
	c.lanMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}
