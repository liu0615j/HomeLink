// Package iosbridge 是 HomeLink iOS 版的 gomobile 桥接层：
// Swift 主 App 与 PacketTunnel 扩展经它调用 Go 核心
// （WARP MASQUE + 家宽链 + 谷歌登录门禁，与 Windows/安卓同一套逻辑）。
//
// 导出 API 只用 gomobile 支持的类型（string/bool/[]byte/接口回调）。
// 可能失败的操作返回 string：空串 = 成功，非空 = 中文错误原因，
// 避免 gomobile 的 error 在 Swift 侧签名不确定。
//
// 主 App 与扩展是两个进程，各有一份本包状态，靠 App Group 共享
// 容器里的数据目录互通（登录会话、WARP 账户、共享开关）。
// 连接只在扩展进程里跑；主 App 做谷歌登录/注册/状态展示，
// 扩展只读会话文件判定放行，不在扩展做 OAuth。
//
// 本包必须放在仓库根目录、不能挪进 internal/：gomobile 生成的
// 绑定代码在模块外 import 本包，internal 包会被 Go 拒绝
// （use of internal package ... not allowed，CI run #4 实测）。
package iosbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"

	"homelink/internal/androidengine"
	"homelink/internal/auth"
	"homelink/internal/lanshare"
	"homelink/internal/model"
	"homelink/internal/nodes"
	"homelink/internal/warp"
)

// PacketHandler 接收引擎写出的 IP 包，Swift 侧实现后
// 用 packetFlow.writePackets 写回系统。
type PacketHandler interface {
	OnPacket(pkt []byte)
}

// EventHandler 接收日志/状态事件（JSON 字符串），Swift 侧可选实现。
type EventHandler interface {
	OnEvent(eventJSON string)
}

type core struct {
	mu        sync.Mutex
	dir       string
	accts     *warp.AccountStore
	nodeStore *nodes.Store
	backend   *androidengine.Backend
	device    *androidengine.MemoryPacketDevice

	packetHandler PacketHandler
	eventHandler  EventHandler

	// 连接状态
	starting   bool
	warpOn     bool
	homeOn     bool
	phase      string
	pct        int
	endpoint   string
	delayMs    int
	homeName   string
	homeCC     string
	lastError  string
	cancel     context.CancelFunc
	generation uint64

	// 谷歌登录（auth.Manager 内部自带锁；扩展只读共享会话文件）
	authMgr      *auth.Manager
	authReadOnly bool
	authPending  *pendingOAuth

	// 局域网代理共享（扩展内监听）
	lanShare  bool
	lanMu     sync.Mutex
	lanServer *lanshare.Server
	lanNote   string

	loopOnce sync.Once
}

var g = &core{}

// Version 返回家链版本（与 Windows/安卓同一版本线）。
func Version() string { return model.Version }

// Configure 配置数据目录（Swift 主 App 传入 App Group 容器下的 link 目录），
// 加载登录状态与账户，并启动后台状态周期复查。
// 重复调用只更新目录并重读状态。
func Configure(dataDir string) string {
	return configure(dataDir, false)
}

// ConfigureExtension 扩展进程用：会话文件只读，不做 OAuth、不写文件。
func ConfigureExtension(dataDir string) string {
	return configure(dataDir, true)
}

func configure(dataDir string, readOnly bool) string {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return "数据目录为空"
	}
	applyMemoryLimits()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "创建数据目录失败：" + err.Error()
	}
	// iOS 扩展读不到系统 DNS 配置，注入移动 DNS 解析器（与安卓一致）。
	_ = os.Setenv("HL_DATA_DIR", filepath.Dir(dataDir))
	nodes.InstallAndroidDNS()

	g.mu.Lock()
	g.dir = dataDir
	g.authReadOnly = readOnly
	g.nodeStore = nodes.NewStore(dataDir)
	g.initAuthLocked()
	g.mu.Unlock()
	g.loadLanShareSetting()

	accts, err := warp.OpenAccountStore(dataDir)
	if err != nil {
		return "打开账户存储失败：" + err.Error()
	}
	g.mu.Lock()
	g.accts = accts
	g.mu.Unlock()

	g.loopOnce.Do(func() { go g.authLoop() })
	return ""
}

// applyMemoryLimits 给 Go 运行时设内存上限，适配 PacketTunnel
// 扩展约 50MB 的内存上限：软上限 40MB + 更积极的 GC。
// 只在 iOS 进程里有意义，桌面测试调用也无害。
func applyMemoryLimits() {
	debug.SetMemoryLimit(40 << 20)
	debug.SetGCPercent(50)
}

// SetPacketHandler 设置包回调（扩展进程用）。传 nil 清除。
func SetPacketHandler(h PacketHandler) {
	g.mu.Lock()
	g.packetHandler = h
	g.mu.Unlock()
}

// SetEventHandler 设置事件回调（日志/进度）。传 nil 清除。
func SetEventHandler(h EventHandler) {
	g.mu.Lock()
	g.eventHandler = h
	g.mu.Unlock()
}

func (c *core) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	c.mu.Lock()
	h := c.eventHandler
	c.mu.Unlock()
	if h != nil {
		data, _ := json.Marshal(map[string]any{"type": "log", "message": msg})
		h.OnEvent(string(data))
	}
}

func (c *core) setProgress(pct int, phase string) {
	c.mu.Lock()
	c.pct, c.phase = pct, phase
	h := c.eventHandler
	c.mu.Unlock()
	if h != nil {
		data, _ := json.Marshal(map[string]any{
			"type": "progress", "pct": pct, "phase": phase,
		})
		h.OnEvent(string(data))
	}
}
