package engine

import (
	"context"
	"fmt"
	"net"
	"time"

	"homelink/internal/platform"
)

// proxyAddr 当前混合端口地址。
func (a *App) proxyAddr() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return fmt.Sprintf("127.0.0.1:%d", a.mixedPort)
}

// applyTakeover 按当前选择接管（链路真通后才调用）。
func (a *App) applyTakeover(ctx context.Context) {
	a.mu.Lock()
	mode := a.takeoverMode
	a.mu.Unlock()
	a.applyTakeoverMode(ctx, mode)
}

func (a *App) applyTakeoverMode(ctx context.Context, mode string) {
	// 注册激活门禁兜底：未激活/已停用不许接管流量，拆接管恢复直连。
	if err := a.activationError(); err != nil {
		a.teardownTakeover()
		a.mu.Lock()
		a.modeNote = err.Error()
		a.mu.Unlock()
		return
	}
	switch mode {
	case "port":
		a.teardownTakeover()
		a.mu.Lock()
		a.modeNote = "仅代理端口：系统流量不受影响，其他软件填 " + a.proxyAddrLocked()
		a.mu.Unlock()
	case "tun":
		if a.android != nil {
			a.mu.Lock()
			a.modeNote = "全机接管由系统 VPN 完成"
			a.mu.Unlock()
			return
		}
		if !platform.IsAdmin() {
			a.applySysProxy()
			a.mu.Lock()
			a.modeNote = "TUN 需要管理员权限，已先用系统代理接管；可在设置里提权重启后启用 TUN"
			a.mu.Unlock()
			return
		}
		ctrl := a.kernel.Control()
		if err := ctrl.PatchTun(ctx, true); err != nil {
			a.applySysProxy()
			a.mu.Lock()
			a.modeNote = "TUN 开启失败，已回退系统代理，不断网"
			a.mu.Unlock()
			return
		}
		on, err := ctrl.TunEnabled(ctx)
		if err != nil || !on {
			a.applySysProxy()
			a.mu.Lock()
			a.modeNote = "TUN 未真正生效，已回退系统代理，不断网"
			a.mu.Unlock()
			return
		}
		_ = platform.RestoreSystemProxy(a.proxyAddr())
		a.mu.Lock()
		a.tunOn, a.sysProxyOn = true, false
		a.modeNote = "虚拟网卡 TUN 已接管全部流量"
		a.mu.Unlock()
	default: // sysproxy
		a.applySysProxy()
	}
}

func (a *App) proxyAddrLocked() string {
	return fmt.Sprintf("127.0.0.1:%d", a.mixedPort)
}

func (a *App) applySysProxy() {
	a.mu.Lock()
	tunOn := a.tunOn
	addr := a.proxyAddrLocked()
	a.mu.Unlock()
	// 内核没在混合端口监听时不许把系统代理指过去，更不许报接管成功：
	// 那正是「开关变绿但所有网站打不开」的一种成因。
	if a.android == nil && !a.kernelListening(addr) {
		a.mu.Lock()
		a.sysProxyOn = false
		a.modeNote = "内核未在 " + addr + " 监听，系统代理未接管；请重新开启连接"
		a.mu.Unlock()
		a.log.Logf("接管失败：内核未监听 %s", addr)
		return
	}
	if tunOn && a.kernel.Running() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().PatchTun(ctx, false)
		cancel()
	}
	err := platform.SetSystemProxy(addr)
	a.mu.Lock()
	a.tunOn = false
	if err != nil {
		a.sysProxyOn = false
		a.modeNote = "系统代理设置失败：" + err.Error() + "；可手动把代理填为 " + addr
	} else {
		a.sysProxyOn = true
		a.modeNote = "系统代理已接管（" + addr + "）"
	}
	a.mu.Unlock()
}

// kernelListening 确认内核进程活着且混合端口真在监听。
func (a *App) kernelListening(addr string) bool {
	if !a.kernel.Running() {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// sysProxyVerified 接管是否真生效：标记开着、内核在监听、
// 且注册表实际指向自己（Windows 可查；查不到时以标记+监听为准）。
// 调用方不持 a.mu。
func (a *App) sysProxyVerified() bool {
	a.mu.Lock()
	on, addr := a.sysProxyOn, a.proxyAddrLocked()
	a.mu.Unlock()
	if !on {
		return false
	}
	if a.android == nil && !a.kernelListening(addr) {
		return false
	}
	points, known := platform.SystemProxyPointsAt(addr)
	return !known || points
}

// teardownTakeover 干净拆除接管：关 TUN、恢复系统代理原值。
func (a *App) teardownTakeover() {
	a.mu.Lock()
	tunOn := a.tunOn
	a.tunOn, a.sysProxyOn = false, false
	a.mu.Unlock()
	if tunOn && a.kernel.Running() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().PatchTun(ctx, false)
		cancel()
	}
	// 不看 sysProxyOn 标记：标记可能已先被清掉，但保存的原代理状态还在；
	// 没保存过时 Restore 也会清扫指向自己/死本机端口的残留，
	// 断开、连接失败收尾与一键恢复网络清理等效。
	_ = platform.RestoreSystemProxy(a.proxyAddr())
}

// recoverNetwork 「一键恢复网络」：拆接管之外，还要清掉指向已失效本机端口的
// 系统代理残留（断开后、软件重启后点这个按钮也要真能恢复上网）。
func (a *App) recoverNetwork() string {
	a.teardownTakeover()
	note, err := platform.RecoverSystemProxy(a.proxyAddr())
	if err != nil {
		return "恢复系统代理失败：" + err.Error()
	}
	a.mu.Lock()
	a.modeNote = note
	a.mu.Unlock()
	return note
}

// modeStatusText 状态文案严格对齐选择与实际（不只看标记，
// 还要内核监听与注册表实际指向都对得上才说接管中）。
func (a *App) modeStatusText() string {
	verified := a.sysProxyVerified()
	a.mu.Lock()
	defer a.mu.Unlock()
	connected := a.warpOn || a.homeOn
	names := map[string]string{"sysproxy": "系统代理", "tun": "虚拟网卡 TUN", "port": "仅代理端口"}
	name := names[a.takeoverMode]
	if !connected {
		s := fmt.Sprintf("已选择%s，连接后生效（当前未接管）", name)
		if a.takeoverMode == "tun" && a.android == nil && !platform.IsAdmin() {
			s += "；TUN 需要管理员权限"
		}
		return s
	}
	switch {
	case a.tunOn:
		return "虚拟网卡 TUN 接管中"
	case a.sysProxyOn && !verified:
		return "系统代理未生效（已被其他软件改动或内核未运行），守护会自动修复，也可点一键修复"
	case a.sysProxyOn && a.takeoverMode == "tun":
		return "TUN 未生效，系统代理接管中（已回退）"
	case a.sysProxyOn:
		return "系统代理接管中"
	case a.takeoverMode == "port":
		return "仅代理端口（系统流量直连）"
	default:
		return "正在接管…"
	}
}

// switchTakeoverMode 切换接管模式并持久化显式标记。
func (a *App) switchTakeoverMode(mode string) string {
	a.mu.Lock()
	a.takeoverMode = mode
	connected := a.warpOn || a.homeOn
	already := (mode == "tun" && a.tunOn) || (mode == "sysproxy" && a.sysProxyOn && !a.tunOn) ||
		(mode == "port" && !a.tunOn && !a.sysProxyOn)
	a.mu.Unlock()
	a.writeTextFile("takeover.txt", mode)
	a.writeTextFile("takeover-explicit.txt", "1")
	if connected && a.activationError() != nil {
		a.enforceActivation()
		return a.activationError().Error()
	}
	if !connected {
		return "已保存，连接后生效"
	}
	if already {
		return "已是该接管方式"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a.teardownTakeover()
	a.applyTakeoverMode(ctx, mode)
	a.mu.Lock()
	note := a.modeNote
	a.mu.Unlock()
	return note
}

// switchRouteMode 切换分流：内核在跑时热重载并恢复选择。
func (a *App) switchRouteMode(mode string) string {
	a.mu.Lock()
	a.routeMode = mode
	a.mu.Unlock()
	a.writeTextFile("route.txt", mode)
	if a.kernel.Running() && a.activationError() != nil {
		return "分流已保存，注册激活后开启连接时生效"
	}
	if !a.kernel.Running() {
		return "已保存，开启连接后生效"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.reloadConfig(ctx); err != nil {
		return "分流已保存，热重载失败（下次连接生效）：" + err.Error()
	}
	return "分流已切换并生效"
}
