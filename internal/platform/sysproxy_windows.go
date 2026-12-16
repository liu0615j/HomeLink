//go:build windows

package platform

import (
	"fmt"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	proxyMu           sync.Mutex
	proxySaved        bool
	proxyOrigOn       bool
	proxyOrigAddr     string
	proxyOrigPAC      string // 原 AutoConfigURL（PAC），接管时清掉、恢复时还原
	proxyOrigOverride string // 原 ProxyOverride（绕过列表）

	wininet               = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

// refreshWinINET 通知系统代理设置已变更（选项 39 变更、37 刷新）。
func refreshWinINET() {
	procInternetSetOption.Call(0, 39, 0, 0) // INTERNET_OPTION_SETTINGS_CHANGED
	procInternetSetOption.Call(0, 37, 0, 0) // INTERNET_OPTION_REFRESH
}

func openInternetSettings() (registry.Key, error) {
	return registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
}

// SetSystemProxy 把系统代理指向 addr；首次接管前保存原状态，
// 之后重复接管不覆盖保存值。
func SetSystemProxy(addr string) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return err
	}
	defer key.Close()

	if !proxySaved {
		enable, _, err := key.GetIntegerValue("ProxyEnable")
		if err == nil {
			proxyOrigOn = enable != 0
		}
		server, _, err := key.GetStringValue("ProxyServer")
		if err == nil {
			proxyOrigAddr = server
		}
		// PAC 与绕过列表也要保存：别的代理软件常留 AutoConfigURL，
		// 只写 ProxyServer 时浏览器优先走 PAC，根本不进 HomeLink，
		// 表现为开关变绿但网站打不开。接管时清 PAC、绕过只留本机。
		proxyOrigPAC, _, _ = key.GetStringValue("AutoConfigURL")
		proxyOrigOverride, _, _ = key.GetStringValue("ProxyOverride")
		// 原代理已经指向 HomeLink 自己（上次异常退出残留）：按「原来没开代理」记，
		// 否则断开时又把系统代理恢复到自己身上。
		if proxyPointsAt(proxyOrigAddr, addr) {
			proxyOrigOn = false
			proxyOrigAddr = ""
		}
		proxySaved = true
	}
	_ = key.DeleteValue("AutoConfigURL")
	if err := key.SetStringValue("ProxyOverride", "<local>"); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyServer", addr); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	refreshWinINET()
	// 写后回读验证：注册表实际值不对就不许报接管成功。
	enable, _, err1 := key.GetIntegerValue("ProxyEnable")
	server, _, err2 := key.GetStringValue("ProxyServer")
	pac, _, _ := key.GetStringValue("AutoConfigURL")
	if err1 != nil || err2 != nil || !systemProxyEffective(enable != 0, server, pac, addr) {
		return fmt.Errorf("系统代理写入后回读不一致（开关=%d 地址=%q PAC=%q）", enable, server, pac)
	}
	return nil
}

// SystemProxyPointsAt 读注册表确认系统代理实际是否指向 ownAddr
// （含 PAC 未抢优先级）。known=false 表示读不到、无法判断。
func SystemProxyPointsAt(ownAddr string) (points, known bool) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return false, false
	}
	defer key.Close()
	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil {
		return false, false
	}
	server, _, _ := key.GetStringValue("ProxyServer")
	pac, _, _ := key.GetStringValue("AutoConfigURL")
	return systemProxyEffective(enable != 0, server, pac, ownAddr), true
}

// disableProxyLocked 关掉系统代理开关（保留 ProxyServer 字符串，与 Windows 设置里关开关一致）。
func disableProxyLocked(key registry.Key) error {
	if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	refreshWinINET()
	return nil
}

// restoreLocked 还原接管前的状态。原代理若指向本机已失效端口（旧代理软件没在运行），
// 原样恢复只会让所有网站打不开，此时改为关掉系统代理。
// 返回给用户看的说明。
func restoreLocked(key registry.Key) (string, error) {
	note := "已恢复接管前的系统代理"
	switch {
	case proxyOrigOn && proxyOrigAddr != "" && proxyAllLoopbackDead(proxyOrigAddr):
		if err := disableProxyLocked(key); err != nil {
			return "", err
		}
		note = "原来的本机代理（" + proxyOrigAddr + "）没有在运行，已关掉系统代理恢复直连"
	case proxyOrigOn && proxyOrigAddr != "":
		if err := key.SetStringValue("ProxyServer", proxyOrigAddr); err != nil {
			return "", err
		}
		if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
			return "", err
		}
		refreshWinINET()
	default:
		if err := disableProxyLocked(key); err != nil {
			return "", err
		}
		note = "已关掉系统代理，恢复直连"
	}
	// 还原接管前保存的 PAC 与绕过列表（原来没有就删掉我们写的）。
	if strings.TrimSpace(proxyOrigPAC) != "" {
		_ = key.SetStringValue("AutoConfigURL", proxyOrigPAC)
	} else {
		_ = key.DeleteValue("AutoConfigURL")
	}
	if proxyOrigOverride != "" {
		_ = key.SetStringValue("ProxyOverride", proxyOrigOverride)
	} else {
		_ = key.DeleteValue("ProxyOverride")
	}
	refreshWinINET()
	proxySaved = false
	proxyOrigOn = false
	proxyOrigAddr = ""
	proxyOrigPAC = ""
	proxyOrigOverride = ""
	return note, nil
}

// RestoreSystemProxy 还原接管前的系统代理状态；没保存过则无操作。
func RestoreSystemProxy() error {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if !proxySaved {
		return nil
	}
	key, err := openInternetSettings()
	if err != nil {
		return err
	}
	defer key.Close()
	_, err = restoreLocked(key)
	return err
}

// RecoverSystemProxy 是「一键恢复网络」用的真恢复：不依赖本次进程是否接管过。
// 先还原保存的原状态；没有保存记录时（已断开、软件重启过），
// 若系统代理指向本机已失效端口或指向 HomeLink 自己的端口，就关掉它恢复直连；
// 指向仍在监听的本机代理或非本机代理时不动，避免误关用户正在用的代理。
func RecoverSystemProxy(ownAddr string) (string, error) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return "", err
	}
	defer key.Close()

	if proxySaved {
		return restoreLocked(key)
	}
	// 残留 PAC 指向已失效本机端口时，浏览器会被它劫走打不开网站，先清。
	if pac, _, err := key.GetStringValue("AutoConfigURL"); err == nil && pacLoopbackDead(pac) {
		_ = key.DeleteValue("AutoConfigURL")
		refreshWinINET()
		if enable, _, err := key.GetIntegerValue("ProxyEnable"); err != nil || enable == 0 {
			return "已清掉残留的失效 PAC（" + pac + "），恢复直连", nil
		}
	}
	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enable == 0 {
		return "系统代理本来就是关的，网络是直连状态", nil
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil || server == "" {
		if err := disableProxyLocked(key); err != nil {
			return "", err
		}
		return "已关掉系统代理，恢复直连", nil
	}
	if ownAddr != "" && proxyPointsAt(server, ownAddr) {
		if err := disableProxyLocked(key); err != nil {
			return "", err
		}
		return "已清掉残留的 HomeLink 系统代理（" + server + "），恢复直连", nil
	}
	if proxyAllLoopbackDead(server) {
		if err := disableProxyLocked(key); err != nil {
			return "", err
		}
		return "系统代理指向没有在运行的本机端口（" + server + "），已关掉恢复直连", nil
	}
	return "系统代理指向 " + server + " 且端口有响应，未改动；若仍打不开网站，请确认那个代理软件在运行", nil
}

// ClearStaleOwnProxy 启动时清残留：上次异常退出可能把系统代理留在 HomeLink 自己的端口上，
// 内核没跑时所有网站都会打不开。只清全部条目都指向 ownAddr、
// 且 ownAddr 上没有活着的监听者（自家内核还在跑就不清）的，不动其他代理。
// 调用方须先确认单实例，二次双击的进程不许走到这里。
func ClearStaleOwnProxy(ownAddr string) {
	if ownAddr == "" {
		return
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if proxySaved {
		return
	}
	key, err := openInternetSettings()
	if err != nil {
		return
	}
	defer key.Close()
	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enable == 0 {
		return
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err == nil && shouldClearStaleOwnProxy(server, ownAddr, addrListening) {
		_ = disableProxyLocked(key)
	}
}

// SystemProxyLoopbackPorts 读注册表系统代理设置，返回其中指向本机
// 的代理端口（排除 ownAddr 自家端口）。代理软件开着系统代理时，
// 这里就是它的真实端口；开关没开也照读（ProxyServer 可能还留着
// 它的地址，端口探测会确认是否真在监听）。
func SystemProxyLoopbackPorts(ownAddr string) []int {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return nil
	}
	defer key.Close()
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return nil
	}
	return loopbackProxyPorts(server, ownAddr)
}
