//go:build windows

package platform

import (
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	proxyMu       sync.Mutex
	proxySaved    bool
	proxyOrigOn   bool
	proxyOrigAddr string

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
		// 原代理已经指向 HomeLink 自己（上次异常退出残留）：按「原来没开代理」记，
		// 否则断开时又把系统代理恢复到自己身上。
		if proxyPointsAt(proxyOrigAddr, addr) {
			proxyOrigOn = false
			proxyOrigAddr = ""
		}
		proxySaved = true
	}
	if err := key.SetStringValue("ProxyServer", addr); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	refreshWinINET()
	return nil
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
	proxySaved = false
	proxyOrigOn = false
	proxyOrigAddr = ""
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
// 内核没跑时所有网站都会打不开。只清指向 ownAddr 的，不动其他代理。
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
	if err == nil && proxyPointsAt(server, ownAddr) {
		_ = disableProxyLocked(key)
	}
}
