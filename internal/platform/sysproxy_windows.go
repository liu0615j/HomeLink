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

	if proxyOrigOn && proxyOrigAddr != "" {
		if err := key.SetStringValue("ProxyServer", proxyOrigAddr); err != nil {
			return err
		}
		if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
	} else {
		if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
	}
	proxySaved = false
	proxyOrigOn = false
	proxyOrigAddr = ""
	refreshWinINET()
	return nil
}
