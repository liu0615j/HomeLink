//go:build windows

package platform

import (
	"fmt"
	"net/url"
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

// readProxyStateLocked 读当前 ProxyEnable/ProxyServer/AutoConfigURL。
func readProxyStateLocked(key registry.Key) (enable bool, server, pac string) {
	if v, _, err := key.GetIntegerValue("ProxyEnable"); err == nil {
		enable = v != 0
	}
	server, _, _ = key.GetStringValue("ProxyServer")
	pac, _, _ = key.GetStringValue("AutoConfigURL")
	return enable, server, pac
}

// applyRestorePlanLocked 按计划写回注册表（PAC/绕过为空则删值）。
func applyRestorePlanLocked(key registry.Key, plan proxyRestorePlan) error {
	if plan.server != "" {
		if err := key.SetStringValue("ProxyServer", plan.server); err != nil {
			return err
		}
	} else {
		_ = key.DeleteValue("ProxyServer")
	}
	enable := uint32(0)
	if plan.enable {
		enable = 1
	}
	if err := key.SetDWordValue("ProxyEnable", enable); err != nil {
		return err
	}
	if strings.TrimSpace(plan.pac) != "" {
		_ = key.SetStringValue("AutoConfigURL", plan.pac)
	} else {
		_ = key.DeleteValue("AutoConfigURL")
	}
	if plan.override != "" {
		_ = key.SetStringValue("ProxyOverride", plan.override)
	} else {
		_ = key.DeleteValue("ProxyOverride")
	}
	refreshWinINET()
	return nil
}

// sweepLocked 对当前注册表状态做清扫：清失效 PAC、指向自己/死本机端口的
// 系统代理；有效用户代理不动。断开、一键恢复、连接失败收尾共用，
// 保证三条路径清理等效。写后回读验证，不干净再扫一轮。
func sweepLocked(key registry.Key, ownAddr string) (string, error) {
	note := ""
	for attempt := 0; attempt < 2; attempt++ {
		enable, server, pac := readProxyStateLocked(key)
		plan := planProxySweep(enable, server, pac, ownAddr, addrListening, pacLoopbackDead)
		note = plan.note
		if !plan.disable && !plan.clearServer && !plan.deletePAC {
			return note, nil
		}
		if plan.deletePAC {
			_ = key.DeleteValue("AutoConfigURL")
		}
		if plan.clearServer {
			_ = key.DeleteValue("ProxyServer")
		}
		if plan.disable {
			if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
				return "", err
			}
		}
		refreshWinINET()
		enable, server, pac = readProxyStateLocked(key)
		if proxyStateClean(enable, server, pac, ownAddr, addrListening, pacLoopbackDead) {
			return note, nil
		}
	}
	return note, fmt.Errorf("系统代理清理后回读仍不干净，请点一键恢复网络")
}

// restoreLocked 还原接管前的状态，再清扫一遍残留并回读验证：
// 原代理/PAC 已失效的不写回（写回去正是断开后网站打不开的成因），
// 仍有效的用户代理正常恢复。返回给用户看的说明。
func restoreLocked(key registry.Key, ownAddr string) (string, error) {
	plan := planProxyRestore(proxyOrigOn, proxyOrigAddr, proxyOrigPAC, proxyOrigOverride, addrListening, pacLoopbackDead)
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if err = applyRestorePlanLocked(key, plan); err != nil {
			continue
		}
		enable, server, pac := readProxyStateLocked(key)
		// 回读须与计划一致且干净（不指向自己/死代理、无死 PAC），
		// 不一致就重写一轮，防别的软件同时改注册表或写入没落盘。
		matches := enable == plan.enable && strings.TrimSpace(pac) == strings.TrimSpace(plan.pac) &&
			(!plan.enable || server == plan.server)
		if matches && proxyStateClean(enable, server, pac, ownAddr, addrListening, pacLoopbackDead) {
			err = nil
			break
		}
		err = fmt.Errorf("系统代理恢复后回读不一致（开关=%v 地址=%q PAC=%q）", enable, server, pac)
	}
	proxySaved = false
	proxyOrigOn = false
	proxyOrigAddr = ""
	proxyOrigPAC = ""
	proxyOrigOverride = ""
	if err != nil {
		// 还原没落稳时至少把有害残留清掉，保证能直连上网。
		_, _ = sweepLocked(key, ownAddr)
		return "", err
	}
	// 还原后再扫一遍：计划外残留（自己端口、死 PAC）一并清掉，
	// 与一键恢复网络等效；刚恢复的有效用户代理不会被动。
	if _, serr := sweepLocked(key, ownAddr); serr != nil {
		return plan.note, serr
	}
	return plan.note, nil
}

// RestoreSystemProxy 断开/连接失败收尾用：还原接管前的系统代理
// （失效的原代理/PAC 不写回），没保存过也清扫指向自己/死本机端口的
// 残留，与一键恢复网络等效；仍有效的用户代理不动。
func RestoreSystemProxy(ownAddr string) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return err
	}
	defer key.Close()
	if proxySaved {
		_, err = restoreLocked(key, ownAddr)
		return err
	}
	_, err = sweepLocked(key, ownAddr)
	return err
}

// RecoverSystemProxy 是「一键恢复网络」用的真恢复：不依赖本次进程是否接管过。
// 与断开清理共用同一套还原+清扫逻辑。
func RecoverSystemProxy(ownAddr string) (string, error) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := openInternetSettings()
	if err != nil {
		return "", err
	}
	defer key.Close()
	if proxySaved {
		return restoreLocked(key, ownAddr)
	}
	return sweepLocked(key, ownAddr)
}

// ClearStaleOwnProxy 启动时清残留：上次异常退出可能把系统代理留在 HomeLink
// 自己的端口上、或留下指向死本机端口的 PAC，内核没跑时网站都会打不开。
// 只清全部条目都指向 ownAddr 且 ownAddr 上没有活监听者的系统代理
// （自家内核还在跑就不清），失效本机 PAC 一并删，不动其他代理。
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
	if pac, _, err := key.GetStringValue("AutoConfigURL"); err == nil && pacLoopbackDead(pac) {
		_ = key.DeleteValue("AutoConfigURL")
		refreshWinINET()
	}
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

// CurrentSystemProxyURL 读当前系统代理并解析成代理 URL（scheme 为
// 目标请求协议）。每次调用都现读注册表，用户中途开关代理软件能跟上。
// 开关关着、无地址、只有 PAC 或读不到时返回 nil（直连）。
func CurrentSystemProxyURL(scheme string) *url.URL {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()
	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enable == 0 {
		return nil
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return nil
	}
	return parseSystemProxyURL(true, server, scheme)
}
