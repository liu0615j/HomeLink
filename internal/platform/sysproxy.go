package platform

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// proxyEntries 解析 Windows ProxyServer 的两种写法：
// 单个 "host:port"，或按协议分开的 "http=host:port;https=host:port"。
func proxyEntries(server string) []string {
	var out []string
	for _, part := range strings.Split(server, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "="); i >= 0 {
			part = strings.TrimSpace(part[i+1:])
		}
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// proxyAllLoopbackDead 判断代理是否全部指向本机、且没有一个端口在监听。
// 这种代理只会让所有网站打不开（旧代理软件已退出/残留），恢复时应关掉而不是原样恢复。
// 只要有一个条目不是本机地址、或有端口在监听，就返回 false，不去动它。
func proxyAllLoopbackDead(server string) bool {
	return proxyAllLoopbackDeadWith(server, addrListening)
}

// proxyAllLoopbackDeadWith 同上，监听探测可注入便于测试。
func proxyAllLoopbackDeadWith(server string, listening func(addr string) bool) bool {
	entries := proxyEntries(server)
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !isLoopbackAddr(e) {
			return false
		}
	}
	for _, e := range entries {
		if listening(e) {
			return false
		}
	}
	return true
}

// proxyPointsAt 判断 ProxyServer 是否指向 addr（任一条目命中）。
func proxyPointsAt(server, addr string) bool {
	for _, e := range proxyEntries(server) {
		if strings.EqualFold(e, addr) {
			return true
		}
	}
	return false
}

// shouldClearStaleOwnProxy 判断启动清残留是否可清：系统代理的每个条目
// 都指向 HomeLink 自己端口，且该端口上没有活着的监听者。
// 端口上还有监听（活着的自家内核，或别的软件占了同端口）时不清，
// 免得把正在用的接管关掉；混有其他代理条目时也不整段关掉。
func shouldClearStaleOwnProxy(server, ownAddr string, listening func(addr string) bool) bool {
	if ownAddr == "" {
		return false
	}
	entries := proxyEntries(server)
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !strings.EqualFold(e, ownAddr) {
			return false
		}
	}
	return !listening(ownAddr)
}

// systemProxyEffective 判断注册表里的系统代理是否真的指向 ownAddr：
// 开关开着、条目命中、且没有 PAC（AutoConfigURL）抢优先级。
// 别的代理软件常留 PAC，只写 ProxyServer 浏览器根本不走 HomeLink。
func systemProxyEffective(enable bool, server, autoConfigURL, ownAddr string) bool {
	return enable && strings.TrimSpace(autoConfigURL) == "" && proxyPointsAt(server, ownAddr)
}

// pacLoopbackDead 判断 PAC 地址是否指向本机已失效端口（旧代理软件残留）。
// 本机 http PAC 还要真发一次 GET 确认能取到：端口有人监听但返回 404/挂死，
// 浏览器同样取不到 PAC，这种残留也要清。非本机 PAC 不探测、不动。
func pacLoopbackDead(autoConfigURL string) bool {
	return pacLoopbackDeadWith(autoConfigURL, addrListening, pacHTTPReachable)
}

func pacLoopbackDeadWith(autoConfigURL string, listening func(addr string) bool, reachable func(string) bool) bool {
	u, err := url.Parse(strings.TrimSpace(autoConfigURL))
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	if !isLoopbackAddr(host) {
		return false
	}
	if !listening(host) {
		return true
	}
	// https PAC 本机自签证书常见，只以端口监听为准，不误杀。
	if strings.EqualFold(u.Scheme, "http") && reachable != nil && !reachable(autoConfigURL) {
		return true
	}
	return false
}

// pacHTTPReachable 真取一次本机 PAC（不走系统代理，短超时）。
func pacHTTPReachable(autoConfigURL string) bool {
	client := &http.Client{
		Timeout:   1200 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get(strings.TrimSpace(autoConfigURL))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// addrListening 探测本机地址是否有 TCP 监听者在应答。
func addrListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// loopbackProxyPorts 从 ProxyServer 字符串里提取本机代理端口（去重、
// 排除 ownAddr 指向的自家端口）。别的代理软件若开了系统代理，
// 它的真实端口就在这里，比猜常见端口可靠。
func loopbackProxyPorts(server, ownAddr string) []int {
	var out []int
	seen := map[int]bool{}
	for _, e := range proxyEntries(server) {
		if ownAddr != "" && strings.EqualFold(e, ownAddr) {
			continue
		}
		if !isLoopbackAddr(e) {
			continue
		}
		_, portStr, err := net.SplitHostPort(e)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, port)
	}
	return out
}

// proxyRestorePlan 是断开时把系统代理还原成什么的纯决策结果。
// pac/override 为空表示删除该注册表值。
type proxyRestorePlan struct {
	enable   bool
	server   string
	pac      string
	override string
	note     string
}

// planProxyRestore 决定断开后写回什么：
//   - 原代理指向仍在监听的本机端口或非本机地址：原样恢复，不误伤用户正在用的代理；
//   - 原代理全部指向已失效本机端口：关掉系统代理走直连，不把死代理写回去；
//   - 原 PAC 指向已失效本机端口/取不到：不写回（v7 的 bug 正是无条件写回死 PAC，
//     断开后浏览器被死 PAC 劫走、所有网站打不开）；有效 PAC 原样恢复。
func planProxyRestore(origOn bool, origAddr, origPAC, origOverride string, listening func(string) bool, pacDead func(string) bool) proxyRestorePlan {
	// server 保留原字符串（即使关着），与接管前状态一致；原地址为空
	// （原来没代理或残留指向自己已被归一化）时删掉 ProxyServer 值，
	// 不把指向自己端口的字符串留在注册表里。
	plan := proxyRestorePlan{server: origAddr, override: origOverride, note: "已恢复接管前的系统代理"}
	switch {
	case origOn && origAddr != "" && proxyAllLoopbackDeadWith(origAddr, listening):
		plan.note = "原来的本机代理（" + origAddr + "）没有在运行，已关掉系统代理恢复直连"
	case origOn && origAddr != "":
		plan.enable = true
		plan.server = origAddr
	default:
		plan.note = "已关掉系统代理，恢复直连"
	}
	if pac := strings.TrimSpace(origPAC); pac != "" {
		if pacDead != nil && pacDead(pac) {
			plan.note += "；接管前的 PAC（" + pac + "）已失效，未写回"
		} else {
			plan.pac = origPAC
		}
	}
	return plan
}

// proxySweepPlan 是对当前注册表状态的清扫决策（断开、一键恢复、
// 连接失败收尾共用同一套，保证三条路径清理等效）。
type proxySweepPlan struct {
	disable     bool // 关 ProxyEnable
	clearServer bool // 删 ProxyServer（指向自己端口的残留字符串）
	deletePAC   bool // 删 AutoConfigURL
	note        string
}

// planProxySweep 只清确定有害的残留：失效本机 PAC、指向 HomeLink 自己
// 端口的系统代理、全部指向已失效本机端口的系统代理、开关开着却没地址。
// 指向仍在监听的本机代理或非本机代理时一律不动。
func planProxySweep(enable bool, server, pac, ownAddr string, listening func(string) bool, pacDead func(string) bool) proxySweepPlan {
	var plan proxySweepPlan
	if strings.TrimSpace(pac) != "" && pacDead != nil && pacDead(pac) {
		plan.deletePAC = true
	}
	switch {
	case !enable:
		plan.note = "系统代理本来就是关的，网络是直连状态"
	case strings.TrimSpace(server) == "":
		plan.disable = true
		plan.note = "已关掉系统代理，恢复直连"
	case ownAddr != "" && proxyPointsAt(server, ownAddr):
		plan.disable = true
		plan.clearServer = true
		plan.note = "已清掉残留的 HomeLink 系统代理（" + server + "），恢复直连"
	case proxyAllLoopbackDeadWith(server, listening):
		plan.disable = true
		plan.note = "系统代理指向没有在运行的本机端口（" + server + "），已关掉恢复直连"
	default:
		plan.note = "系统代理指向 " + server + " 且端口有响应，未改动；若仍打不开网站，请确认那个代理软件在运行"
	}
	if plan.deletePAC {
		plan.note = "已清掉残留的失效 PAC（" + strings.TrimSpace(pac) + "）；" + plan.note
	}
	return plan
}

// proxyStateClean 判断当前注册表状态断开后是否干净：没有失效 PAC，
// 系统代理没开、或指向仍有效的代理（不是自己、不是死本机端口）。
func proxyStateClean(enable bool, server, pac, ownAddr string, listening func(string) bool, pacDead func(string) bool) bool {
	plan := planProxySweep(enable, server, pac, ownAddr, listening, pacDead)
	return !plan.disable && !plan.clearServer && !plan.deletePAC
}

// parseSystemProxyURL 把注册表 ProxyEnable/ProxyServer 解析成给
// http.Transport 用的代理 URL。scheme 是目标请求协议（https/http）。
// 支持两种写法：单一 "host:port"（按 http 代理），以及分协议
// "http=host:port;https=host:port;socks=host:port"（https 请求优先
// https 项，其次 http 项，最后 socks 项转 socks5://）。
// 开关关着、地址为空或解析不合法时返回 nil（直连）。
// PAC（AutoConfigURL）不在此处理：只有 PAC 没有 ProxyServer 时直连。
func parseSystemProxyURL(enable bool, server, scheme string) *url.URL {
	if !enable {
		return nil
	}
	server = strings.TrimSpace(server)
	if server == "" {
		return nil
	}
	entries := map[string]string{}
	single := ""
	for _, part := range strings.Split(server, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "="); i >= 0 {
			proto := strings.ToLower(strings.TrimSpace(part[:i]))
			addr := strings.TrimSpace(part[i+1:])
			if proto != "" && addr != "" {
				entries[proto] = addr
			}
			continue
		}
		if single == "" {
			single = part
		}
	}
	if len(entries) == 0 {
		if single == "" {
			return nil
		}
		return proxyAddrURL(single, "http")
	}
	var order []string
	if strings.EqualFold(scheme, "https") {
		order = []string{"https", "http", "socks"}
	} else {
		order = []string{"http", "https", "socks"}
	}
	for _, proto := range order {
		addr, ok := entries[proto]
		if !ok {
			continue
		}
		def := "http"
		if proto == "socks" {
			def = "socks5"
		}
		if u := proxyAddrURL(addr, def); u != nil {
			return u
		}
	}
	return nil
}

// proxyAddrURL 把单个代理地址（可带 scheme）解析成 URL 并校验。
// defScheme 是地址没写 scheme 时默认用的协议。
func proxyAddrURL(addr, defScheme string) *url.URL {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	raw := addr
	if !strings.Contains(addr, "://") {
		raw = defScheme + "://" + addr
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil
	}
	if u.Path != "" && u.Path != "/" {
		return nil
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " \t") {
		return nil
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return nil
		}
	} else if strings.Contains(u.Host, ":") && net.ParseIP(host) == nil {
		// host: 后面端口为空/非法（如 "127.0.0.1:"、"127.0.0.1:abc"）。
		return nil
	}
	u.Path = ""
	return u
}
