package warp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"homelink/internal/model"
)

// EndpointSettings 是端点池设置，持久化为 endpoint.json。
type EndpointSettings struct {
	AccountType string            // warp / zt
	Manual      string            // 手动端点多行文本，每行 IP:端口
	IPPref      string            // auto / v4 / v6
	Subs        []string          // 自定义端点订阅 URL
	Links       map[string]string // 内置订阅链接覆盖（relay/ipv6/zt/zt6）
	UseV6       bool              // 是否启用 IPv6 端点
}

// 内置端点订阅（第三方投稿中继与 ZeroTrust 列表）。
var builtinLinks = map[string]struct {
	url   string
	label string
}{
	"relay": {"https://masque.pages.dev/endpoint/3rd/warp-ipv4.txt", "投稿中继"},
	"ipv6":  {"https://masque.pages.dev/endpoint/3rd/warp-ipv6.txt", "IPv6"},
	"zt":    {"https://masque.pages.dev/endpoint/3rd/zt-ipv4.txt", "ZT"},
	"zt6":   {"https://masque.pages.dev/endpoint/3rd/zt-ipv6.txt", "ZT-IPv6"},
}

// Links 键别名，容忍不同调用方的命名。
var linkAliases = map[string][]string{
	"relay": {"relay", "warp3rd", "third", "warp-3rd", "投稿中继"},
	"ipv6":  {"ipv6", "warpIpv6", "warp-ipv6", "IPv6"},
	"zt":    {"zt", "ztIpv4", "zt-ipv4", "ZT"},
	"zt6":   {"zt6", "ztIpv6", "zt-ipv6", "ZT-IPv6"},
}

func (s EndpointSettings) link(key string) string {
	for _, alias := range linkAliases[key] {
		if v := strings.TrimSpace(s.Links[alias]); v != "" {
			return v
		}
	}
	return builtinLinks[key].url
}

func (s EndpointSettings) normalized() EndpointSettings {
	if s.AccountType != "zt" {
		s.AccountType = "warp"
	}
	switch s.IPPref {
	case "v4", "v6":
	default:
		s.IPPref = "auto"
	}
	return s
}

type endpointSettingsDoc struct {
	AccountType string            `json:"accountType"`
	Mode        string            `json:"mode,omitempty"` // 旧版字段，迁移用
	Manual      string            `json:"manual"`
	Subs        []string          `json:"subs"`
	Links       map[string]string `json:"links"`
	UseV6       *bool             `json:"useV6,omitempty"`
	IPPref      string            `json:"ipPref,omitempty"`
}

func defaultEndpointSettings() EndpointSettings {
	links := make(map[string]string, len(builtinLinks))
	for k, v := range builtinLinks {
		links[k] = v.url
	}
	return EndpointSettings{
		AccountType: "warp",
		IPPref:      "auto",
		Links:       links,
		UseV6:       true,
	}
}

// LoadEndpointSettings 读取 dir/endpoint.json；缺失或损坏返回默认值。
func LoadEndpointSettings(dir string) EndpointSettings {
	s := defaultEndpointSettings()
	if dir == "" {
		return s
	}
	data, err := os.ReadFile(filepath.Join(dir, "endpoint.json"))
	if err != nil {
		return s
	}
	var doc endpointSettingsDoc
	if json.Unmarshal(data, &doc) != nil {
		return s
	}
	if doc.AccountType != "" {
		s.AccountType = doc.AccountType
	}
	s.Manual = doc.Manual
	s.Subs = doc.Subs
	for k, v := range doc.Links {
		if strings.TrimSpace(v) != "" {
			s.Links[k] = v
		}
	}
	if doc.UseV6 != nil {
		s.UseV6 = *doc.UseV6
	}
	s.IPPref = doc.IPPref
	if s.IPPref == "" {
		// 旧版 mode 迁移：v4/v6 直接对应偏好，manual 归 auto。
		if doc.Mode == "v4" || doc.Mode == "v6" {
			s.IPPref = doc.Mode
		} else {
			s.IPPref = "auto"
		}
	}
	return s.normalized()
}

// SaveEndpointSettings 原子写入 dir/endpoint.json。
func SaveEndpointSettings(dir string, s EndpointSettings) error {
	if dir == "" {
		return fmt.Errorf("端点设置目录为空")
	}
	s = s.normalized()
	useV6 := s.UseV6
	doc := endpointSettingsDoc{
		AccountType: s.AccountType,
		Manual:      s.Manual,
		Subs:        s.Subs,
		Links:       s.Links,
		UseV6:       &useV6,
		IPPref:      s.IPPref,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "endpoint.json"), data, 0o600)
}

// Pool 是一次端点池拉取结果。
type Pool struct {
	Endpoints []model.Endpoint
	Info      string
}

type endpointCacheDoc struct {
	At        time.Time        `json:"at"`
	Account   string           `json:"account"`
	Endpoints []model.Endpoint `json:"endpoints"`
}

const endpointCacheFile = "endpoints-cache.json"

// 内置 IPv4 快照（非禁用段边缘地址），拉取全失败或 IPv4 不足时补齐。
var snapshotV4 = []model.Endpoint{
	{Host: "188.114.96.1", Port: 443, Label: "优选快照"},
	{Host: "188.114.97.1", Port: 443, Label: "优选快照"},
	{Host: "188.114.98.1", Port: 443, Label: "优选快照"},
	{Host: "188.114.99.1", Port: 443, Label: "优选快照"},
}

var (
	bgRefreshRunning atomic.Bool
	bgRefreshMu      sync.Mutex
	bgRefreshLast    time.Time
)

// minPoolSize 是端点池可用下限：低于它说明来源拉取/解析出了问题
// （如只剩 1 条投稿中继），连接前必须先同步刷新并用缓存/快照补齐，
// 不能拿着一两条就去竞速、全挂了才报错。
const minPoolSize = 8

// FetchPool 取端点池：无手动端点且缓存 12 小时内、账号类型匹配、
// 且条数够用时直接用缓存并后台单飞刷新；缓存过少时同步刷新一次。
// 刷新并行拉取各订阅合并，条数不足时合并上次缓存与内置快照补齐，
// 全失败依次用上次缓存、内置快照兜底，再做上限截断。
func FetchPool(ctx context.Context, dir string, s EndpointSettings, force bool) Pool {
	s = s.normalized()
	manual := ParseEndpointLines(s.Manual, "手动")

	if !force && len(manual) == 0 && dir != "" {
		if cache, ok := readEndpointCache(dir); ok &&
			cache.Account == s.AccountType &&
			time.Since(cache.At) < 12*time.Hour {
			eps := capPool(filterByPref(FilterOfficial(cache.Endpoints), s.IPPref))
			if len(eps) >= minPoolSize {
				maybeBackgroundRefresh(dir, s)
				return Pool{
					Endpoints: eps,
					Info: fmt.Sprintf("端点池 %d 条（缓存，%s 拉取）",
						len(eps), cache.At.Format("01-02 15:04")),
				}
			}
			// 缓存只有一两条：同步刷新补齐后再连接，不走后台刷新碰运气。
		}
	}
	return fetchPoolFresh(ctx, dir, s, manual)
}

func maybeBackgroundRefresh(dir string, s EndpointSettings) {
	bgRefreshMu.Lock()
	if time.Since(bgRefreshLast) < 30*time.Minute {
		bgRefreshMu.Unlock()
		return
	}
	bgRefreshLast = time.Now()
	bgRefreshMu.Unlock()
	if !bgRefreshRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer bgRefreshRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		fetchPoolFresh(ctx, dir, s, nil)
	}()
}

type subSource struct {
	url   string
	label string
}

// sourcesFor 按账号类型与 IP 偏好决定拉哪些内置源。
func sourcesFor(s EndpointSettings) []subSource {
	wantV4 := s.IPPref != "v6"
	wantV6 := s.IPPref == "v6" || (s.IPPref == "auto" && s.UseV6)
	var keys []string
	if s.AccountType == "zt" {
		if wantV4 {
			keys = append(keys, "zt")
		}
		if wantV6 {
			keys = append(keys, "zt6")
		}
	} else {
		if wantV4 {
			keys = append(keys, "relay")
		}
		if wantV6 {
			keys = append(keys, "ipv6")
		}
	}
	out := make([]subSource, 0, len(keys))
	for _, k := range keys {
		out = append(out, subSource{url: s.link(k), label: builtinLinks[k].label})
	}
	return out
}

func fetchPoolFresh(ctx context.Context, dir string, s EndpointSettings, manual []model.Endpoint) Pool {
	// 自定义订阅在前、内置订阅在后；手动端点恒最前。
	var sources []subSource
	for _, u := range s.Subs {
		if u = strings.TrimSpace(u); u != "" {
			sources = append(sources, subSource{url: u, label: "自定义"})
		}
	}
	sources = append(sources, sourcesFor(s)...)

	type result struct {
		eps []model.Endpoint
		err error
	}
	results := make([]result, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(i int, src subSource) {
			defer wg.Done()
			body, err := fetchEndpointText(ctx, src.url)
			if err != nil {
				results[i].err = err
				return
			}
			results[i].eps = ParseEndpointLines(body, src.label)
		}(i, src)
	}
	wg.Wait()

	var fetched []model.Endpoint
	var notes []string
	anySuccess := false
	for i, src := range sources {
		if results[i].err != nil {
			notes = append(notes, src.label+" 拉取失败")
			continue
		}
		anySuccess = true
		notes = append(notes, fmt.Sprintf("%s %d 条", src.label, len(results[i].eps)))
		fetched = append(fetched, results[i].eps...)
	}
	fetched = FilterOfficial(dedupeEndpoints(fetched))

	var cacheDoc endpointCacheDoc
	var haveCache bool
	if dir != "" {
		cacheDoc, haveCache = readEndpointCache(dir)
	}

	info := ""
	var pool []model.Endpoint
	if anySuccess && len(fetched) > 0 {
		pool = append(append([]model.Endpoint(nil), manual...), fetched...)
		info = fmt.Sprintf("端点池已更新（%s，%s）",
			strings.Join(notes, "、"), time.Now().Format("15:04"))
	} else {
		// 全失败兜底：上次缓存 → 内置快照。
		pool = append([]model.Endpoint(nil), manual...)
		switch {
		case haveCache && cacheDoc.Account == s.AccountType && len(cacheDoc.Endpoints) > 0:
			pool = append(pool, FilterOfficial(cacheDoc.Endpoints)...)
			info = fmt.Sprintf("端点订阅拉取失败，使用上次缓存（%s 拉取）",
				cacheDoc.At.Format("01-02 15:04"))
		case s.AccountType != "zt":
			pool = append(pool, snapshotV4...)
			info = "端点订阅拉取失败，使用内置快照"
		default:
			info = "端点订阅拉取失败，且无缓存可用"
		}
		if len(manual) > 0 {
			info += "；手动端点优先"
		}
	}

	pool = dedupeEndpoints(FilterOfficial(pool))
	pool = filterByPref(pool, s.IPPref)

	// 补齐：池子总条数不足下限，或（偏好非 v6、非 ZT 时）IPv4 少于 4 条，
	// 就把上次缓存与内置快照合并进来补到下限。以前只在 IPv4<4 时补、
	// 且补齐结果不进缓存，下一次读缓存又只剩拉到的那一两条。
	needTopUp := len(pool) < minPoolSize ||
		(s.IPPref != "v6" && s.AccountType != "zt" && countFamily(pool, false) < 4)
	if needTopUp {
		before := len(pool)
		var donors []model.Endpoint
		if haveCache && cacheDoc.Account == s.AccountType {
			donors = append(donors, cacheDoc.Endpoints...)
		}
		if s.AccountType != "zt" && s.IPPref != "v6" {
			donors = append(donors, snapshotV4...)
		}
		seen := make(map[string]bool, len(pool))
		for _, e := range pool {
			seen[e.Addr()] = true
		}
		v4Need := s.IPPref != "v6" && s.AccountType != "zt"
		for _, d := range filterByPref(FilterOfficial(donors), s.IPPref) {
			if len(pool) >= minPoolSize && (!v4Need || countFamily(pool, false) >= 4) {
				break
			}
			if seen[d.Addr()] {
				continue
			}
			seen[d.Addr()] = true
			pool = append(pool, d)
		}
		if len(pool) > before {
			info += fmt.Sprintf("；端点不足，已用缓存/快照补齐 %d 条", len(pool)-before)
		}
	}

	pool = capPool(pool)

	// 写缓存：存补齐后的池子（不含手动），且绝不用更小的池子覆盖
	// 已有的大缓存——某次来源只返回 1 条时，旧缓存要留着兜底。
	if dir != "" && anySuccess && len(fetched) > 0 {
		manualAddr := make(map[string]bool, len(manual))
		for _, e := range manual {
			manualAddr[e.Addr()] = true
		}
		var candidate []model.Endpoint
		for _, e := range pool {
			if !manualAddr[e.Addr()] {
				candidate = append(candidate, e)
			}
		}
		oldCount := 0
		if haveCache && cacheDoc.Account == s.AccountType {
			oldCount = len(FilterOfficial(cacheDoc.Endpoints))
		}
		if len(candidate) >= oldCount && len(candidate) > 0 {
			writeEndpointCache(dir, endpointCacheDoc{
				At: time.Now(), Account: s.AccountType, Endpoints: candidate,
			})
		}
	}
	return Pool{Endpoints: pool, Info: info}
}

// fetchEndpointText 拉一个端点订阅，失败重试一次（来源偶发超时/重置
// 不应直接让池子少一大截）。单次 4 秒，两次最坏约 8 秒，各来源并行。
func fetchEndpointText(ctx context.Context, rawURL string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		body, err := fetchEndpointTextOnce(ctx, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return "", lastErr
}

func fetchEndpointTextOnce(ctx context.Context, rawURL string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "clash.meta")
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func readEndpointCache(dir string) (endpointCacheDoc, bool) {
	data, err := os.ReadFile(filepath.Join(dir, endpointCacheFile))
	if err != nil {
		return endpointCacheDoc{}, false
	}
	var doc endpointCacheDoc
	if json.Unmarshal(data, &doc) != nil {
		return endpointCacheDoc{}, false
	}
	return doc, true
}

func writeEndpointCache(dir string, doc endpointCacheDoc) {
	data, err := json.Marshal(doc)
	if err != nil {
		return
	}
	_ = writeFileAtomic(filepath.Join(dir, endpointCacheFile), data, 0o600)
}

// ParseEndpointLines 解析端点文本：每行一条，@ 与 | 后内容截断；
// 支持 [ipv6]:port、[ipv6]（默认 443）、host:port、裸主机（默认
// 443）。端口须为正整数，按地址去重保序。
func ParseEndpointLines(text, label string) []model.Endpoint {
	var out []model.Endpoint
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.Index(line, "://"); i >= 0 {
			line = line[i+3:]
			if j := strings.Index(line, "/"); j >= 0 {
				line = line[:j]
			}
		}
		if i := strings.IndexAny(line, "@|"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		line = strings.Trim(fields[0], ",;")
		host, port := parseEndpointToken(line)
		if host == "" || port <= 0 || port > 65535 {
			continue
		}
		ep := model.Endpoint{Host: host, Port: port, Label: label}
		if seen[ep.Addr()] {
			continue
		}
		seen[ep.Addr()] = true
		out = append(out, ep)
	}
	return out
}

func parseEndpointToken(token string) (string, int) {
	if strings.HasPrefix(token, "[") {
		end := strings.Index(token, "]")
		if end < 0 {
			return "", 0
		}
		host := token[1:end]
		rest := token[end+1:]
		if rest == "" {
			return host, 443
		}
		if strings.HasPrefix(rest, ":") {
			port, err := strconv.Atoi(rest[1:])
			if err != nil {
				return "", 0
			}
			return host, port
		}
		return "", 0
	}
	if host, portStr, err := net.SplitHostPort(token); err == nil {
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0
		}
		return host, port
	}
	// 裸 IPv6（多个冒号且整体是合法 IP）或裸主机名/IPv4：默认 443。
	if strings.Count(token, ":") >= 2 {
		if ip := net.ParseIP(token); ip != nil {
			return token, 443
		}
		return "", 0
	}
	if strings.Contains(token, ":") {
		return "", 0 // host:非数字端口
	}
	return token, 443
}

func dedupeEndpoints(eps []model.Endpoint) []model.Endpoint {
	seen := make(map[string]bool, len(eps))
	out := make([]model.Endpoint, 0, len(eps))
	for _, e := range eps {
		if seen[e.Addr()] {
			continue
		}
		seen[e.Addr()] = true
		out = append(out, e)
	}
	return out
}

func isIPv6Host(host string) bool {
	return strings.Contains(host, ":")
}

func countFamily(eps []model.Endpoint, v6 bool) int {
	c := 0
	for _, e := range eps {
		if isIPv6Host(e.Host) == v6 {
			c++
		}
	}
	return c
}

func filterByPref(eps []model.Endpoint, pref string) []model.Endpoint {
	if pref != "v4" && pref != "v6" {
		return eps
	}
	out := make([]model.Endpoint, 0, len(eps))
	for _, e := range eps {
		isV6 := isIPv6Host(e.Host)
		// 主机名端点家族未知，两种偏好都保留。
		isName := net.ParseIP(e.Host) == nil
		if pref == "v4" && isV6 {
			continue
		}
		if pref == "v6" && !isV6 && !isName {
			continue
		}
		out = append(out, e)
	}
	return out
}

// capPool 池上限：IPv4 24 条、IPv6 24 条，保序截断。
func capPool(eps []model.Endpoint) []model.Endpoint {
	var v4, v6 int
	out := make([]model.Endpoint, 0, len(eps))
	for _, e := range eps {
		if isIPv6Host(e.Host) {
			if v6 >= 24 {
				continue
			}
			v6++
		} else {
			if v4 >= 24 {
				continue
			}
			v4++
		}
		out = append(out, e)
	}
	return out
}

// FilterOfficial 过滤官方 anycast 段 162.159.192.0/20 与标签含
// 「官方」的端点，该段永不入选。
func FilterOfficial(eps []model.Endpoint) []model.Endpoint {
	out := make([]model.Endpoint, 0, len(eps))
	for _, e := range eps {
		if strings.Contains(e.Label, "官方") || isOfficialHost(e.Host) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func isOfficialHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// 162.159.192.0/20 → 第三段 192..207
	return v4[0] == 162 && v4[1] == 159 && v4[2] >= 192 && v4[2] <= 207
}

// ExpandAltPorts 为 443 端点同主机补 4443/8443/8095 变体
// （少被 QoS），最多补 24 台主机；变体追加在原列表之后。
func ExpandAltPorts(eps []model.Endpoint) []model.Endpoint {
	eps = FilterOfficial(eps)
	seen := make(map[string]bool, len(eps))
	for _, e := range eps {
		seen[e.Addr()] = true
	}
	var variants []model.Endpoint
	hosts := 0
	doneHost := make(map[string]bool)
	for _, e := range eps {
		if e.Port != 443 || doneHost[e.Host] {
			continue
		}
		if hosts >= 24 {
			break
		}
		doneHost[e.Host] = true
		hosts++
		for _, port := range []int{4443, 8443, 8095} {
			v := model.Endpoint{Host: e.Host, Port: port, Label: e.Label}
			if seen[v.Addr()] {
				continue
			}
			seen[v.Addr()] = true
			variants = append(variants, v)
		}
	}
	return append(append([]model.Endpoint(nil), eps...), variants...)
}

// ---- 上次成功端点记忆 ----

type lastGoodDoc struct {
	Name  string    `json:"name"`
	Delay int       `json:"delay"`
	At    time.Time `json:"at"`
}

// LoadLastGood 读取上次成功端点名与延迟；无记录或官方段返回空。
func LoadLastGood(dir string) (name string, delayMs int) {
	if dir == "" {
		return "", 0
	}
	data, err := os.ReadFile(filepath.Join(dir, "warp-last-good.json"))
	if err != nil {
		return "", 0
	}
	var doc lastGoodDoc
	if json.Unmarshal(data, &doc) != nil || doc.Name == "" {
		return "", 0
	}
	if isOfficialName(doc.Name) {
		return "", 0
	}
	return doc.Name, doc.Delay
}

// SaveLastGood 记录上次成功端点；官方段名字不记并清除旧记录。
func SaveLastGood(dir, name string, delayMs int) {
	if dir == "" {
		return
	}
	path := filepath.Join(dir, "warp-last-good.json")
	if name == "" || isOfficialName(name) {
		_ = os.Remove(path)
		return
	}
	data, err := json.Marshal(lastGoodDoc{Name: name, Delay: delayMs, At: time.Now()})
	if err != nil {
		return
	}
	_ = writeFileAtomic(path, data, 0o600)
}

// isOfficialName 判断端点名是否指向官方段（含「官方」字样或
// 名字尾部地址落在官方段）。
func isOfficialName(name string) bool {
	if strings.Contains(name, "官方") {
		return true
	}
	addr := name
	if i := strings.LastIndex(name, " "); i >= 0 {
		addr = name[i+1:]
	}
	addr = strings.TrimSuffix(addr, "（第三方）")
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	return isOfficialHost(host)
}

// sortEndpointsByWeight 供候选规划按权重稳定排序（见 plan.go）。
func sortEndpointsByWeight(eps []model.Endpoint, weight func(model.Endpoint) int) {
	sort.SliceStable(eps, func(i, j int) bool {
		return weight(eps[i]) < weight(eps[j])
	})
}
