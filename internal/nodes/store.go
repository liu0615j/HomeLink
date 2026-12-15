// Package nodes 维护 VPN Gate 家宽节点池：多源拉取、CSV 解析、
// 分类排序、磁盘缓存、握手探活与免费订阅聚合。
package nodes

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"homelink/internal/model"
)

// Store 是并发安全的节点池。代次计数防止已被清除或被新一轮取代的
// 旧刷新把结果写回。
type Store struct {
	mu        sync.RWMutex
	nodes     []model.Node
	source    string
	updatedAt time.Time
	fromCache bool
	errStr    string
	gen       int
	cacheDir  string
}

// NewStore 创建节点池。cacheDir 为空时依次取 HL_CACHE_DIR、
// 用户缓存目录 HomeLink/cache、可执行文件同目录 cache、临时目录。
func NewStore(cacheDir string) *Store {
	if strings.TrimSpace(cacheDir) == "" {
		cacheDir = defaultCacheDir()
	}
	return &Store{cacheDir: cacheDir}
}

func defaultCacheDir() string {
	if v := strings.TrimSpace(os.Getenv("HL_CACHE_DIR")); v != "" {
		return v
	}
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "HomeLink", "cache")
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return filepath.Join(filepath.Dir(exe), "cache")
	}
	return filepath.Join(os.TempDir(), "HomeLink", "cache")
}

const (
	cacheCSVName  = "vpngate.csv"
	cacheMetaName = "vpngate-meta.json"
)

type cacheMeta struct {
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetchedAt"`
}

// LoadCache 把磁盘缓存载入内存先行展示；已有数据时不覆盖。
// 返回是否成功载入。
func (s *Store) LoadCache() bool {
	s.mu.RLock()
	has := len(s.nodes) > 0
	s.mu.RUnlock()
	if has {
		return false
	}
	nodes, source, at, err := s.readCache()
	if err != nil || len(nodes) == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nodes) > 0 {
		return false
	}
	s.nodes = nodes
	s.source = source
	s.updatedAt = at
	s.fromCache = true
	s.errStr = ""
	s.gen++
	return true
}

func (s *Store) readCache() ([]model.Node, string, time.Time, error) {
	csvPath := filepath.Join(s.cacheDir, cacheCSVName)
	raw, err := os.ReadFile(csvPath)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	nodes := parseCSV(string(raw))
	if countWithConfig(nodes) == 0 {
		return nil, "", time.Time{}, fmt.Errorf("缓存无带配置节点")
	}
	meta := cacheMeta{}
	if data, err := os.ReadFile(filepath.Join(s.cacheDir, cacheMetaName)); err == nil {
		_ = json.Unmarshal(data, &meta)
	}
	orig := meta.Source
	if orig == "" {
		orig = "unknown"
	}
	at := meta.FetchedAt
	if at.IsZero() {
		if fi, err := os.Stat(csvPath); err == nil {
			at = fi.ModTime()
		}
	}
	return nodes, "cache:" + orig, at, nil
}

func (s *Store) writeCache(raw, source string, at time.Time) {
	if err := os.MkdirAll(s.cacheDir, 0o755); err != nil {
		return
	}
	if err := os.WriteFile(filepath.Join(s.cacheDir, cacheCSVName), []byte(raw), 0o644); err != nil {
		return
	}
	data, err := json.Marshal(cacheMeta{Source: source, FetchedAt: at})
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(s.cacheDir, cacheMetaName), data, 0o644)
}

// Refresh 拉取一轮新列表。成功后立即上架，探活在后台对副本执行并
// 按 ID 回写连通状态；期间列表被清除或被更新一轮取代则整轮丢弃。
func (s *Store) Refresh(ctx context.Context) error {
	s.mu.RLock()
	empty := len(s.nodes) == 0
	s.mu.RUnlock()
	if empty {
		s.LoadCache()
	}
	s.mu.RLock()
	startGen := s.gen
	s.mu.RUnlock()

	raw, source, nodes, err := fetchNodes(ctx)
	if err != nil {
		s.mu.Lock()
		if s.gen == startGen {
			s.errStr = err.Error()
		}
		s.mu.Unlock()
		return err
	}
	now := time.Now()
	s.mu.Lock()
	if s.gen != startGen {
		s.mu.Unlock()
		return nil // 已被清除/取代，丢弃本轮
	}
	s.nodes = nodes
	s.source = source
	s.updatedAt = now
	s.fromCache = false
	s.errStr = ""
	s.gen++
	roundAt := now
	s.mu.Unlock()

	s.writeCache(raw, source, now)

	// 后台探活：对副本并发探测，完成后按 ID 回写。
	cp := make([]model.Node, len(nodes))
	copy(cp, nodes)
	go func() {
		probeAll(cp)
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.updatedAt.Equal(roundAt) {
			return // 已被更新一轮取代
		}
		reachByID := make(map[int]string, len(cp))
		for _, n := range cp {
			reachByID[n.ID] = n.Reach
		}
		for i := range s.nodes {
			if r, ok := reachByID[s.nodes[i].ID]; ok {
				s.nodes[i].Reach = r
			}
		}
	}()
	return nil
}

// Snapshot 返回当前池子的副本与元信息。
func (s *Store) Snapshot() (nodes []model.Node, source string, updatedAt time.Time, fromCache bool, errStr string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nodes = make([]model.Node, len(s.nodes))
	copy(nodes, s.nodes)
	return nodes, s.source, s.updatedAt, s.fromCache, s.errStr
}

// Filter 按国家/协议/疑似住宅筛选，恒排除机房类，按当前连通状态
// 动态排序后截断；全部国家且需截断时每国保底 1 个。
func (s *Store) Filter(cc, proto string, residential bool, limit int) []model.Node {
	if limit <= 0 {
		limit = 30
	}
	cc = strings.ToUpper(strings.TrimSpace(cc))
	proto = strings.ToLower(strings.TrimSpace(proto))
	s.mu.RLock()
	all := make([]model.Node, len(s.nodes))
	copy(all, s.nodes)
	s.mu.RUnlock()

	var out []model.Node
	for _, n := range all {
		if n.Class == "datacenter" {
			continue
		}
		if cc != "" && !strings.EqualFold(n.CountryCC, cc) {
			continue
		}
		if proto != "" && !strings.EqualFold(n.Proto, proto) {
			continue
		}
		if residential && n.Class != "residential" {
			continue
		}
		out = append(out, n)
	}
	sortNodes(out)
	if len(out) <= limit {
		return out
	}
	if cc != "" {
		return out[:limit]
	}
	// 每国保底：先取每国最靠前 1 个，再按原排序补满，最后按原排序返回。
	picked := make(map[int]bool, limit)
	seenCC := make(map[string]bool)
	for _, n := range out {
		if len(picked) >= limit {
			break
		}
		key := strings.ToUpper(n.CountryCC)
		if key == "" || seenCC[key] {
			continue
		}
		seenCC[key] = true
		picked[n.ID] = true
	}
	for _, n := range out {
		if len(picked) >= limit {
			break
		}
		picked[n.ID] = true
	}
	res := make([]model.Node, 0, limit)
	for _, n := range out {
		if picked[n.ID] {
			res = append(res, n)
		}
	}
	return res
}

// CountryStat 是单个国家的节点统计（排除机房类）。
type CountryStat struct {
	CC          string
	Name        string
	Total       int
	Residential int
}

var focusCountries = []string{"JP", "US", "KR", "TW", "SG", "AU", "CA", "GB", "DE", "FR", "NL"}

func focusRank(cc string) int {
	for i, c := range focusCountries {
		if c == cc {
			return i
		}
	}
	return len(focusCountries)
}

// CountryStats 汇总各国总数与疑似住宅数：重点国家优先、
// 其次疑似住宅数降序、再按代码字母序。
func (s *Store) CountryStats() []CountryStat {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byCC := make(map[string]*CountryStat)
	for _, n := range s.nodes {
		if n.Class == "datacenter" || n.CountryCC == "" {
			continue
		}
		cc := strings.ToUpper(n.CountryCC)
		st, ok := byCC[cc]
		if !ok {
			st = &CountryStat{CC: cc, Name: n.Country}
			byCC[cc] = st
		}
		if st.Name == "" {
			st.Name = n.Country
		}
		st.Total++
		if n.Class == "residential" {
			st.Residential++
		}
	}
	out := make([]CountryStat, 0, len(byCC))
	for _, st := range byCC {
		out = append(out, *st)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := focusRank(out[i].CC), focusRank(out[j].CC)
		if ri != rj {
			return ri < rj
		}
		if out[i].Residential != out[j].Residential {
			return out[i].Residential > out[j].Residential
		}
		return out[i].CC < out[j].CC
	})
	return out
}

// HomeCandidates 取某国家可拨的家宽候选：疑似住宅 + TCP + 带配置，
// 动态排序，点选 IP 排最前。limit<=0 时不截断。
func (s *Store) HomeCandidates(cc string, limit int, pinnedIP string) []model.Node {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	s.mu.RLock()
	var out []model.Node
	for _, n := range s.nodes {
		if !strings.EqualFold(n.CountryCC, cc) {
			continue
		}
		if n.Class != "residential" || n.Proto != "tcp" || !n.HasConfig {
			continue
		}
		out = append(out, n)
	}
	s.mu.RUnlock()
	sortNodes(out)
	if pinnedIP != "" {
		for i, n := range out {
			if n.IP == pinnedIP && i > 0 {
				copy(out[1:i+1], out[0:i])
				out[0] = n
				break
			}
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// HomeCountry 是家宽预加载里一个国家的候选集合。
type HomeCountry struct {
	CC    string
	Label string
	Count int
	Nodes []model.Node
}

var homeCountryOrder = []string{"JP", "US", "KR", "GB", "DE"}

var countryCN = map[string]string{
	"JP": "日本", "US": "美国", "KR": "韩国", "GB": "英国", "DE": "德国",
	"TW": "台湾", "SG": "新加坡", "AU": "澳大利亚", "CA": "加拿大",
	"FR": "法国", "NL": "荷兰", "HK": "香港", "IN": "印度", "BR": "巴西",
	"IT": "意大利", "ES": "西班牙", "SE": "瑞典", "CH": "瑞士", "PL": "波兰",
	"RO": "罗马尼亚", "UA": "乌克兰", "RU": "俄罗斯", "TR": "土耳其",
	"MX": "墨西哥", "AR": "阿根廷", "ZA": "南非", "TH": "泰国", "VN": "越南",
	"MY": "马来西亚", "ID": "印度尼西亚", "PH": "菲律宾", "NZ": "新西兰",
	"NO": "挪威", "FI": "芬兰", "DK": "丹麦", "AT": "奥地利", "BE": "比利时",
	"CZ": "捷克", "HU": "匈牙利", "PT": "葡萄牙", "GR": "希腊", "IE": "爱尔兰",
	"IL": "以色列", "AE": "阿联酋", "CL": "智利", "CO": "哥伦比亚", "PE": "秘鲁",
}

// HomeCountries 按 JP/US/KR/GB/DE 优先、其余按节点数降序返回
// 各国家宽候选（疑似住宅 + TCP + 带配置）。
func (s *Store) HomeCountries() []HomeCountry {
	s.mu.RLock()
	byCC := make(map[string][]model.Node)
	for _, n := range s.nodes {
		if n.Class != "residential" || n.Proto != "tcp" || !n.HasConfig || n.CountryCC == "" {
			continue
		}
		cc := strings.ToUpper(n.CountryCC)
		byCC[cc] = append(byCC[cc], n)
	}
	s.mu.RUnlock()

	var rest []string
	for cc := range byCC {
		known := false
		for _, c := range homeCountryOrder {
			if c == cc {
				known = true
				break
			}
		}
		if !known {
			rest = append(rest, cc)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		if len(byCC[rest[i]]) != len(byCC[rest[j]]) {
			return len(byCC[rest[i]]) > len(byCC[rest[j]])
		}
		return rest[i] < rest[j]
	})

	var out []HomeCountry
	appendCC := func(cc string) {
		ns := byCC[cc]
		if len(ns) == 0 {
			return
		}
		sortNodes(ns)
		label := cc
		if cn, ok := countryCN[cc]; ok {
			label = cn + " " + cc
		} else if ns[0].Country != "" {
			label = ns[0].Country + " " + cc
		}
		out = append(out, HomeCountry{CC: cc, Label: label, Count: len(ns), Nodes: ns})
	}
	for _, cc := range homeCountryOrder {
		appendCC(cc)
	}
	for _, cc := range rest {
		appendCC(cc)
	}
	return out
}

// Find 按 ID 查节点，返回副本指针；不存在返回 nil。
func (s *Store) Find(id int) *model.Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.nodes {
		if s.nodes[i].ID == id {
			n := s.nodes[i]
			return &n
		}
	}
	return nil
}

// Clear 清空内存列表并删除磁盘缓存两文件，代次加一使在跑的
// 旧刷新不回写。
func (s *Store) Clear() {
	s.mu.Lock()
	s.nodes = nil
	s.source = ""
	s.updatedAt = time.Time{}
	s.fromCache = false
	s.errStr = ""
	s.gen++
	s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.cacheDir, cacheCSVName))
	_ = os.Remove(filepath.Join(s.cacheDir, cacheMetaName))
}

// Counts 汇总总数、带配置数、TCP 通数（tcp-ok 与 handshake-ok）、
// 已握手数。
func (s *Store) Counts() (total, hasConfig, tcpOK, handshakeOK int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total = len(s.nodes)
	for _, n := range s.nodes {
		if n.HasConfig {
			hasConfig++
		}
		switch n.Reach {
		case "handshake-ok":
			handshakeOK++
			tcpOK++
		case "tcp-ok":
			tcpOK++
		}
	}
	return
}

func countWithConfig(nodes []model.Node) int {
	c := 0
	for _, n := range nodes {
		if n.HasConfig {
			c++
		}
	}
	return c
}

// ---- 拉取 ----

type fetchSource struct {
	name string
	url  string
}

var mirrorHosts = []string{
	"cdn.jsdelivr.net",
	"fastly.jsdelivr.net",
	"gcore.jsdelivr.net",
	"testingcf.jsdelivr.net",
	"quantil.jsdelivr.net",
}

const mirrorRepo = "GeorgeXie2333/vpngate-list-mirror"

// fetchNodes 按顺序逐源尝试，任一源解析出带配置节点即成功。
func fetchNodes(ctx context.Context) (raw, source string, nodes []model.Node, err error) {
	if offline := strings.TrimSpace(os.Getenv("HL_OFFLINE_CSV")); offline != "" {
		data, rerr := os.ReadFile(offline)
		if rerr != nil {
			return "", "", nil, fmt.Errorf("离线 CSV 读取失败: %w", rerr)
		}
		ns := parseCSV(string(data))
		if countWithConfig(ns) == 0 {
			return "", "", nil, fmt.Errorf("离线 CSV 无带配置节点")
		}
		return string(data), "offline:" + offline, ns, nil
	}

	client := sourceHTTPClient()
	sources := []fetchSource{
		{"vpngate-https", "https://www.vpngate.net/api/iphone/"},
		{"vpngate-http", "http://www.vpngate.net/api/iphone/"},
	}
	ref := discoverMirrorRef(ctx, client)
	for _, host := range mirrorHosts {
		sources = append(sources, fetchSource{
			"mirror-" + host,
			"https://" + host + "/gh/" + mirrorRepo + "@" + ref + "/data/vpngate.csv",
		})
	}
	rawRef := ref
	if rawRef == "latest" {
		rawRef = "main"
	}
	sources = append(sources, fetchSource{
		"github-raw",
		"https://raw.githubusercontent.com/" + mirrorRepo + "/" + rawRef + "/data/vpngate.csv",
	})

	var lastErr error
	for _, src := range sources {
		body, ferr := fetchOne(ctx, client, src.url)
		if ferr != nil {
			lastErr = fmt.Errorf("%s: %w", src.name, ferr)
			continue
		}
		ns := parseCSV(body)
		if countWithConfig(ns) == 0 {
			lastErr = fmt.Errorf("%s: 无带配置节点", src.name)
			continue
		}
		return body, src.name, ns, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("全部节点来源均失败")
	}
	return "", "", nil, fmt.Errorf("节点列表拉取失败（%w）", lastErr)
}

// discoverMirrorRef 读镜像仓库 latest.json 取校验过的提交 SHA，
// 失败回退 "latest"。
func discoverMirrorRef(ctx context.Context, client *http.Client) string {
	body, err := fetchOne(ctx, client, "https://raw.githubusercontent.com/"+mirrorRepo+"/main/latest.json")
	if err != nil {
		return "latest"
	}
	var doc struct {
		SchemaVersion int    `json:"schema_version"`
		DataCommit    string `json:"data_commit"`
		Commit        string `json:"commit"`
		SHA           string `json:"sha"`
	}
	if json.Unmarshal([]byte(body), &doc) != nil || doc.SchemaVersion != 1 {
		return "latest"
	}
	for _, cand := range []string{doc.DataCommit, doc.Commit, doc.SHA} {
		if isFullSHA(cand) {
			return cand
		}
	}
	return "latest"
}

func isFullSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func sourceHTTPClient() *http.Client {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if p := strings.TrimSpace(os.Getenv("HL_PROXY")); p != "" {
		if u, err := url.Parse(p); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: 8 * time.Second}
}

func fetchOne(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
	req.Header.Set("Accept", "text/csv, text/plain, */*")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ---- CSV 解析与排序 ----

var (
	reRemote   = regexp.MustCompile(`(?im)^\s*remote\s+(\S+)\s+(\d+)`)
	reProto    = regexp.MustCompile(`(?im)^\s*proto\s+(\S+)`)
	reResiHost = regexp.MustCompile(`(?i)^(vpn\d{5,}|vpnv\d)`)
)

func classifyHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "public-vpn") {
		return "datacenter"
	}
	if reResiHost.MatchString(h) {
		return "residential"
	}
	return "unknown"
}

// parseCSV 解析 VPN Gate CSV：容忍懒引号与可变字段数，解析后
// 先排序再从 1 起编号。
func parseCSV(text string) []model.Node {
	text = strings.TrimPrefix(text, "\ufeff")
	r := csv.NewReader(strings.NewReader(text))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	var nodes []model.Node
	headerSeen := false
	for {
		rec, err := r.Read()
		if err != nil {
			break
		}
		if len(rec) < 7 {
			continue
		}
		first := strings.TrimSpace(rec[0])
		if strings.EqualFold(strings.TrimPrefix(first, "#"), "HostName") {
			headerSeen = true
			continue
		}
		if !headerSeen || first == "" || strings.HasPrefix(first, "*") {
			continue
		}
		n := model.Node{
			Host:      first,
			IP:        strings.TrimSpace(rec[1]),
			Score:     atoiLoose(rec[2]),
			Ping:      atoiLoose(rec[3]),
			Country:   strings.TrimSpace(rec[5]),
			CountryCC: strings.ToUpper(strings.TrimSpace(rec[6])),
			Class:     classifyHost(first),
			Proto:     "udp",
			Reach:     "no-config",
		}
		if speed, err := strconv.ParseFloat(strings.TrimSpace(rec[4]), 64); err == nil {
			n.SpeedMbps = speed / 1e6
		}
		if len(rec) > 7 {
			n.Sessions = atoiLoose(rec[7])
		}
		if len(rec) > 8 {
			if ms, err := strconv.ParseFloat(strings.TrimSpace(rec[8]), 64); err == nil {
				n.UptimeDay = ms / 86400000
			}
		}
		if len(rec) > 12 {
			n.Operator = strings.TrimSpace(rec[12])
		}
		// 配置在最后一列：去空白后 base64 解码，够长才解析。
		encoded := strings.Join(strings.Fields(rec[len(rec)-1]), "")
		if decoded, err := base64.StdEncoding.DecodeString(encoded); err == nil && len(decoded) > 100 {
			cfg := string(decoded)
			if strings.Contains(cfg, "<ca>") && strings.Contains(cfg, "<cert>") && strings.Contains(cfg, "<key>") {
				n.HasConfig = true
				n.Config = cfg
				if m := reProto.FindStringSubmatch(cfg); m != nil && strings.HasPrefix(strings.ToLower(m[1]), "tcp") {
					n.Proto = "tcp"
				}
				if m := reRemote.FindStringSubmatch(cfg); m != nil {
					n.Port = atoiLoose(m[2])
					if n.IP == "" {
						n.IP = m[1]
					}
				}
				if n.Proto == "udp" {
					n.Reach = "udp-untested"
				} else {
					n.Reach = "untested"
				}
			}
		}
		nodes = append(nodes, n)
	}
	sortNodes(nodes)
	for i := range nodes {
		nodes[i].ID = i + 1
	}
	return nodes
}

func atoiLoose(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}

func reachRank(reach string) int {
	switch reach {
	case "handshake-ok":
		return 0
	case "tcp-ok", "no-response", "untested", "udp-untested":
		return 1
	case "tcp-fail":
		return 2
	default: // no-config 等
		return 3
	}
}

func classRank(class string) int {
	switch class {
	case "residential":
		return 0
	case "unknown":
		return 1
	default:
		return 2
	}
}

func countryRank(cc string) int {
	switch strings.ToUpper(cc) {
	case "JP":
		return 0
	case "US":
		return 1
	case "KR":
		return 2
	case "TW", "SG":
		return 3
	default:
		return 4
	}
}

// sortNodes 稳定排序：连通状态 → 分类 → 国家 → 分数降序。
func sortNodes(nodes []model.Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if ra, rb := reachRank(a.Reach), reachRank(b.Reach); ra != rb {
			return ra < rb
		}
		if ca, cb := classRank(a.Class), classRank(b.Class); ca != cb {
			return ca < cb
		}
		if ka, kb := countryRank(a.CountryCC), countryRank(b.CountryCC); ka != kb {
			return ka < kb
		}
		return a.Score > b.Score
	})
}

// FixedConfig 返回配置修复版：修正 resolv 选项拼写，把数据加密
// 套件行扩为兼容新版 OpenVPN 的三套件列表。
func FixedConfig(cfg string) string {
	cfg = strings.ReplaceAll(cfg, "resolvr-retry", "resolv-retry")
	cfg = strings.ReplaceAll(cfg, "resolv-rety", "resolv-retry")
	cfg = strings.ReplaceAll(cfg, "resolv_retry", "resolv-retry")

	const suites = "data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC"
	lines := strings.Split(cfg, "\n")
	hasDataCiphers := false
	cipherIdx := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "data-ciphers "):
			lines[i] = suites
			hasDataCiphers = true
		case strings.HasPrefix(t, "cipher "):
			if cipherIdx < 0 {
				cipherIdx = i
			}
		}
	}
	if !hasDataCiphers && cipherIdx >= 0 {
		lines = append(lines, "")
		copy(lines[cipherIdx+2:], lines[cipherIdx+1:])
		lines[cipherIdx+1] = suites
	}
	return strings.Join(lines, "\n")
}
