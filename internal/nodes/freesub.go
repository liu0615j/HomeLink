package nodes

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FreeNode 是免费订阅聚合出的一条家宽节点。
type FreeNode struct {
	Name     string
	Protocol string
	Server   string
	Link     string
	Suspect  bool
	Source   string
}

type freeSource struct {
	url     string
	suspect bool
	name    string
}

var freeSources = []freeSource{
	{"https://cdn.jsdelivr.net/gh/cheshi888/freesub-v2@main/output/residential.txt", false, "freesub-v2"},
	{"https://cdn.jsdelivr.net/gh/cheshi888/freesub-v2@main/output/residential-suspected.txt", true, "freesub-v2"},
	{"https://cdn.jsdelivr.net/gh/cncabc-sketch/freesub@main/output/residential.txt", false, "cncabc/freesub"},
}

const solProxyURL = "https://cdn.jsdelivr.net/gh/solproxy/sol-free-proxy-list@main/residential.txt"

// 内存缓存（整段拉取在锁内串行）。
var (
	freeMu       sync.Mutex
	freeCache    []FreeNode
	freeCachedAt time.Time

	solMu       sync.Mutex
	solCache    []string
	solCachedAt time.Time
)

// FreeSub 聚合三源免费家宽订阅，缓存 1 小时；单源失败不中断其余，
// 全失败或结果为空时有旧缓存则发旧缓存。
func FreeSub(ctx context.Context) ([]FreeNode, error) {
	freeMu.Lock()
	defer freeMu.Unlock()
	if len(freeCache) > 0 && time.Since(freeCachedAt) < time.Hour {
		return append([]FreeNode(nil), freeCache...), nil
	}
	var out []FreeNode
	var lastErr error
	for _, src := range freeSources {
		body, err := fetchPlain(ctx, src.url, 2<<20)
		if err != nil {
			lastErr = err
			continue
		}
		out = append(out, parseFreeSub(body, src.suspect, src.name)...)
	}
	if len(out) == 0 {
		if len(freeCache) > 0 {
			return append([]FreeNode(nil), freeCache...), nil
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("免费订阅为空")
	}
	freeCache = out
	freeCachedAt = time.Now()
	return append([]FreeNode(nil), out...), nil
}

// SolProxy 返回 SOLProxy 住宅代理 ip:port 列表，缓存 10 分钟；
// 拉取失败且有旧缓存则发旧的。
func SolProxy(ctx context.Context) ([]string, error) {
	solMu.Lock()
	defer solMu.Unlock()
	if len(solCache) > 0 && time.Since(solCachedAt) < 10*time.Minute {
		return append([]string(nil), solCache...), nil
	}
	body, err := fetchPlain(ctx, solProxyURL, 1<<20)
	if err != nil {
		if len(solCache) > 0 {
			return append([]string(nil), solCache...), nil
		}
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(body, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if len(out) == 0 && len(solCache) > 0 {
		return append([]string(nil), solCache...), nil
	}
	solCache = out
	solCachedAt = time.Now()
	return append([]string(nil), out...), nil
}

// fetchPlain 用默认客户端拉取文本（不走 HL_PROXY），超时 10 秒。
func fetchPlain(ctx context.Context, rawURL string, limit int64) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// parseFreeSub 解析一个订阅体：先试整体 base64（标准/无填充），
// 失败按明文逐行取含 :// 的链接。
func parseFreeSub(body string, suspect bool, source string) []FreeNode {
	text := strings.TrimSpace(body)
	if decoded, ok := tryBase64(text); ok {
		text = decoded
	}
	var out []FreeNode
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "://")
		if idx <= 0 {
			continue
		}
		proto := strings.ToLower(line[:idx])
		node := FreeNode{Protocol: proto, Link: line, Suspect: suspect, Source: source}
		if proto == "vmess" {
			node.Name, node.Server = parseVmess(line[idx+3:])
		} else {
			if u, err := url.Parse(line); err == nil {
				node.Server = u.Host
				if frag, err := url.QueryUnescape(u.Fragment); err == nil {
					node.Name = frag
				} else {
					node.Name = u.Fragment
				}
			}
		}
		if node.Name == "" {
			node.Name = proto + "节点"
		}
		out = append(out, node)
	}
	return out
}

func tryBase64(text string) (string, bool) {
	compact := strings.Join(strings.Fields(text), "")
	if compact == "" || strings.Contains(compact, "://") {
		return "", false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(compact); err == nil && strings.Contains(string(decoded), "://") {
			return string(decoded), true
		}
	}
	return "", false
}

// parseVmess 解 vmess 链接体（base64 JSON，四种变体依次试），
// 取 ps 作名称、add:port 作服务器。
func parseVmess(payload string) (name, server string) {
	payload = strings.TrimSpace(payload)
	if i := strings.IndexAny(payload, "#?"); i >= 0 {
		payload = payload[:i]
	}
	var raw []byte
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(payload); err == nil {
			raw = decoded
			break
		}
	}
	if raw == nil {
		return "", ""
	}
	var doc struct {
		PS   string          `json:"ps"`
		Add  string          `json:"add"`
		Port json.RawMessage `json:"port"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return "", ""
	}
	server = doc.Add
	if len(doc.Port) > 0 {
		port := strings.Trim(string(doc.Port), `"`)
		if _, err := strconv.Atoi(port); err == nil && port != "" {
			server = doc.Add + ":" + port
		}
	}
	return doc.PS, server
}
