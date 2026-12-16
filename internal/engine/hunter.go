package engine

import (
	"archive/zip"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"homelink/internal/model"
	"homelink/internal/nodes"
	"homelink/internal/panel"
)

// 心跳自动退出状态（旧面板开关）。
type heartbeatState struct {
	mu      sync.Mutex
	enabled bool
	seen    bool
	last    time.Time
}

var heartbeat heartbeatState

func (a *App) heartbeatWatcher() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for range ticker.C {
		heartbeat.mu.Lock()
		expired := heartbeat.enabled && heartbeat.seen && time.Since(heartbeat.last) > 90*time.Second
		heartbeat.mu.Unlock()
		if expired {
			a.log.Logf("心跳超时 90 秒，自动退出")
			a.Shutdown()
			a.exitFn(0)
			return
		}
	}
}

func (a *App) hunterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(panel.PanelHTML()))
	})
	mux.HandleFunc("/hunter", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(panel.HunterHTML))
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write(panel.FaviconICO)
	})
	icon := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(panel.IconPNG)
	}
	mux.HandleFunc("/icon.png", icon)
	mux.HandleFunc("/guardian-icon.png", icon)

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, source, updatedAt, fromCache, errStr := a.nodes.Snapshot()
		total, hasConfig, tcpOK, handshakeOK := a.nodes.Counts()
		heartbeat.mu.Lock()
		autoExit := heartbeat.enabled
		heartbeat.mu.Unlock()
		age := 0
		updated := ""
		if !updatedAt.IsZero() {
			age = int(time.Since(updatedAt).Seconds())
			updated = updatedAt.Format("2006-01-02 15:04:05")
		}
		writeJSON(w, map[string]any{
			"app": model.AppName, "version": model.Version,
			"total": total, "hasConfig": hasConfig, "tcpOK": tcpOK, "handshakeOK": handshakeOK,
			"source": source, "updatedAt": updated, "ageSeconds": age,
			"fromCache": fromCache, "dns": nodes.DNSStatusLine(),
			"autoExit": autoExit, "error": errStr,
		})
	})
	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !a.requireActivation(w) {
			return
		}
		q := r.URL.Query()
		cc := strings.ToUpper(q.Get("cc"))
		proto := strings.ToLower(q.Get("proto"))
		residential := q.Get("residential") == "1"
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 30
		}
		all := a.nodes.Filter(cc, proto, residential, 100000)
		list := all
		if cc == "" && len(all) > limit {
			list = perCountryGuarantee(all, limit)
		} else if len(all) > limit {
			list = all[:limit]
		}
		if list == nil {
			list = []model.Node{}
		}
		_, source, updatedAt, fromCache, errStr := a.nodes.Snapshot()
		total, hasConfig, tcpOK, handshakeOK := a.nodes.Counts()
		age := 0
		updated := ""
		if !updatedAt.IsZero() {
			age = int(time.Since(updatedAt).Seconds())
			updated = updatedAt.Format("2006-01-02 15:04:05")
		}
		writeJSON(w, map[string]any{
			"nodes": list, "total": total, "hasConfig": hasConfig,
			"tcpOK": tcpOK, "handshakeOK": handshakeOK, "source": source,
			"updatedAt": updated, "ageSeconds": age, "fromCache": fromCache,
			"error": errStr, "countries": a.nodes.CountryStats(),
		})
	})
	mux.HandleFunc("/api/freesub", func(w http.ResponseWriter, r *http.Request) {
		if !a.requireActivation(w) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		free, err := nodes.FreeSub(ctx)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error(), "nodes": []any{}, "total": 0})
			return
		}
		writeJSON(w, map[string]any{"nodes": free, "total": len(free)})
	})
	mux.HandleFunc("/api/solproxy", func(w http.ResponseWriter, r *http.Request) {
		if !a.requireActivation(w) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		proxies, err := nodes.SolProxy(ctx)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error(), "proxies": []string{}, "total": 0})
			return
		}
		writeJSON(w, map[string]any{"proxies": proxies, "total": len(proxies)})
	})
	mux.HandleFunc("/api/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		if !a.requireActivation(w) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		err := a.nodes.Refresh(ctx)
		total, _, _, _ := a.nodes.Counts()
		a.mu.Lock()
		a.preloadAt = time.Now()
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error(), "total": total})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "total": total})
	})
	mux.HandleFunc("/api/ovpn", func(w http.ResponseWriter, r *http.Request) {
		if !a.requireActivation(w) {
			return
		}
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		node := a.nodes.Find(id)
		if node == nil || !node.HasConfig || node.Config == "" {
			http.NotFound(w, r)
			return
		}
		orig := r.URL.Query().Get("orig") == "1"
		cfg := node.Config
		name := ovpnFilename(*node, orig)
		if !orig {
			cfg = nodes.FixedConfig(cfg)
		}
		w.Header().Set("Content-Type", "application/x-openvpn-profile")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+name)
		_, _ = w.Write([]byte(cfg))
	})
	mux.HandleFunc("/api/zip", func(w http.ResponseWriter, r *http.Request) {
		if !a.requireActivation(w) {
			return
		}
		q := r.URL.Query()
		var picked []model.Node
		if ids := q.Get("ids"); ids != "" {
			for _, part := range strings.Split(ids, ",") {
				id, err := strconv.Atoi(strings.TrimSpace(part))
				if err != nil {
					continue
				}
				if node := a.nodes.Find(id); node != nil && node.HasConfig && node.Config != "" {
					picked = append(picked, *node)
				}
			}
		} else {
			topN, _ := strconv.Atoi(q.Get("topN"))
			if topN <= 0 {
				topN = 6
			}
			all := a.nodes.Filter(strings.ToUpper(q.Get("cc")), strings.ToLower(q.Get("proto")),
				q.Get("residential") == "1", 100000)
			for _, node := range all {
				if node.HasConfig && node.Config != "" {
					picked = append(picked, node)
				}
				if len(picked) >= topN {
					break
				}
			}
		}
		if len(picked) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''homelink-nodes.zip")
		zw := zip.NewWriter(w)
		for _, node := range picked {
			if f, err := zw.Create(ovpnFilename(node, false)); err == nil {
				_, _ = f.Write([]byte(nodes.FixedConfig(node.Config)))
			}
			if f, err := zw.Create(ovpnFilename(node, true)); err == nil {
				_, _ = f.Write([]byte(node.Config))
			}
		}
		_ = zw.Close()
	})
	mux.HandleFunc("/api/clear", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			a.nodes.Clear()
			writeJSON(w, map[string]any{"ok": true, "total": 0})
		}
	})
	mux.HandleFunc("/api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		heartbeat.mu.Lock()
		if r.URL.Query().Get("autoExit") == "1" {
			heartbeat.enabled, heartbeat.seen, heartbeat.last = true, true, time.Now()
		} else {
			heartbeat.enabled = false
		}
		heartbeat.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/exit", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		writeJSON(w, map[string]any{"ok": true})
		go a.exitProcess(300 * time.Millisecond)
	})
}

// perCountryGuarantee 全部国家截断时每国保底 1 个，再按原排序补满。
func perCountryGuarantee(all []model.Node, limit int) []model.Node {
	if len(all) <= limit {
		return all
	}
	picked := map[int]bool{}
	seenCC := map[string]bool{}
	for _, n := range all {
		if len(picked) >= limit {
			break
		}
		if !seenCC[n.CountryCC] {
			seenCC[n.CountryCC] = true
			picked[n.ID] = true
		}
	}
	for _, n := range all {
		if len(picked) >= limit {
			break
		}
		picked[n.ID] = true
	}
	out := make([]model.Node, 0, limit)
	for _, n := range all {
		if picked[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

func ovpnFilename(n model.Node, orig bool) string {
	name := fmt.Sprintf("%s-%s-%s-%s%d", n.CountryCC, n.Host, n.IP, n.Proto, n.Port)
	if orig {
		name += "-orig"
	}
	return name + ".ovpn"
}
