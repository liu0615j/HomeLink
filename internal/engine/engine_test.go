package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("HL_DATA_DIR", t.TempDir())
	return NewApp()
}

func TestEnqueuePendingReplacesSameKind(t *testing.T) {
	pending := enqueuePending(nil, connectOp{kind: "warp"})
	pending = enqueuePending(pending, connectOp{kind: "home", cc: "JP"})
	pending = enqueuePending(pending, connectOp{kind: "home", cc: "US"})
	if len(pending) != 2 {
		t.Fatalf("同 kind 应替换，len=%d", len(pending))
	}
	if pending[1].cc != "US" {
		t.Fatalf("应保留最新意图：%+v", pending)
	}
}

func TestOpGenCancel(t *testing.T) {
	a := testApp(t)
	a.mu.Lock()
	a.opGen++
	gen := a.opGen
	ctx, cancel := context.WithCancel(context.Background())
	a.opCtx, a.opCancel = ctx, cancel
	a.mu.Unlock()
	if !a.alive(gen, ctx) {
		t.Fatal("当前代号应有效")
	}
	a.forceStopAll()
	if a.alive(gen, ctx) {
		t.Fatal("强制断开后旧代号应失效")
	}
	if ctx.Err() == nil {
		t.Fatal("强制断开应取消 context")
	}
	// 旧流程写进度被拦截
	a.setWarpProgress(gen, 50, "旧进度")
	a.mu.Lock()
	phase := a.warpPhase
	a.mu.Unlock()
	if phase == "旧进度" {
		t.Fatal("旧代号不许写状态")
	}
}

func TestStatusFields(t *testing.T) {
	a := testApp(t)
	s := a.statusData()
	required := []string{
		"warpOn", "warpStarting", "warpPhase", "warpPct", "portNote", "warpFront",
		"warpDelay", "warpExitIP", "warpError", "warpResults", "ipPref",
		"endpointRank", "manualEndpoint", "endpointInfo", "endpointSetting",
		"homeOn", "homeStarting", "homePhase", "homePct", "canHome",
		"homeSuggestCC", "homeSuggestLabel", "homeRank", "homeFallbackNote",
		"preferredHomeIP", "currentHome", "currentIP", "nodeIP", "exitIP",
		"country", "backups", "backupCount", "failovers", "homePreload",
		"running", "starting", "pinned", "frontSource", "frontSourceLabel",
		"frontCount", "phase", "startedAt", "firstRun", "masqueReg",
		"warpAccounts", "frontResults", "sysProxyOn", "tunOn", "takeoverMode",
		"modeNote", "modeStatus", "isAdmin", "proxyAddr", "platform",
		"vpnWant", "vpnOn", "vpnPhase", "vpnVerified", "exiting",
		"warpV4", "warpV6", "usqueEngine", "routeMode", "selfCheck",
		"zeroLog", "privacyNote", "firstGuide", "epRefreshing",
		"epRefreshPhase", "epRefreshPct", "epRefreshNote", "homeRefreshing",
		"homeRefreshPhase", "homeRefreshNote", "version", "kernelLog",
		"lastProbeOK", "lastProbeError", "lastProbeTarget", "probeDiag",
		"warpProto", "lastError", "hasSubscription", "localPort",
		"mixedPort", "ctrlPort", "dnsPort", "trafficUp", "trafficDown",
	}
	for _, field := range required {
		if _, ok := s[field]; !ok {
			t.Errorf("status 缺字段 %s", field)
		}
	}
	if s["firstRun"] != true {
		t.Error("无账户应 firstRun")
	}
}

func TestRouteMethodRestrictions(t *testing.T) {
	a := testApp(t)
	mux := http.NewServeMux()
	a.routes(mux)
	postOnlyPaths := []string{
		"/api/guardian/warp/start", "/api/guardian/warp/stop",
		"/api/guardian/home/start", "/api/guardian/home/stop",
		"/api/guardian/warp/refresh", "/api/guardian/home/refresh",
		"/api/guardian/ippref", "/api/guardian/warp/select",
		"/api/guardian/mode", "/api/guardian/route",
		"/api/guardian/selfcheck", "/api/guardian/fix-sysproxy",
		"/api/guardian/recover", "/api/guardian/elevate",
		"/api/guardian/exit", "/api/guardian/start", "/api/guardian/stop",
		"/api/guardian/accounts/register", "/api/guardian/accounts/switch",
		"/api/guardian/accounts/rename", "/api/guardian/accounts/delete",
		"/api/guardian/accounts/export-save", "/api/guardian/accounts/import",
		"/api/guardian/privacy", "/api/guardian/bug-report/save",
		"/api/guardian/reset", "/api/guardian/uninstall",
		"/api/guardian/subscription",
		"/api/refresh", "/api/clear", "/api/heartbeat", "/api/exit",
	}
	for _, path := range postOnlyPaths {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s 应 405，得 %d", path, rec.Code)
		}
	}
	// GET 路由可用
	for _, path := range []string{"/", "/hunter", "/api/status", "/api/guardian/status", "/api/nodes"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s 应 200，得 %d", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("未知路径应 404，得 %d", rec.Code)
	}
}

func TestResetRequiresConfirm(t *testing.T) {
	a := testApp(t)
	mux := http.NewServeMux()
	a.routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/guardian/reset", strings.NewReader(`{}`)))
	if !strings.Contains(rec.Body.String(), "consequence") {
		t.Fatalf("未确认应返回后果文案：%s", rec.Body.String())
	}
}

func TestRankRowsAndUntested(t *testing.T) {
	rows := rankRows([]delayResult{
		{Name: "b", Delay: 200, OK: true},
		{Name: "a", Delay: 100, OK: true},
		{Name: "c", Elapsed: 4 * time.Second},
	}, "b", 4*time.Second, []string{"a", "b", "c", "d"})
	if rows[0].Name != "a" || !rows[0].Recommended {
		t.Fatalf("最快应排前并推荐：%+v", rows[0])
	}
	foundTimeout := false
	for _, r := range rows {
		if r.Name == "c" && strings.Contains(r.Note, "超时") {
			foundTimeout = true
		}
		if r.Name == "d" && r.Note != "未测" {
			t.Fatalf("未测行标记错误：%+v", r)
		}
	}
	if !foundTimeout {
		t.Fatal("耗时>=85% 超时应分类为超时")
	}
}

func TestParseClashProxies(t *testing.T) {
	text := "proxies:\n" +
		"  - name: 节点一\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: x\n" +
		"  - name: 占位\n    type: vmess\n    server: 0.0.0.0\n    port: 443\n" +
		"  - name: 不支持\n    type: hysteria2\n    server: 5.6.7.8\n    port: 443\n" +
		"rules:\n  - MATCH,DIRECT\n"
	out := parseClashProxies(text)
	if len(out) != 1 || out[0].Name != "前置-01" {
		t.Fatalf("解析结果错误：%+v", out)
	}
	if !strings.Contains(out[0].YAML, "server: 1.2.3.4") {
		t.Fatal("条目字段应透传")
	}
}
