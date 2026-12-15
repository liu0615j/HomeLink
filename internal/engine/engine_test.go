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
		"warpAccounts", "frontResults", "sysProxyOn", "sysProxyVerified", "kernelRunning", "tunOn", "takeoverMode",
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

func TestOpErrorTextTimeoutNotSwallowed(t *testing.T) {
	// ctx 超时也要写明原因（以前 ctx.Err()!=nil 直接吞掉，面板没报错）。
	text, ok := opErrorText("home", context.DeadlineExceeded, context.DeadlineExceeded)
	if !ok || !strings.Contains(text, "家宽连接超时") || !strings.Contains(text, "WARP") {
		t.Errorf("家宽超时文案错: %q %v", text, ok)
	}
	text, ok = opErrorText("warp", context.DeadlineExceeded, context.DeadlineExceeded)
	if !ok || !strings.Contains(text, "连接超时") {
		t.Errorf("WARP 超时文案错: %q %v", text, ok)
	}
	// 用户主动取消不报。
	if _, ok := opErrorText("home", context.Canceled, context.Canceled); ok {
		t.Errorf("主动取消不应报错")
	}
	// 普通错误原样报。
	text, ok = opErrorText("home", context.DeadlineExceeded, nil)
	if !ok || text == "" {
		t.Errorf("普通错误应报: %q %v", text, ok)
	}
}

func TestStopHomeTimeoutKeepsWarp(t *testing.T) {
	a := testApp(t)
	a.android = nil // testApp 设 HL_DATA_DIR 会触发安卓模式，这里测桌面路径
	restored := 0
	a.warpRestoreFn = func() bool { restored++; return true }
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	a.warpOn = true
	a.homeStarting = true
	a.opGen++
	gen := a.opGen
	a.opCtx, a.opCancel = ctx, cancel
	a.pending = []connectOp{{kind: "home", cc: "JP"}, {kind: "warp"}}
	a.mu.Unlock()

	a.stopHomeTimeout(gen)

	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.warpOn {
		t.Fatal("家宽超时不许杀掉已通的 WARP")
	}
	if a.homeStarting || a.homeOn {
		t.Fatal("家宽状态应清掉")
	}
	if !strings.Contains(a.lastError, "家宽连接超时") {
		t.Fatalf("lastError 应写明超时原因: %q", a.lastError)
	}
	if restored != 1 {
		t.Fatalf("应恢复 WARP 出口一次，得到 %d", restored)
	}
	if ctx.Err() == nil {
		t.Fatal("应取消家宽操作 context")
	}
	// 排队中的 warp 意图保留、home 意图清掉；旧代号作废防复活。
	if len(a.pending) != 1 || a.pending[0].kind != "warp" {
		t.Fatalf("pending 处理错: %+v", a.pending)
	}
	if gen == a.opGen {
		t.Fatal("应作废旧代号")
	}
}

func TestChooseKernelPortsKeepsCurrent(t *testing.T) {
	// 内核在跑：沿用它实际占的端口组（mixedPort 不换，系统代理不断）。
	m, c, d := chooseKernelPorts(true, 17891, 19091, 1054, 17890, 19090, 1053)
	if m != 17891 || c != 19091 || d != 1054 {
		t.Errorf("在跑应沿用内核端口: %d/%d/%d", m, c, d)
	}
	// 没在跑：沿用上次记住的。
	m, c, d = chooseKernelPorts(false, 0, 0, 0, 17891, 19091, 1054)
	if m != 17891 || c != 19091 || d != 1054 {
		t.Errorf("没在跑应沿用上次端口: %d/%d/%d", m, c, d)
	}
	// 都没有：默认值。
	m, c, d = chooseKernelPorts(false, 0, 0, 0, 0, 0, 0)
	if m != 17890 || c != 19090 || d != 1053 {
		t.Errorf("应回默认值: %d/%d/%d", m, c, d)
	}
}

func TestDeferredSelfCheckAndDNS(t *testing.T) {
	a := testApp(t)
	a.android = nil // 同上，测桌面 DNS 热重载延后
	a.mu.Lock()
	a.homeStarting = true
	a.mu.Unlock()
	a.runSelfCheck(false)
	a.scheduleDNSReady()
	a.mu.Lock()
	if !a.selfCheckPending || a.selfCheck.Running {
		t.Errorf("家宽连接中自检应延后不跑: pending=%v running=%v", a.selfCheckPending, a.selfCheck.Running)
	}
	if !a.dnsReadyPending || a.dnsReload {
		t.Errorf("家宽连接中 DNS 热重载应延后: pending=%v reload=%v", a.dnsReadyPending, a.dnsReload)
	}
	a.mu.Unlock()
	dns, sc := a.takeDeferred()
	if !dns || !sc {
		t.Errorf("takeDeferred 应取出两个标记: %v %v", dns, sc)
	}
	dns, sc = a.takeDeferred()
	if dns || sc {
		t.Errorf("takeDeferred 后应清掉: %v %v", dns, sc)
	}
}

func TestModeStatusUnverifiedTakeover(t *testing.T) {
	a := testApp(t)
	a.android = nil
	a.mu.Lock()
	a.warpOn = true
	a.sysProxyOn = true // 标记说接管中，但内核没跑，实际未生效
	a.takeoverMode = "sysproxy"
	a.mu.Unlock()
	if a.sysProxyVerified() {
		t.Fatal("内核未运行时接管不应算验证通过")
	}
	if s := a.modeStatusText(); !strings.Contains(s, "未生效") {
		t.Fatalf("状态文案应如实报未生效: %q", s)
	}
	st := a.statusData()
	if st["sysProxyVerified"] != false || st["kernelRunning"] != false {
		t.Errorf("status 应暴露实际接管状态: verified=%v kernel=%v",
			st["sysProxyVerified"], st["kernelRunning"])
	}
}
