package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"homelink/internal/diag"
	"homelink/internal/model"
	"homelink/internal/platform"
	"homelink/internal/warp"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func okNote(w http.ResponseWriter, note string) {
	writeJSON(w, map[string]any{"ok": true, "note": note})
}

func errJSON(w http.ResponseWriter, err error) {
	writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
}

// postOnly 写操作要求 POST，否则 405。
func postOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func readJSONBody(r *http.Request, limit int64, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	return json.Unmarshal(body, v)
}

func (a *App) routes(mux *http.ServeMux) {
	a.hunterRoutes(mux)
	g := "/api/guardian"
	mux.HandleFunc(g+"/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.statusData())
	})
	mux.HandleFunc(g+"/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		url, err := a.beginAuthLogin()
		if err != nil {
			errJSON(w, err)
			return
		}
		if a.android == nil {
			platform.OpenBrowser(url)
			writeJSON(w, map[string]any{"ok": true,
				"note": "已打开系统浏览器，请在谷歌页面登录；登完回到家链即可"})
			return
		}
		// 安卓：面板经 Java 桥在系统浏览器打开，回跳走自定义 scheme。
		writeJSON(w, map[string]any{"ok": true, "authUrl": url,
			"note": "请在打开的谷歌页面登录；登完会自动回到家链"})
	})
	mux.HandleFunc(g+"/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Code  string `json:"code"`
			State string `json:"state"`
			Error string `json:"error"`
		}
		if err := readJSONBody(r, 16<<10, &body); err != nil {
			errJSON(w, errors.New("请求体不是有效 JSON"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		st, err := a.completeAuthLogin(ctx, body.Code, body.State, body.Error)
		if err != nil {
			errJSON(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "auth": st})
	})
	mux.HandleFunc(g+"/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		if err := a.logoutAuth(); err != nil {
			errJSON(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "note": "已退出谷歌登录", "auth": a.authState()})
	})
	mux.HandleFunc(g+"/auth/check", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), authCheckTimeout)
		defer cancel()
		st := a.checkAuthNow(ctx)
		writeJSON(w, map[string]any{"ok": true, "auth": st})
	})
	mux.HandleFunc(g+"/lanshare", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			On bool `json:"on"`
		}
		if err := readJSONBody(r, 16<<10, &body); err != nil {
			errJSON(w, errors.New("请求体不是有效 JSON"))
			return
		}
		note := a.setLanShare(body.On)
		writeJSON(w, map[string]any{"ok": true, "note": note, "lanShare": a.lanShareStatus()})
	})
	mux.HandleFunc(g+"/warp/start", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) && a.requireAuth(w) {
			a.submitConnectOp(connectOp{kind: "warp"})
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	mux.HandleFunc(g+"/warp/stop", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			a.forceStopAll()
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	mux.HandleFunc(g+"/home/start", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) || !a.requireAuth(w) {
			return
		}
		cc := strings.ToUpper(r.URL.Query().Get("cc"))
		if cc == "" {
			cc = "JP"
		}
		a.submitConnectOp(connectOp{
			kind: "home", cc: cc,
			pinned: r.URL.Query().Get("pinned") == "1",
			nodeIP: r.URL.Query().Get("node"),
		})
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc(g+"/home/stop", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			a.stopHomeOnly()
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	// 旧接口兼容
	mux.HandleFunc(g+"/start", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) || !a.requireAuth(w) {
			return
		}
		cc := strings.ToUpper(r.URL.Query().Get("cc"))
		if cc == "" {
			cc = "JP"
		}
		a.submitConnectOp(connectOp{kind: "home", cc: cc, pinned: r.URL.Query().Get("pinned") == "1"})
		writeJSON(w, map[string]any{"ok": true, "starting": true})
	})
	mux.HandleFunc(g+"/stop", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			a.forceStopAll()
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	mux.HandleFunc(g+"/warp/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		note, err := a.refreshEndpoints()
		if err != nil {
			errJSON(w, err)
			return
		}
		okNote(w, note)
	})
	mux.HandleFunc(g+"/home/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		note, err := a.refreshHome()
		if err != nil {
			errJSON(w, err)
			return
		}
		okNote(w, note)
	})
	mux.HandleFunc(g+"/ippref", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Pref string `json:"pref"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		note, err := a.setIPPref(body.Pref)
		if err != nil {
			errJSON(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "pref": body.Pref, "note": note})
	})
	mux.HandleFunc(g+"/warp/select", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		note, err := a.selectEndpoint(body.Name)
		if err != nil {
			errJSON(w, err)
			return
		}
		okNote(w, note)
	})
	mux.HandleFunc(g+"/mode", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Mode string `json:"mode"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		if body.Mode != "sysproxy" && body.Mode != "tun" && body.Mode != "port" {
			errJSON(w, errors.New("接管模式只能是 sysproxy/tun/port"))
			return
		}
		note := a.switchTakeoverMode(body.Mode)
		writeJSON(w, map[string]any{"ok": true, "mode": body.Mode, "note": note})
	})
	mux.HandleFunc(g+"/route", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Mode string `json:"mode"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		if body.Mode != "smart" && body.Mode != "global" && body.Mode != "direct" {
			errJSON(w, errors.New("分流模式只能是 smart/global/direct"))
			return
		}
		note := a.switchRouteMode(body.Mode)
		writeJSON(w, map[string]any{"ok": true, "mode": body.Mode, "note": note})
	})
	mux.HandleFunc(g+"/selfcheck", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			go a.runSelfCheck(true)
			okNote(w, "自检已开始，结果看状态区")
		}
	})
	mux.HandleFunc(g+"/fix-sysproxy", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		a.mu.Lock()
		connected := a.warpOn || a.homeOn
		running := a.selfCheck.Running || a.selfCheck.Repairing
		a.mu.Unlock()
		if !connected {
			a.switchRouteMode("smart")
			a.mu.Lock()
			a.takeoverMode = "sysproxy"
			a.mu.Unlock()
			a.writeTextFile("takeover.txt", "sysproxy")
			a.writeTextFile("takeover-explicit.txt", "1")
			okNote(w, "已切系统代理+智能分流，开启连接后自动自检")
			return
		}
		if running {
			okNote(w, "自检/修复正在进行，请稍等")
			return
		}
		a.mu.Lock()
		a.autoRepaired = false
		a.mu.Unlock()
		go a.runSelfCheck(true)
		okNote(w, "一键修复已开始")
	})
	mux.HandleFunc(g+"/recover", func(w http.ResponseWriter, r *http.Request) {
		if postOnly(w, r) {
			okNote(w, a.recoverNetwork())
		}
	})
	mux.HandleFunc(g+"/elevate", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		if platform.IsAdmin() {
			okNote(w, "已是管理员权限")
			return
		}
		a.forceStopAll()
		if err := platform.Elevate(); err != nil {
			errJSON(w, fmt.Errorf("提权重启失败：%v", err))
			return
		}
		okNote(w, "正在以管理员权限重启…")
		go func() {
			time.Sleep(500 * time.Millisecond)
			a.exitFn(0)
		}()
	})
	mux.HandleFunc(g+"/exit", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		writeJSON(w, map[string]any{"ok": true})
		go a.exitProcess(800 * time.Millisecond)
	})
	a.accountRoutes(mux, g)
	a.diagRoutes(mux, g)
	mux.HandleFunc(g+"/subscription", a.handleSubscription)
}

func (a *App) exitProcess(delay time.Duration) {
	a.mu.Lock()
	a.exiting = true
	a.mu.Unlock()
	a.forceStopAll()
	time.Sleep(delay)
	a.exitFn(0)
}

func (a *App) accountRoutes(mux *http.ServeMux, g string) {
	mux.HandleFunc(g+"/accounts/ensure", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "firstRun": len(a.accts.List()) == 0})
	})
	mux.HandleFunc(g+"/accounts/register", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		a.mu.Lock()
		a.regStatus = "注册中…"
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		acct, err := warp.Register(ctx, body.Name)
		if err != nil {
			a.mu.Lock()
			a.regStatus = "注册失败：" + err.Error() + "；可检查网络后重试，或导入已有账户"
			a.mu.Unlock()
			errJSON(w, err)
			return
		}
		name := body.Name
		if name == "" {
			name = fmt.Sprintf("账户 %d", len(a.accts.List())+1)
		}
		if _, err := a.accts.Add(name, acct, true); err != nil {
			errJSON(w, err)
			return
		}
		a.mu.Lock()
		a.regStatus = "已保存账户"
		idle := !a.connectedLocked()
		a.mu.Unlock()
		verifying := false
		note := "注册成功"
		if idle && a.authError() == nil {
			a.submitConnectOp(connectOp{kind: "warp"})
			verifying = true
		} else if idle {
			note = "注册成功；还没登录谷歌账号或账号还没被同意，登录并同意后才能连接"
		}
		writeJSON(w, map[string]any{"ok": true, "name": name, "note": note, "verifying": verifying})
	})
	mux.HandleFunc(g+"/accounts/switch", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		a.mu.Lock()
		locked := a.connectedLocked()
		a.mu.Unlock()
		if locked {
			errJSON(w, errors.New("连接中不能切换账户，请先断开"))
			return
		}
		if err := a.accts.Switch(body.ID); err != nil {
			errJSON(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc(g+"/accounts/rename", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		if strings.TrimSpace(body.Name) == "" {
			errJSON(w, errors.New("账户名不能为空"))
			return
		}
		if err := a.accts.Rename(body.ID, body.Name); err != nil {
			errJSON(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc(g+"/accounts/delete", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		a.mu.Lock()
		locked := a.connectedLocked()
		a.mu.Unlock()
		if locked {
			errJSON(w, errors.New("连接中不能删除账户，请先断开"))
			return
		}
		if err := a.accts.Delete(body.ID); err != nil {
			errJSON(w, err)
			return
		}
		if len(a.accts.List()) == 0 {
			a.mu.Lock()
			a.regStatus = "未注册：请先注册或导入 WARP 账户"
			a.mu.Unlock()
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc(g+"/accounts/export", func(w http.ResponseWriter, r *http.Request) {
		filename, data, err := a.accts.ExportJSON(r.URL.Query().Get("id"), r.URL.Query().Get("all") == "1")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+filename)
		_, _ = w.Write(data)
	})
	mux.HandleFunc(g+"/accounts/export-save", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			ID  string `json:"id"`
			All bool   `json:"all"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		filename, data, err := a.accts.ExportJSON(body.ID, body.All)
		if err != nil {
			errJSON(w, err)
			return
		}
		a.saveWithDialog(w, filename, "JSON 文件", "json", "导出 WARP 账户", data)
	})
	mux.HandleFunc(g+"/accounts/import", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Text        string `json:"text"`
			Name        string `json:"name"`
			MakeCurrent bool   `json:"makeCurrent"`
		}
		if err := readJSONBody(r, 1<<20, &body); err != nil {
			errJSON(w, errors.New("导入内容不是有效 JSON"))
			return
		}
		a.mu.Lock()
		locked := a.connectedLocked()
		a.mu.Unlock()
		if locked && body.MakeCurrent {
			errJSON(w, errors.New("连接中不能导入并设为当前账户，请先断开"))
			return
		}
		count, err := a.accts.ImportJSON(body.Text, body.Name, body.MakeCurrent)
		if err != nil {
			errJSON(w, err)
			return
		}
		a.mu.Lock()
		a.regStatus = "已保存账户"
		a.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "count": count})
	})
}

// saveWithDialog 经系统保存对话框落盘（0600），不支持时回 unsupported。
func (a *App) saveWithDialog(w http.ResponseWriter, filename, filterDesc, ext, title string, data []byte) {
	path, cancelled, err := platform.SaveDialog(filename, filterDesc, ext, title)
	if errors.Is(err, platform.ErrSaveUnsupported) {
		writeJSON(w, map[string]any{"ok": false, "unsupported": true, "error": "当前平台不支持保存对话框", "filename": filename})
		return
	}
	if err != nil {
		errJSON(w, err)
		return
	}
	if cancelled {
		writeJSON(w, map[string]any{"ok": true, "cancelled": true, "note": "已取消保存"})
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		errJSON(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "path": path, "note": "已保存到 " + path})
}

func (a *App) diagRoutes(mux *http.ServeMux, g string) {
	mux.HandleFunc(g+"/privacy", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			ZeroLog bool `json:"zeroLog"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		a.log.SetZeroLog(body.ZeroLog)
		a.mu.Lock()
		guideDone := a.guideDone
		a.mu.Unlock()
		a.savePrivacy(body.ZeroLog, guideDone)
		note := "零日志已开启：日志只留内存，文件已删除"
		if !body.ZeroLog {
			note = "诊断模式：日志将写入本机文件，排查完请切回零日志"
		}
		writeJSON(w, map[string]any{"ok": true, "zeroLog": body.ZeroLog, "note": note})
	})
	mux.HandleFunc(g+"/bug-report", func(w http.ResponseWriter, r *http.Request) {
		report := a.buildBugReport()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+
			"家链-BUG报告-"+time.Now().Format("20060102-150405")+".txt")
		_, _ = io.WriteString(w, report)
	})
	mux.HandleFunc(g+"/bug-report/save", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		filename := "家链-BUG报告-" + time.Now().Format("20060102-150405") + ".txt"
		a.saveWithDialog(w, filename, "文本文件", "txt", "保存 BUG 报告", []byte(a.buildBugReport()))
	})
	mux.HandleFunc(g+"/reset", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Confirm bool `json:"confirm"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		if !body.Confirm {
			writeJSON(w, map[string]any{"ok": false, "error": "需要确认",
				"consequence": "重置将删除全部账户密钥、设置与本机谷歌登录状态（保留内核与端点缓存），重置后需重新登录；无备份不可恢复"})
			return
		}
		a.forceStopAll()
		if err := diag.ResetData(a.dir, true); err != nil {
			errJSON(w, err)
			return
		}
		a.resetMemoryState()
		writeJSON(w, map[string]any{"ok": true, "firstRun": true, "note": "已重置，回到首次状态"})
	})
	mux.HandleFunc(g+"/uninstall", func(w http.ResponseWriter, r *http.Request) {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			Confirm bool `json:"confirm"`
		}
		_ = readJSONBody(r, 16<<10, &body)
		if !body.Confirm {
			writeJSON(w, map[string]any{"ok": false, "error": "需要确认",
				"consequence": "卸载将删除全部数据（含内核、缓存与本机谷歌登录状态）并退出程序，程序文件本身需手动删除"})
			return
		}
		a.forceStopAll()
		if err := diag.ResetData(a.dir, false); err != nil {
			errJSON(w, err)
			return
		}
		// 同级 webview2 目录（父目录校验通过后删除）
		if parent, err := diag.ValidateDataDir(a.dir); err == nil {
			_ = os.RemoveAll(filepath.Join(filepath.Dir(parent), "webview2"))
		}
		a.resetMemoryState()
		writeJSON(w, map[string]any{"ok": true, "firstRun": true, "note": "数据已清除，程序即将退出"})
		go a.exitProcess(500 * time.Millisecond)
	})
}

// resetMemoryState 重置/卸载后内存回首次。
func (a *App) resetMemoryState() {
	a.mu.Lock()
	a.warpOn, a.warpStarting, a.homeOn, a.homeStarting = false, false, false, false
	a.warpPhase, a.homePhase = "", ""
	a.warpPct, a.homePct = 0, 0
	a.warpEndpoint, a.warpExitIP, a.warpError, a.warpProto = "", "", "", ""
	a.warpDelay = 0
	a.warpResults, a.endpointRank, a.homeRank = nil, nil, nil
	a.manualEndpoint = ""
	a.homeName, a.homeIP, a.homeExitIP, a.homeFallbackNote, a.lastError = "", "", "", "", ""
	a.backups = nil
	a.failovers = 0
	a.selfCheck = selfCheckState{}
	a.autoRepaired = false
	a.dnsState = "bootstrap"
	a.regStatus = "未注册：请先注册或导入 WARP 账户"
	a.takeoverMode, a.routeMode = "sysproxy", "smart"
	a.subscription, a.localPort = "", 0
	a.epSettings = warp.EndpointSettings{AccountType: "warp", IPPref: "auto"}
	a.guideDone = false
	a.cfgAcct, a.cfgEps, a.cfgAlt, a.cfgHome, a.cfgHomeCC = nil, nil, nil, nil, ""
	a.masqueNames, a.altNames, a.homeNames, a.homeIPBy = nil, nil, nil, nil
	a.mu.Unlock()
	a.clearAuthState()
	a.accts, _ = warp.OpenAccountStore(a.dir)
}

// buildBugReport 5 秒硬超时生成报告，超时出部分报告。
func (a *App) buildBugReport() string {
	done := make(chan string, 1)
	go func() { done <- a.fullBugReport() }()
	select {
	case report := <-done:
		return report
	case <-time.After(5 * time.Second):
		a.mu.Lock()
		probeErr := a.lastProbeErr
		a.mu.Unlock()
		return diag.BuildReport(diag.ReportInput{
			Version: model.Version, Platform: platformName(a),
			LogTail: a.log.Tail(60), Partial: true,
			ProbeDiag: []string{"最近探活错误：" + probeErr},
			Secrets:   a.knownSecrets(),
		})
	}
}

func platformName(a *App) string {
	if a.android != nil {
		return "android"
	}
	return "desktop"
}

func (a *App) knownSecrets() []string {
	var secrets []string
	for _, e := range a.accts.List() {
		secrets = append(secrets, e.Account.PrivateKey, e.Account.PublicKey)
	}
	a.mu.Lock()
	secrets = append(secrets, a.subscription)
	a.mu.Unlock()
	if a.authMgr != nil {
		secrets = append(secrets, a.authMgr.Secrets()...)
	}
	if s := a.kernel.Secret(); s != "" {
		secrets = append(secrets, s)
	}
	return secrets
}

func (a *App) fullBugReport() string {
	accounts := a.accts.List()
	current, hasCurrent := a.accts.Current()
	status := a.statusData()
	// 排名精简前 10 条
	rankTotal := 0
	if rank, ok := status["endpointRank"].([]model.EndpointResult); ok {
		rankTotal = len(rank)
		if len(rank) > 10 {
			status["endpointRank"] = rank[:10]
			status["warpResults"] = rank[:10]
			status["frontResults"] = rank[:10]
		}
	}
	statusJSON, _ := json.MarshalIndent(status, "", "  ")
	a.mu.Lock()
	in := diag.ReportInput{
		Version: model.Version, Platform: platformName(a),
		FirstRun: len(accounts) == 0, AccountCount: len(accounts),
		TakeoverMode: a.takeoverMode, RouteMode: a.routeMode,
		ZeroLog: a.log.ZeroLog(), IsAdmin: platform.IsAdmin(),
		RegStatus: a.regStatus, EndpointInfo: a.endpointInfo,
		LogTail: a.log.Tail(60), ProbeDiag: append([]string(nil), a.probeDiag...),
		StatusJSON: string(statusJSON), RankTotal: rankTotal,
	}
	a.mu.Unlock()
	if hasCurrent {
		in.AccountName = current.Name
		in.KeyTail = keyTail(current.Account.PrivateKey)
	}
	in.Secrets = a.knownSecrets()
	return diag.BuildReport(in)
}

// handleSubscription 保存机场订阅、本地端口与端点设置。
func (a *App) handleSubscription(w http.ResponseWriter, r *http.Request) {
	if !postOnly(w, r) {
		return
	}
	var body struct {
		URL          string            `json:"url"`
		LocalPort    int               `json:"localPort"`
		EndpointMode string            `json:"endpointMode"` // 旧面板兼容 v4/v6/manual
		EndpointText string            `json:"endpointText"`
		EndpointSubs string            `json:"endpointSubs"`
		AccountType  string            `json:"accountType"`
		Links        map[string]string `json:"links"`
		UseV6        *bool             `json:"useV6"`
	}
	if err := readJSONBody(r, 64<<10, &body); err != nil {
		errJSON(w, errors.New("请求体不是有效 JSON"))
		return
	}
	a.mu.Lock()
	a.subscription = strings.TrimSpace(body.URL)
	a.writeTextFile("subscription.txt", a.subscription)
	if body.LocalPort > 0 && body.LocalPort < 65536 {
		a.localPort = body.LocalPort
		a.writeTextFile("localport.txt", strconv.Itoa(body.LocalPort))
	} else if body.LocalPort == 0 {
		a.localPort = 0
		a.writeTextFile("localport.txt", "")
	}
	if body.AccountType == "warp" || body.AccountType == "zt" {
		a.epSettings.AccountType = body.AccountType
	}
	a.epSettings.Manual = body.EndpointText
	a.epSettings.Subs = splitLines(body.EndpointSubs)
	if len(body.Links) > 0 {
		if a.epSettings.Links == nil {
			a.epSettings.Links = map[string]string{}
		}
		for k, v := range body.Links {
			a.epSettings.Links[k] = v
		}
	}
	if body.UseV6 != nil {
		a.epSettings.UseV6 = *body.UseV6
	}
	switch body.EndpointMode {
	case "v4", "v6":
		a.epSettings.IPPref = body.EndpointMode
	case "manual":
		// 手动模式即手动端点文本优先，IP 偏好保持自动
		a.epSettings.IPPref = "auto"
	}
	a.saveEndpointSettings()
	a.altCache, a.subCache, a.localCache = nil, nil, nil
	has := a.subscription != ""
	a.mu.Unlock()
	writeJSON(w, map[string]any{"ok": true, "hasSubscription": has})
}

func splitLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}
