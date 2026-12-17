package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/model"
	"homelink/internal/warp"
)

// untestedRows 端点池整表转排名行：每端点 H3/H2 各一行，扩端口只 H3。
func untestedRows(eps []model.Endpoint, pref, current string, known map[string]model.EndpointResult) []model.EndpointResult {
	var rows []model.EndpointResult
	for _, e := range eps {
		if pref == "v4" && strings.Contains(e.Host, ":") {
			continue
		}
		if pref == "v6" && !strings.Contains(e.Host, ":") {
			continue
		}
		protos := []string{"H3", "H2"}
		if e.Port != 443 {
			protos = []string{"H3"}
		}
		for _, p := range protos {
			name := model.EndpointName(e, p)
			if row, ok := known[name]; ok {
				row.Current = name == current
				rows = append(rows, row)
			} else {
				rows = append(rows, model.EndpointResult{Name: name, Note: "未测", Current: name == current})
			}
		}
	}
	// 排序：当前 > 已测通（延迟升序）> 未测 > 失败；推荐=已测最快，无已测则当前或第一条
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := rowRank(rows[i]), rowRank(rows[j])
		if ri != rj {
			return ri < rj
		}
		return rows[i].DelayMs < rows[j].DelayMs
	})
	for i := range rows {
		rows[i].Recommended = false
	}
	for i := range rows {
		if rows[i].OK {
			rows[i].Recommended = true
			break
		}
	}
	if len(rows) > 0 && !anyRecommended(rows) {
		for i := range rows {
			if rows[i].Current {
				rows[i].Recommended = true
				break
			}
		}
		if !anyRecommended(rows) {
			rows[0].Recommended = true
		}
	}
	return rows
}

func rowRank(r model.EndpointResult) int {
	switch {
	case r.Current:
		return 0
	case r.OK:
		return 1
	case r.Note == "未测":
		return 2
	default:
		return 3
	}
}

func anyRecommended(rows []model.EndpointResult) bool {
	for _, r := range rows {
		if r.Recommended {
			return true
		}
	}
	return false
}

// refreshEndpoints 刷新端点（单飞）：未连重拉列表，已连全量测速+真下载选优。
func (a *App) refreshEndpoints() (string, error) {
	if err := a.authError(); err != nil {
		return "", err
	}
	a.mu.Lock()
	if a.epRefreshing {
		a.mu.Unlock()
		return "", errors.New("正在刷新端点，请稍等")
	}
	a.epRefreshing = true
	a.epRefreshPhase = "刷新中…"
	a.epRefreshPct = 5
	a.epRefreshNote = ""
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.epRefreshing = false
			a.epRefreshPct = 100
			a.mu.Unlock()
		}()
		note := a.doRefreshEndpoints()
		a.mu.Lock()
		a.epRefreshNote = note
		a.epRefreshPhase = "刷新完成"
		a.mu.Unlock()
	}()
	return "正在刷新端点…", nil
}

func (a *App) doRefreshEndpoints() string {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	a.mu.Lock()
	settings, pref, warpOn, homeOn, current := a.epSettings, a.epSettings.IPPref, a.warpOn, a.homeOn, a.warpEndpoint
	a.mu.Unlock()
	pool := warp.FetchPool(ctx, a.dir, settings, true)
	a.mu.Lock()
	a.endpointInfo = pool.Info
	if !warpOn {
		a.cfgEps = pool.Endpoints
	}
	a.mu.Unlock()
	if len(pool.Endpoints) == 0 {
		return "端点池拉取失败，保留旧列表"
	}

	if a.android != nil {
		return a.refreshEndpointsAndroid(ctx, pool.Endpoints, pref, current)
	}
	if !warpOn || !a.kernel.Running() {
		a.mu.Lock()
		known := map[string]model.EndpointResult{}
		for _, r := range a.endpointRank {
			known[r.Name] = r
		}
		a.endpointRank = untestedRows(pool.Endpoints, pref, current, known)
		a.warpResults = a.endpointRank
		a.mu.Unlock()
		return fmt.Sprintf("已更新 %d 个端点，开启连接①时自动测速选优", len(pool.Endpoints))
	}

	// 已连接：候选全量并行测速等齐
	var names []string
	for _, row := range untestedRows(pool.Endpoints, pref, current, nil) {
		names = append(names, row.Name)
	}
	// 只测内核配置里存在的端点名
	a.mu.Lock()
	inKernel := map[string]bool{}
	for _, n := range a.masqueNames {
		inKernel[n] = true
	}
	a.mu.Unlock()
	var testNames []string
	for _, n := range names {
		if inKernel[n] {
			testNames = append(testNames, n)
		}
	}
	results := a.raceDelay(ctx, testNames, 4*time.Second, 6*time.Second, 16,
		func(done, total, best int) {
			a.mu.Lock()
			a.epRefreshPct = 8 + (92-8)*done/total
			a.epRefreshPhase = fmt.Sprintf("全量测速 %d/%d…", done, total)
			a.mu.Unlock()
		})
	// 当前端点不在本轮结果则合并进来标当前
	found := false
	for _, r := range results {
		if r.Name == current {
			found = true
		}
	}
	if !found && current != "" {
		a.mu.Lock()
		results = append(results, delayResult{Name: current, Delay: a.warpDelay, OK: a.warpDelay > 0})
		a.mu.Unlock()
	}
	rows := rankRows(results, current, 4*time.Second, nil)
	a.mu.Lock()
	a.endpointRank, a.warpResults = rows, rows
	a.lastRetest = time.Now()
	a.mu.Unlock()

	// 真下载选优：延迟最快 3 条 H3 测吞吐（修复大小写筛选问题，正确执行）
	var tops []delayResult
	sorted := append([]delayResult(nil), results...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Delay < sorted[j].Delay })
	for _, r := range sorted {
		if r.OK && protoOfName(r.Name) == "h3" {
			tops = append(tops, r)
		}
		if len(tops) >= 3 {
			break
		}
	}
	bestName, bestDelay, bestMbps := "", 0, 0.0
	for _, r := range tops {
		mbps := a.downloadMbps(ctx, r.Name)
		a.log.Logf("真下载测速 %s：%.1f Mbps", r.Name, mbps)
		if mbps > bestMbps {
			bestName, bestDelay, bestMbps = r.Name, r.Delay, mbps
		}
	}
	if bestName == "" && len(sorted) > 0 {
		for _, r := range sorted {
			if r.OK {
				bestName, bestDelay = r.Name, r.Delay
				break
			}
		}
	}
	if bestName == "" {
		return "全量测速完成，但没有可用端点，当前连接保持不变"
	}
	if homeOn {
		return fmt.Sprintf("全量测速完成，最快 %s（家宽连接中不切换前置）", bestName)
	}
	if bestName != current {
		if a.verifyEndpoint(ctx, bestName, false) {
			a.mu.Lock()
			a.warpEndpoint, a.warpDelay, a.warpProto = bestName, bestDelay, protoOfName(bestName)
			for i := range a.endpointRank {
				a.endpointRank[i].Current = a.endpointRank[i].Name == bestName
			}
			a.warpResults = a.endpointRank
			a.mu.Unlock()
			warp.SaveLastGood(a.dir, bestName, bestDelay)
			go a.measureWarpExit()
			if bestMbps > 0 {
				return fmt.Sprintf("已自动切换到真下载最快端点（%.1f Mbps）", bestMbps)
			}
			return "已自动切换到延迟最快端点"
		}
		// 切回
		sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupWarp, current)
		_ = a.kernel.Control().Select(sctx, kernel.GroupFront, current)
		_ = a.kernel.Control().Select(sctx, kernel.GroupExit, kernel.GroupWarp)
		scancel()
		return "最快端点真流量不通，保持当前端点"
	}
	return "全量测速完成，当前端点已是最快"
}

func (a *App) refreshEndpointsAndroid(ctx context.Context, eps []model.Endpoint, pref, current string) string {
	acctEntry, ok := a.accts.Current()
	if !ok {
		a.mu.Lock()
		a.endpointRank = untestedRows(eps, pref, current, nil)
		a.warpResults = a.endpointRank
		a.mu.Unlock()
		return "还没有账户，只更新端点列表"
	}
	rows := a.android.FullTestEndpoints(ctx, acctEntry.Account, eps,
		func(done, total int, partial []model.EndpointResult) {
			a.mu.Lock()
			if total > 0 {
				a.epRefreshPct = 8 + (92-8)*done/total
			}
			a.epRefreshPhase = fmt.Sprintf("全量真握手测速 %d/%d…", done, total)
			a.endpointRank = partial
			a.warpResults = partial
			a.mu.Unlock()
		})
	a.mu.Lock()
	a.endpointRank, a.warpResults = rows, rows
	a.lastRetest = time.Now()
	warpOn, homeOn, homeCC := a.warpOn, a.homeOn, a.homeCC
	curDelay := a.warpDelay
	a.mu.Unlock()
	best := ""
	bestDelay := 0
	for _, r := range rows {
		if r.OK && (best == "" || r.DelayMs < bestDelay) {
			best, bestDelay = r.Name, r.DelayMs
		}
	}
	if best == "" {
		return "全量测速完成，没有可用端点"
	}
	a.mu.Lock()
	a.manualEndpoint = best
	a.mu.Unlock()
	// 测速最快也落盘为 last-good：App 重启后 manualEndpoint
	// 会丢，自动连接仍能优先试这个端点。
	warp.SaveLastGood(a.dir, best, bestDelay)
	if warpOn && best != current && (curDelay == 0 || bestDelay < curDelay) {
		go func() {
			if homeOn {
				a.android.StopHome()
				a.mu.Lock()
				a.homeOn = false
				a.mu.Unlock()
			}
			a.android.StopWarp()
			a.mu.Lock()
			a.warpOn = false
			a.mu.Unlock()
			time.Sleep(600 * time.Millisecond)
			a.submitConnectOp(connectOp{kind: "warp"})
			if homeOn {
				a.submitConnectOp(connectOp{kind: "home", cc: homeCC})
			}
		}()
		return "已找到更快端点，正在自动切换（家宽会恢复）"
	}
	return "全量测速完成，最快端点已记为下次优先"
}

// refreshHome 刷新家宽节点池（单飞），连接②不中断。
func (a *App) refreshHome() (string, error) {
	if err := a.authError(); err != nil {
		return "", err
	}
	a.mu.Lock()
	if a.homeRefreshing {
		a.mu.Unlock()
		return "", errors.New("正在刷新家宽节点，请稍等")
	}
	a.homeRefreshing = true
	a.homeRefreshPhase = "拉取节点列表…"
	a.homeRefreshNote = ""
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.homeRefreshing = false
			a.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		err := a.nodes.Refresh(ctx)
		a.mu.Lock()
		a.preloadAt = time.Now()
		if err != nil {
			a.homeRefreshNote = "刷新失败，保留旧节点：" + err.Error()
			a.homeRefreshPhase = "刷新失败"
		} else {
			total, _, _, _ := a.nodes.Counts()
			a.homeRefreshNote = fmt.Sprintf("已更新 %d 个节点，新节点下次开启家宽时使用", total)
			a.homeRefreshPhase = "刷新完成"
		}
		a.mu.Unlock()
	}()
	return "正在刷新家宽节点…", nil
}

// selectEndpoint 手动点选端点。
func (a *App) selectEndpoint(name string) (string, error) {
	if err := a.authError(); err != nil {
		return "", err
	}
	if strings.TrimSpace(name) == "" {
		return "", errors.New("端点名为空")
	}
	a.mu.Lock()
	warpOn, homeOn, current := a.warpOn, a.homeOn, a.warpEndpoint
	a.manualEndpoint = name
	a.mu.Unlock()
	if a.android != nil && warpOn {
		return "", errors.New("安卓连接中锁定端点，请先断开再选")
	}
	if !warpOn || !a.kernel.Running() {
		return "已设为下次连接优先端点", nil
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		d, err := a.kernel.Control().Delay(ctx, name, 8*time.Second)
		if err != nil || d <= 0 {
			a.mu.Lock()
			a.warpError = "手动端点测不通，保持当前端点"
			a.mu.Unlock()
			return
		}
		if a.verifyEndpoint(ctx, name, homeOn) {
			a.mu.Lock()
			a.warpEndpoint, a.warpDelay, a.warpProto = name, d, protoOfName(name)
			a.warpError = ""
			for i := range a.endpointRank {
				a.endpointRank[i].Current = a.endpointRank[i].Name == name
			}
			a.warpResults = a.endpointRank
			a.mu.Unlock()
			warp.SaveLastGood(a.dir, name, d)
			go a.measureWarpExit()
			return
		}
		sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupWarp, current)
		_ = a.kernel.Control().Select(sctx, kernel.GroupFront, current)
		if !homeOn {
			_ = a.kernel.Control().Select(sctx, kernel.GroupExit, kernel.GroupWarp)
		}
		scancel()
		a.mu.Lock()
		a.warpError = "手动端点真流量不通，已切回原端点"
		a.mu.Unlock()
	}()
	return "正在验证并切换到所选端点…", nil
}

// setIPPref 切换 IP 偏好：存设置、清旧列表、触发刷新。
func (a *App) setIPPref(pref string) (string, error) {
	if pref != "auto" && pref != "v4" && pref != "v6" {
		return "", errors.New("IP 偏好只能是 auto/v4/v6")
	}
	a.mu.Lock()
	a.epSettings.IPPref = pref
	a.saveEndpointSettings()
	// 当前/手动标记与新模式不一致时清标记（已连接不中断）
	if pref == "v4" && isV6Name(a.manualEndpoint) {
		a.manualEndpoint = ""
	}
	if pref == "v6" && a.manualEndpoint != "" && !isV6Name(a.manualEndpoint) {
		a.manualEndpoint = ""
	}
	a.endpointRank = nil
	a.warpResults = nil
	a.mu.Unlock()
	note, err := a.refreshEndpoints()
	if err != nil {
		return "IP 偏好已保存，" + err.Error(), nil
	}
	return "IP 偏好已切换，" + note, nil
}

// preloadHome 家宽预加载：池为空时后台拉取（状态轮询也会触发，60 秒节流）。
func (a *App) preloadHome() {
	if a.authError() != nil {
		return // 未放行不预拉家宽节点
	}
	a.mu.Lock()
	if time.Since(a.preloadTryAt) < 60*time.Second {
		a.mu.Unlock()
		return
	}
	a.preloadTryAt = time.Now()
	a.mu.Unlock()
	if total, _, _, _ := a.nodes.Counts(); total > 0 {
		a.mu.Lock()
		if a.preloadAt.IsZero() {
			a.preloadAt = time.Now()
		}
		a.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := a.nodes.Refresh(ctx); err == nil {
		a.mu.Lock()
		a.preloadAt = time.Now()
		a.mu.Unlock()
	}
}
