package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/model"
	"homelink/internal/warp"
)

// ensureKernel 确保内核以合用配置运行：已在跑且配置合用则复用，
// 国家变/缺家宽/点选不在配置内则停旧重建，尽量保留已选端点。
// homeCC 为空表示不需要家宽条目。
func (a *App) ensureKernel(ctx context.Context, gen uint64, homeCC, pinnedIP string) error {
	a.mu.Lock()
	running := a.kernel.Running()
	cfgCC := a.cfgHomeCC
	hasMasque := len(a.masqueNames) > 0
	pinnedIn := pinnedIP == ""
	if pinnedIP != "" {
		for _, ip := range a.homeIPBy {
			if ip == pinnedIP {
				pinnedIn = true
			}
		}
	}
	a.mu.Unlock()
	if running && hasMasque && (homeCC == "" || cfgCC == homeCC) && pinnedIn {
		return nil
	}

	// 拉端点池与家宽列表
	acctEntry, hasAcct := a.accts.Current()
	var acct *model.WarpAccount
	if hasAcct {
		acct = &acctEntry.Account
	}
	a.mu.Lock()
	settings := a.epSettings
	a.mu.Unlock()
	pool := warp.FetchPool(ctx, a.dir, settings, false)
	eps := pool.Endpoints
	alt := a.altFronts(ctx)
	var home []model.Node
	if homeCC != "" {
		home = a.nodes.HomeCandidates(homeCC, 16, pinnedIP)
	}
	if len(eps) == 0 && len(alt) == 0 {
		if !hasAcct {
			return errors.New("还没有 WARP 账户：请先在账户页注册或导入，再开启连接")
		}
		return errors.New("没有可用前置：端点池为空且无本地代理，请检查网络，或先开本地加速软件")
	}
	if _, err := a.kernel.EnsureBinary(ctx); err != nil {
		return fmt.Errorf("内核准备失败：%v", err)
	}
	mixed, ctrl, dns, note := kernel.ResolvePorts(model.DefaultMixedPort, model.DefaultCtrlPort, model.DefaultDNSPort)
	secret := a.kernel.Secret()
	a.mu.Lock()
	route, dnsState := a.routeMode, a.dnsState
	a.mu.Unlock()
	yaml, masqueNames, altNames, homeNames, homeIPBy := kernel.BuildConfig(kernel.ConfigInput{
		Account: acct, Endpoints: eps, Alt: alt, Home: home,
		MixedPort: mixed, CtrlPort: ctrl, DNSPort: dns,
		Secret: secret, RouteMode: route, DNSState: dnsState, TunFD: -1,
	})
	if a.kernel.Running() {
		a.kernel.Stop()
	}
	if err := a.kernel.Start(ctx, yaml, secret, mixed, ctrl, dns, -1); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfgAcct, a.cfgEps, a.cfgAlt, a.cfgHome, a.cfgHomeCC = acct, eps, alt, home, homeCC
	a.masqueNames, a.altNames, a.homeNames, a.homeIPBy = masqueNames, altNames, homeNames, homeIPBy
	a.mixedPort, a.ctrlPort, a.dnsPort = mixed, ctrl, dns
	a.portNote = note
	a.endpointInfo = pool.Info
	a.frontCount = len(masqueNames) + len(altNames)
	keepEndpoint := a.warpEndpoint
	a.mu.Unlock()
	// 恢复已选端点（仍在新配置里时）
	if keepEndpoint != "" && contains(masqueNames, keepEndpoint) {
		sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupWarp, keepEndpoint)
		_ = a.kernel.Control().Select(sctx, kernel.GroupFront, keepEndpoint)
		cancel()
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// reloadConfig 用当前快照重写配置并热重载，恢复各组选择与 TUN 状态。
func (a *App) reloadConfig(ctx context.Context) error {
	if !a.kernel.Running() {
		return nil
	}
	a.mu.Lock()
	in := kernel.ConfigInput{
		Account: a.cfgAcct, Endpoints: a.cfgEps, Alt: a.cfgAlt, Home: a.cfgHome,
		MixedPort: a.mixedPort, CtrlPort: a.ctrlPort, DNSPort: a.dnsPort,
		Secret: a.kernel.Secret(), RouteMode: a.routeMode, DNSState: a.dnsState, TunFD: -1,
	}
	warpEp, homeName, homeOn, tunOn := a.warpEndpoint, a.homeName, a.homeOn, a.tunOn
	a.mu.Unlock()
	yaml, _, _, _, _ := kernel.BuildConfig(in)
	path := filepath.Join(a.dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		return err
	}
	ctrl := a.kernel.Control()
	if err := ctrl.Reload(ctx, path); err != nil {
		return err
	}
	if warpEp != "" {
		_ = ctrl.Select(ctx, kernel.GroupWarp, warpEp)
		_ = ctrl.Select(ctx, kernel.GroupFront, warpEp)
	}
	if homeOn && homeName != "" {
		_ = ctrl.Select(ctx, kernel.GroupHome, homeName)
		_ = ctrl.Select(ctx, kernel.GroupExit, kernel.GroupHome)
	} else if warpEp != "" {
		_ = ctrl.Select(ctx, kernel.GroupExit, kernel.GroupWarp)
	}
	if tunOn {
		if err := ctrl.PatchTun(ctx, true); err != nil {
			a.mu.Lock()
			a.tunOn = false
			a.mu.Unlock()
			a.applyTakeoverMode(ctx, "sysproxy")
			a.mu.Lock()
			a.modeNote = "TUN 恢复失败，已回退系统代理，网络不断"
			a.mu.Unlock()
		}
	}
	return nil
}

// scheduleDNSReady 连通后后台热重载切 ready 态 DoH 并清 DNS 缓存（单飞）。
func (a *App) scheduleDNSReady() {
	if a.android != nil {
		return
	}
	a.mu.Lock()
	if a.dnsReload || a.dnsState == "ready" {
		a.mu.Unlock()
		return
	}
	a.dnsReload = true
	a.dnsState = "ready"
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.dnsReload = false
			a.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.reloadConfig(ctx); err != nil {
			a.log.Logf("DNS ready 热重载失败，下次重连再试：%v", err)
			return
		}
		_ = a.kernel.Control().FlushDNS(ctx)
	}()
}

// startWarp 连接①入口（桌面内核 / 安卓引擎分叉）。
func (a *App) startWarp(ctx context.Context, gen uint64) error {
	a.mu.Lock()
	if a.warpOn {
		a.mu.Unlock()
		return nil
	}
	a.mu.Unlock()
	if a.android != nil {
		return a.startWarpAndroid(ctx, gen)
	}
	a.setWarpProgress(gen, 10, "准备内核与端点池…")
	if err := a.ensureKernel(ctx, gen, "", ""); err != nil {
		return err
	}
	if !a.alive(gen, ctx) {
		return ctx.Err()
	}
	a.setWarpProgress(gen, 38, "内核已就绪，开始竞速选端点…")
	return a.pickWarp(ctx, gen)
}

// pickWarp 竞速选端点：手动/上次成功秒连优先，其后最多 3 波、每波 16 条，
// 每波最多真验证 3 条，全败逐条诊断。
func (a *App) pickWarp(ctx context.Context, gen uint64) error {
	a.mu.Lock()
	eps, pref, manual := a.cfgEps, a.epSettings.IPPref, a.manualEndpoint
	homeOn := a.homeOn
	a.mu.Unlock()
	if len(eps) == 0 {
		return errors.New("没有 MASQUE 端点：请先注册账户，或在设置里检查端点订阅")
	}
	lastGood, lastDelay := warp.LoadLastGood(a.dir)
	cands := warp.PlanCandidates(eps, pref, manual, lastGood)
	if len(cands) == 0 {
		return errors.New("当前 IP 偏好下没有可用端点，请切换为自动模式重试")
	}
	ctrl := a.kernel.Control()

	// 手动/上次成功优先秒连（不测速直接真流量验证）
	first := cands[0]
	if first.Name == manual || first.Name == lastGood {
		a.setWarpProgress(gen, 55, "尝试上次成功端点秒连…")
		if a.verifyEndpoint(ctx, first.Name, homeOn) {
			delay := 0
			if first.Name == lastGood {
				delay = lastDelay
			}
			a.finalizeWarp(gen, first.Name, delay)
			return nil
		}
		if !a.alive(gen, ctx) {
			return ctx.Err()
		}
		cands = cands[1:]
	}

	var allResults []delayResult
	for wave := 0; wave < 3 && len(cands) > 0; wave++ {
		n := 16
		if len(cands) < n {
			n = len(cands)
		}
		batch := cands[:n]
		cands = cands[n:]
		names := make([]string, len(batch))
		for i, c := range batch {
			names[i] = c.Name
		}
		timeout := 4 * time.Second
		if wave > 0 {
			timeout = 5 * time.Second
		}
		results := a.raceDelay(ctx, names, timeout, 250*time.Millisecond, 16,
			func(done, total, best int) {
				pct := 42 + (78-42)*done/total
				phase := fmt.Sprintf("第 %d 波竞速 %d/%d", wave+1, done, total)
				if best > 0 {
					phase += fmt.Sprintf("，目前最快 %dms", best)
				}
				a.setWarpProgress(gen, pct, phase+"…")
			})
		allResults = append(allResults, results...)
		a.publishRank(allResults, timeout)
		if !a.alive(gen, ctx) {
			return ctx.Err()
		}
		// 活端点 H3/H2 交错，最多真验证 3 条
		alive := interleaveProto(results)
		verified := 0
		for _, r := range alive {
			if verified >= 3 {
				break
			}
			verified++
			a.setWarpProgress(gen, 88, "真流量验证端点…")
			if a.verifyEndpoint(ctx, r.Name, homeOn) {
				a.finalizeWarp(gen, r.Name, r.Delay)
				return nil
			}
			a.addProbeDiag(r.Name + "：delay 通但真流量不通，换下一条")
			if !a.alive(gen, ctx) {
				return ctx.Err()
			}
		}
	}

	// 全败：逐条真拨号诊断
	a.setWarpProgress(gen, 92, "端点全不通，逐条诊断中…")
	var diagNames []string
	for _, c := range warp.PlanCandidates(eps, pref, manual, lastGood) {
		diagNames = append(diagNames, c.Name)
		if len(diagNames) >= 4 {
			break
		}
	}
	a.diagnoseFronts(ctx, diagNames)
	a.mu.Lock()
	probeErr := a.lastProbeErr
	a.mu.Unlock()
	if !homeOn {
		a.kernel.Stop()
		a.teardownTakeover()
	}
	_ = ctrl
	return fmt.Errorf("所有端点都连不通（%s）。可点一键修复、刷新端点换一批、导入备份密钥，或先开本地加速软件再重试", probeErr)
}

// verifyEndpoint 切组后真流量探活。
func (a *App) verifyEndpoint(ctx context.Context, name string, homeOn bool) bool {
	ctrl := a.kernel.Control()
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := ctrl.Select(sctx, kernel.GroupWarp, name); err != nil {
		return false
	}
	_ = ctrl.Select(sctx, kernel.GroupFront, name)
	if !homeOn {
		_ = ctrl.Select(sctx, kernel.GroupExit, kernel.GroupWarp)
	}
	return a.probeTraffic(ctx)
}

func interleaveProto(results []delayResult) []delayResult {
	var h3, h2 []delayResult
	for _, r := range results {
		if !r.OK {
			continue
		}
		if protoOfName(r.Name) == "h2" {
			h2 = append(h2, r)
		} else {
			h3 = append(h3, r)
		}
	}
	sort.Slice(h3, func(i, j int) bool { return h3[i].Delay < h3[j].Delay })
	sort.Slice(h2, func(i, j int) bool { return h2[i].Delay < h2[j].Delay })
	var out []delayResult
	for len(h3) > 0 || len(h2) > 0 {
		if len(h3) > 0 {
			out = append(out, h3[0])
			h3 = h3[1:]
		}
		if len(h2) > 0 {
			out = append(out, h2[0])
			h2 = h2[1:]
		}
	}
	return out
}

func (a *App) publishRank(results []delayResult, timeout time.Duration) {
	a.mu.Lock()
	current := a.warpEndpoint
	all := a.masqueNames
	a.mu.Unlock()
	rows := rankRows(results, current, timeout, all)
	a.mu.Lock()
	a.endpointRank = rows
	a.warpResults = rows
	a.mu.Unlock()
}

// finalizeWarp 连接①连通收尾。
func (a *App) finalizeWarp(gen uint64, name string, delay int) {
	a.mu.Lock()
	a.warpOn = true
	a.warpEndpoint = name
	a.warpDelay = delay
	a.warpProto = protoOfName(name)
	a.warpError = ""
	a.warpFailStreak = 0
	a.lastRetest = time.Now()
	a.autoRepaired = false
	if a.startedAt.IsZero() {
		a.startedAt = time.Now()
	}
	homeOn := a.homeOn
	for i := range a.endpointRank {
		a.endpointRank[i].Current = a.endpointRank[i].Name == name
	}
	a.warpResults = a.endpointRank
	a.mu.Unlock()
	warp.SaveLastGood(a.dir, name, delay)
	a.setWarpProgress(gen, 90, "已连通，正在接管流量…")
	if !homeOn {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		a.applyTakeover(ctx)
		cancel()
	}
	a.setWarpProgress(gen, 100, "WARP 已连通")
	a.log.Logf("连接①已连通：%s 延迟 %dms", name, delay)
	a.scheduleDNSReady()
	go a.measureWarpExit()
	go a.runSelfCheck(false)
}

// startHome 连接②入口。
func (a *App) startHome(ctx context.Context, gen uint64, op connectOp) error {
	cc := strings.ToUpper(op.cc)
	if cc == "" {
		cc = "JP"
	}
	a.mu.Lock()
	if a.homeOn {
		same := a.homeCC == cc
		a.mu.Unlock()
		if same {
			return nil
		}
		return errors.New("家宽已连接，切换国家请先断开连接②再开启")
	}
	warpOn := a.warpOn
	a.mu.Unlock()
	if a.android != nil {
		return a.startHomeAndroid(ctx, gen, op, cc)
	}
	if !warpOn && !a.hasAltConfig() {
		// 探测一次本地端口再判定
		if len(a.localFronts()) == 0 {
			return errors.New("还没有前置：请先开启连接①，或在设置里填机场订阅/开启本地加速软件")
		}
	}
	a.setHomeProgress(gen, 5, "准备家宽节点…")
	err := a.tryHomeCountry(ctx, gen, cc, op)
	if err == nil {
		return nil
	}
	if !a.alive(gen, ctx) {
		return err
	}
	// 兜底换国家
	fallback := a.suggestCountry(cc)
	if fallback == "" || fallback == cc {
		return err
	}
	a.mu.Lock()
	a.homeFallbackNote = fmt.Sprintf("%s 家宽全拨不通，已自动换到 %s", cc, fallback)
	a.mu.Unlock()
	a.setHomeProgress(gen, 40, a.homeFallbackNote+"…")
	op2 := op
	op2.nodeIP = "" // 点选节点换国家后失效
	return a.tryHomeCountry(ctx, gen, fallback, op2)
}

func (a *App) suggestCountry(exclude string) string {
	for _, cc := range []string{"JP", "US", "KR", "GB", "DE"} {
		if cc != exclude && len(a.nodes.HomeCandidates(cc, 1, "")) > 0 {
			return cc
		}
	}
	for _, hc := range a.nodes.HomeCountries() {
		if hc.CC != exclude && hc.Count > 0 {
			return hc.CC
		}
	}
	return ""
}

func (a *App) tryHomeCountry(ctx context.Context, gen uint64, cc string, op connectOp) error {
	if len(a.nodes.HomeCandidates(cc, 1, "")) == 0 {
		if s := a.suggestCountry(cc); s != "" {
			return fmt.Errorf("%s 暂无可用家宽节点，可试试 %s", cc, s)
		}
		return fmt.Errorf("%s 暂无可用家宽节点，请刷新节点后重试", cc)
	}
	if err := a.ensureKernel(ctx, gen, cc, op.nodeIP); err != nil {
		return err
	}
	if !a.alive(gen, ctx) {
		return ctx.Err()
	}
	ctrl := a.kernel.Control()
	a.mu.Lock()
	warpOn, warpEp := a.warpOn, a.warpEndpoint
	altNames := a.altNames
	a.mu.Unlock()
	if warpOn && warpEp != "" {
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = ctrl.Select(sctx, kernel.GroupFront, warpEp)
		cancel()
	} else {
		// 无①时并行测 alt 前置选最快
		a.setHomeProgress(gen, 55, "筛选本地/机场前置…")
		if len(altNames) == 0 {
			a.kernel.Stop()
			a.teardownTakeover()
			return errors.New("没有可用前置：本地代理与机场订阅都不通，请先开启连接①")
		}
		results := a.raceDelay(ctx, altNames, 10*time.Second, 250*time.Millisecond, 16, nil)
		best := ""
		bestDelay := 0
		for _, r := range results {
			if r.OK && (best == "" || r.Delay < bestDelay) {
				best, bestDelay = r.Name, r.Delay
			}
		}
		if best == "" {
			a.kernel.Stop()
			a.teardownTakeover()
			return errors.New("本地/机场前置全不通，请先开启连接①或检查订阅")
		}
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = ctrl.Select(sctx, kernel.GroupFront, best)
		cancel()
	}
	return a.pickHome(ctx, gen, cc, op)
}

// pickHome 家宽竞速真拨：并发 8、单节点 8 秒、总 50 秒，先通先验。
func (a *App) pickHome(ctx context.Context, gen uint64, cc string, op connectOp) error {
	a.mu.Lock()
	names := append([]string(nil), a.homeNames...)
	ipBy := a.homeIPBy
	a.mu.Unlock()
	if len(names) == 0 {
		return fmt.Errorf("%s 家宽节点为空，请刷新节点后重试", cc)
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	ctrl := a.kernel.Control()
	sem := make(chan struct{}, 8)
	results := make(chan delayResult, len(names))
	for _, name := range names {
		go func(name string) {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results <- delayResult{Name: name}
				return
			}
			defer func() { <-sem }()
			start := time.Now()
			d, err := ctrl.Delay(ctx, name, 8*time.Second)
			results <- delayResult{Name: name, Delay: d, OK: err == nil && d > 0, Elapsed: time.Since(start)}
		}(name)
	}
	var seen []delayResult
	var backups []string
	done := 0
	for done < len(names) {
		select {
		case r := <-results:
			done++
			seen = append(seen, r)
			pct := 60 + (85-60)*done/len(names)
			a.setHomeProgress(gen, pct, fmt.Sprintf("并行拨家宽 %d/%d…", done, len(names)))
			a.publishHomeRank(seen)
			if !r.OK {
				continue
			}
			// 先通先验
			a.setHomeProgress(gen, 88, "真流量验证家宽出口…")
			sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
			_ = ctrl.Select(sctx, kernel.GroupHome, r.Name)
			_ = ctrl.Select(sctx, kernel.GroupExit, kernel.GroupHome)
			scancel()
			if a.probeTraffic(ctx) {
				a.finalizeHome(gen, cc, r.Name, ipBy[r.Name], backups)
				return nil
			}
			a.addProbeDiag(r.Name + "：拨通但真流量不通，继续等下一条")
			backups = append(backups, r.Name)
			if !a.alive(gen, ctx) {
				return ctx.Err()
			}
		case <-ctx.Done():
			a.publishHomeRank(seen)
			return a.homeFail(cc)
		}
	}
	a.publishHomeRank(seen)
	return a.homeFail(cc)
}

func (a *App) publishHomeRank(seen []delayResult) {
	rows := make([]model.EndpointResult, 0, len(seen))
	for _, r := range seen {
		if r.OK {
			rows = append(rows, model.EndpointResult{Name: r.Name, DelayMs: r.Delay, OK: true,
				Note: fmt.Sprintf("延迟 %dms", r.Delay)})
		} else {
			note := "拨号失败"
			if r.Elapsed >= 6800*time.Millisecond {
				note = "超时无响应"
			}
			rows = append(rows, model.EndpointResult{Name: r.Name, Note: note})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].OK != rows[j].OK {
			return rows[i].OK
		}
		return rows[i].DelayMs < rows[j].DelayMs
	})
	a.mu.Lock()
	a.homeRank = rows
	a.mu.Unlock()
}

func (a *App) homeFail(cc string) error {
	a.mu.Lock()
	warpOn := a.warpOn
	a.mu.Unlock()
	if warpOn {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().Select(ctx, kernel.GroupExit, kernel.GroupWarp)
		cancel()
	} else {
		a.kernel.Stop()
		a.teardownTakeover()
	}
	return fmt.Errorf("%s 家宽节点全拨不通（逐条原因见排名），连接①不受影响；可换国家或刷新节点重试", cc)
}

func (a *App) finalizeHome(gen uint64, cc, name, ip string, backups []string) {
	a.mu.Lock()
	a.homeOn = true
	a.homeCC = cc
	a.homeName = name
	a.homeIP = ip
	a.backups = backups
	a.homeFailStreak = 0
	a.autoRepaired = false
	if a.startedAt.IsZero() {
		a.startedAt = time.Now()
	}
	a.mu.Unlock()
	a.setHomeProgress(gen, 92, "已连通，正在接管流量…")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.applyTakeover(ctx)
	cancel()
	a.setHomeProgress(gen, 100, "家宽已连通")
	a.log.Logf("连接②已连通：%s %s", name, ip)
	a.scheduleDNSReady()
	go a.measureHomeExit()
	go a.prewarmBackups()
	go a.runSelfCheck(false)
}

// prewarmBackups 后台预热补备用：串行 delay 找至多 2 条真通的。
func (a *App) prewarmBackups() {
	a.mu.Lock()
	names := append([]string(nil), a.homeNames...)
	current := a.homeName
	a.mu.Unlock()
	var found []string
	for _, name := range names {
		if name == current || len(found) >= 2 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		d, err := a.kernel.Control().Delay(ctx, name, 8*time.Second)
		cancel()
		if err == nil && d > 0 {
			found = append(found, name)
		}
	}
	if len(found) > 0 {
		a.mu.Lock()
		if a.homeOn {
			a.backups = found
		}
		a.mu.Unlock()
	}
}

// ---- 安卓分叉 ----

func (a *App) startWarpAndroid(ctx context.Context, gen uint64) error {
	acctEntry, ok := a.accts.Current()
	if !ok {
		return errors.New("还没有 WARP 账户：请先注册或导入")
	}
	a.mu.Lock()
	settings, manual := a.epSettings, a.manualEndpoint
	a.mu.Unlock()
	a.setWarpProgress(gen, 15, "拉取端点池…")
	pool := warp.FetchPool(ctx, a.dir, settings, false)
	a.mu.Lock()
	a.endpointInfo = pool.Info
	a.cfgEps = pool.Endpoints
	a.mu.Unlock()
	if len(pool.Endpoints) == 0 {
		return errors.New("端点池为空，请检查网络后重试")
	}
	name, delay, proto, err := a.android.StartWarp(ctx, acctEntry.Account, pool.Endpoints, manual,
		func(pct int, phase string) { a.setWarpProgress(gen, pct, phase) })
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.warpOn = true
	a.warpEndpoint = name
	a.warpDelay = delay
	a.warpProto = proto
	a.warpError = ""
	a.warpExitIP = a.android.WarpExitIP()
	a.autoRepaired = false
	if a.startedAt.IsZero() {
		a.startedAt = time.Now()
	}
	a.mu.Unlock()
	warp.SaveLastGood(a.dir, name, delay)
	a.setWarpProgress(gen, 100, "WARP 已连通")
	go a.runSelfCheck(false)
	return nil
}

func (a *App) startHomeAndroid(ctx context.Context, gen uint64, op connectOp, cc string) error {
	a.mu.Lock()
	warpOn := a.warpOn
	a.mu.Unlock()
	if !warpOn {
		return errors.New("请先开启连接①，再开启家宽链式")
	}
	try := func(country, pinnedIP string) error {
		cands := a.nodes.HomeCandidates(country, 8, pinnedIP)
		if len(cands) == 0 {
			return fmt.Errorf("%s 暂无可用家宽节点，请刷新节点后重试", country)
		}
		node, exitIP, err := a.android.StartHome(ctx, country, cands, op.pinned,
			func(pct int, phase string) { a.setHomeProgress(gen, pct, phase) })
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.homeOn = true
		a.homeCC = country
		a.homeName = fmt.Sprintf("%s家宽 %s", country, node.IP)
		a.homeIP = node.IP
		a.homeExitIP = exitIP
		a.homeFailStreak = 0
		a.autoRepaired = false
		a.mu.Unlock()
		a.setHomeProgress(gen, 100, "家宽已连通")
		go a.runSelfCheck(false)
		return nil
	}
	err := try(cc, op.nodeIP)
	if err == nil || !a.alive(gen, ctx) {
		return err
	}
	if fallback := a.suggestCountry(cc); fallback != "" && fallback != cc {
		a.mu.Lock()
		a.homeFallbackNote = fmt.Sprintf("%s 家宽全拨不通，已自动换到 %s", cc, fallback)
		a.mu.Unlock()
		a.setHomeProgress(gen, 40, a.homeFallbackNote+"…")
		return try(fallback, "")
	}
	return err
}
