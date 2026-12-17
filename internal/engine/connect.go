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
	return a.ensureKernelForce(ctx, gen, homeCC, pinnedIP, false)
}

// ensureKernelForce 同 ensureKernel，force 时即使内核在跑也重建配置
// （本地代理刚打开、配置里还没有经本地代理变体时用）。
func (a *App) ensureKernelForce(ctx context.Context, gen uint64, homeCC, pinnedIP string, force bool) error {
	a.mu.Lock()
	running := a.kernel.Running()
	cfgCC := a.cfgHomeCC
	cfgLan := a.cfgLanShare
	lanOn := a.lanShare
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
	if !force && running && hasMasque && (homeCC == "" || cfgCC == homeCC) && pinnedIn && cfgLan == lanOn {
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
			return errors.New("还没有 WARP 账户：请先在「配置」页账号区注册或导入，再开启连接")
		}
		return errors.New("没有可用前置：端点池为空且无本地代理，请检查网络，或先开本地加速软件")
	}
	if _, err := a.kernel.EnsureBinary(ctx); err != nil {
		return fmt.Errorf("内核准备失败：%v", err)
	}
	// 重建前先停自家正在跑的内核，再选端口：否则 ResolvePorts 会把
	// 自家内核当孤儿杀掉（数据面先断、状态还以为 WARP 通着）。
	// 端口优先沿用当前这组（尤其 mixedPort，系统代理正指着它），
	// 停掉后等端口释放，ResolvePorts 只处理真正的孤儿/外来占用。
	a.mu.Lock()
	appMixed, appCtrl, appDNS := a.mixedPort, a.ctrlPort, a.dnsPort
	a.mu.Unlock()
	mgrMixed, mgrCtrl, mgrDNS := a.kernel.Ports()
	prefMixed, prefCtrl, prefDNS := chooseKernelPorts(a.kernel.Running(),
		mgrMixed, mgrCtrl, mgrDNS, appMixed, appCtrl, appDNS)
	if a.kernel.Running() {
		a.kernel.Stop()
		kernel.WaitPortsFree(prefMixed, prefCtrl, prefDNS, 2*time.Second)
	}
	mixed, ctrl, dns, note := kernel.ResolvePorts(prefMixed, prefCtrl, prefDNS)
	secret := a.kernel.Secret()
	a.mu.Lock()
	route, dnsState, lanShare := a.routeMode, a.dnsState, a.lanShare
	a.mu.Unlock()
	yaml, masqueNames, altNames, homeNames, homeIPBy := kernel.BuildConfig(kernel.ConfigInput{
		Account: acct, Endpoints: eps, Alt: alt, Home: home,
		MixedPort: mixed, CtrlPort: ctrl, DNSPort: dns,
		Secret: secret, RouteMode: route, DNSState: dnsState, TunFD: -1, LanShare: lanShare,
	})
	if err := a.kernel.Start(ctx, yaml, secret, mixed, ctrl, dns, -1); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfgAcct, a.cfgEps, a.cfgAlt, a.cfgHome, a.cfgHomeCC = acct, eps, alt, home, homeCC
	a.cfgLanShare = lanShare
	a.masqueNames, a.altNames, a.homeNames, a.homeIPBy = masqueNames, altNames, homeNames, homeIPBy
	a.mixedPort, a.ctrlPort, a.dnsPort = mixed, ctrl, dns
	a.portNote = note
	a.endpointInfo = pool.Info
	a.frontCount = len(masqueNames) + len(altNames)
	keepEndpoint := a.warpEndpoint
	wasConnected := a.warpOn || a.homeOn
	homeOn, homeName := a.homeOn, a.homeName
	a.mu.Unlock()
	// 恢复已选端点（仍在新配置里时；经本地代理变体也要认）
	keepIn := contains(masqueNames, keepEndpoint) ||
		(len(altNames) > 0 && contains(masqueNames, strings.TrimSuffix(keepEndpoint, kernel.ViaAltSuffix)))
	if keepEndpoint != "" && keepIn {
		sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupWarp, keepEndpoint)
		_ = a.kernel.Control().Select(sctx, kernel.GroupFront, keepEndpoint)
		cancel()
	}
	// 家宽已连时重建后恢复家宽出口组选择，别让出口悄悄变回 WARP 组。
	if homeOn && homeName != "" && contains(homeNames, homeName) {
		sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupHome, homeName)
		_ = a.kernel.Control().Select(sctx, kernel.GroupExit, kernel.GroupHome)
		cancel()
	}
	// 内核重建后重新接管：端口可能变了、TUN 需要在新内核上重开，
	// 不能让系统代理指着旧端口/死端口还显示接管中。
	if wasConnected {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		a.applyTakeover(ctx)
		cancel()
	}
	return nil
}

// chooseKernelPorts 决定重建内核时优先沿用的端口组：内核在跑时用它
// 实际占的那组（系统代理正指着 mixedPort，不能无故换口）；
// 没在跑时用上次记住的那组；都没有才用默认值。纯逻辑，可测。
func chooseKernelPorts(running bool, mgrMixed, mgrCtrl, mgrDNS, appMixed, appCtrl, appDNS int) (int, int, int) {
	if running && mgrMixed > 0 && mgrCtrl > 0 && mgrDNS > 0 {
		return mgrMixed, mgrCtrl, mgrDNS
	}
	if appMixed > 0 && appCtrl > 0 && appDNS > 0 {
		return appMixed, appCtrl, appDNS
	}
	return model.DefaultMixedPort, model.DefaultCtrlPort, model.DefaultDNSPort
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
		LanShare: a.lanShare,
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
	// 注意：不更新 cfgLanShare。热重载不重绑 mixed 监听，
	// allow-lan 变化不算生效；cfgLanShare 只在 ensureKernel 建配置时更新。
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
// 家宽连接中延后：热重载会改组，与家宽拨号/验证并发会互相打架，
// 等家宽这轮结束由 flushDeferredAfterHome 补跑。
func (a *App) scheduleDNSReady() {
	if a.android != nil {
		return
	}
	a.mu.Lock()
	if a.homeStarting {
		a.dnsReadyPending = true
		a.mu.Unlock()
		return
	}
	if a.dnsReload || (a.dnsState == "ready" && !a.dnsReadyPending) {
		a.mu.Unlock()
		return
	}
	a.dnsReload = true
	a.dnsReadyPending = false
	a.dnsState = "ready"
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.dnsReload = false
			a.mu.Unlock()
		}()
		// 真正重载前再查一次：一键双连时家宽可能刚开始。
		a.mu.Lock()
		if a.homeStarting {
			a.dnsReadyPending = true
			a.mu.Unlock()
			return
		}
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.reloadConfig(ctx); err != nil {
			a.log.Logf("DNS ready 热重载失败，下次重连再试：%v", err)
			return
		}
		_ = a.kernel.Control().FlushDNS(ctx)
	}()
}

// takeDeferred 取出并清掉延后标记（纯状态，可测）。
func (a *App) takeDeferred() (dns, selfCheck bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	dns, selfCheck = a.dnsReadyPending, a.selfCheckPending
	a.dnsReadyPending, a.selfCheckPending = false, false
	return dns, selfCheck
}

// flushDeferredAfterHome 家宽这轮结束后补跑延后的 DNS 热重载与自检。
// 若下一轮家宽已经开始，补跑入口会再次延后，不会并发。
func (a *App) flushDeferredAfterHome() {
	dns, selfCheck := a.takeDeferred()
	if !dns && !selfCheck {
		return
	}
	// 串行补跑：先 DNS 热重载完成，再自检。并发跑时自检会在重载中途
	// 测到假失败、修复又去重载，互相打架。
	go func() {
		if dns {
			a.scheduleDNSReady()
			for i := 0; i < 100; i++ {
				a.mu.Lock()
				reloading, pending := a.dnsReload, a.dnsReadyPending
				a.mu.Unlock()
				if !reloading && !pending {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
		if selfCheck {
			a.runSelfCheck(false)
		}
	}()
}

// startWarp 连接①入口（桌面内核 / 安卓引擎分叉）。
func (a *App) startWarp(ctx context.Context, gen uint64) error {
	if err := a.authError(); err != nil {
		return err
	}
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
	verifiedNames := map[string]bool{}
	// 最多 6 波、每波 16 条。raceDelay 首个成功后只等 grace 窗口，
	// 没测完的（排名里显示「未测」）不能就此丢弃：放回队首下一波
	// 继续测。真验证按 verifyOrder：delay 通的优先，delay 失败的
	// 按 IPv6 H3 优先逐个真拨，每波最多验 6 条。
	for wave := 0; wave < 6 && len(cands) > 0; wave++ {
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
		tested := map[string]bool{}
		for _, r := range results {
			tested[r.Name] = true
		}
		var untested []warp.Candidate
		for _, c := range batch {
			if !tested[c.Name] {
				untested = append(untested, c)
			}
		}
		if len(untested) > 0 {
			cands = append(untested, cands...)
		}
		verified := 0
		for _, r := range verifyOrder(results) {
			if verified >= 6 {
				break
			}
			if verifiedNames[r.Name] {
				continue
			}
			verifiedNames[r.Name] = true
			verified++
			a.setWarpProgress(gen, 88, "真流量验证端点…")
			if a.verifyEndpoint(ctx, r.Name, homeOn) {
				a.finalizeWarp(gen, r.Name, r.Delay)
				return nil
			}
			if r.OK {
				a.addProbeDiag(r.Name + "：delay 通但真流量不通，换下一条")
			} else {
				a.addProbeDiag(r.Name + "：delay 与真拨都不通，换下一条")
			}
			if !a.alive(gen, ctx) {
				return ctx.Err()
			}
		}
	}

	// 直连全败：改走本地代理/机场前置拨 MASQUE 端点。配置里的
	// alt 是建内核时探测的，用户可能刚打开本地代理软件：先清缓存
	// 重新探测，alt 变了就重建内核补上经本地代理变体再试。
	a.mu.Lock()
	altNames := append([]string(nil), a.altNames...)
	a.mu.Unlock()
	if a.alive(gen, ctx) {
		a.invalidateAltCache()
		freshAlt := a.altFronts(ctx)
		freshNames := make([]string, 0, len(freshAlt))
		for _, e := range freshAlt {
			freshNames = append(freshNames, e.Name)
		}
		if len(freshNames) > 0 && !sameStringSet(freshNames, altNames) {
			a.addProbeDiag("重新探测到本地代理/前置（" + strings.Join(freshNames, "、") + "），重建内核补经本地代理变体")
			if err := a.ensureKernelForce(ctx, gen, "", "", true); err == nil {
				a.mu.Lock()
				altNames = append([]string(nil), a.altNames...)
				eps = a.cfgEps
				a.mu.Unlock()
			} else {
				a.addProbeDiag("为本地代理重建内核失败：" + err.Error())
			}
		}
	}
	if len(altNames) > 0 {
		a.addProbeDiag("检测到本地代理/前置：" + strings.Join(altNames, "、"))
	} else {
		a.addProbeDiag("未检测到本地代理（已探测常见端口与系统代理设置指向的本机端口）")
	}
	if len(altNames) > 0 && a.alive(gen, ctx) {
		if a.tryWarpViaAlt(ctx, gen, eps, pref, manual, lastGood, homeOn, altNames) {
			return nil
		}
		if !a.alive(gen, ctx) {
			return ctx.Err()
		}
	}

	// 全败前最后一轮真拨：没验过的候选按优先序逐个真拨 HTTP 204，
	// 通了就直接连通（delay 失败不否决真拨成功）。
	a.setWarpProgress(gen, 92, "逐条真拨号确认中…")
	var diagNames []string
	seenDiag := map[string]bool{}
	for _, r := range verifyOrder(allResults) {
		if !verifiedNames[r.Name] && !seenDiag[r.Name] {
			seenDiag[r.Name] = true
			diagNames = append(diagNames, r.Name)
		}
	}
	for _, c := range warp.PlanCandidates(eps, pref, manual, lastGood) {
		if !verifiedNames[c.Name] && !seenDiag[c.Name] {
			seenDiag[c.Name] = true
			diagNames = append(diagNames, c.Name)
		}
	}
	sort.SliceStable(diagNames, func(i, j int) bool {
		return failedPriority(diagNames[i]) < failedPriority(diagNames[j])
	})
	diagLines, okName := a.diagnoseFronts(ctx, diagNames)
	if okName != "" && a.alive(gen, ctx) {
		// 真拨已通：切组确认后连通接管，不许再报「所有端点都连不通」。
		if a.verifyEndpoint(ctx, okName, homeOn) {
			a.finalizeWarp(gen, okName, 0)
			return nil
		}
		a.addProbeDiag(okName + "：诊断真拨通但切组后复验未过")
	}
	a.mu.Lock()
	probeErr := a.lastProbeErr
	a.mu.Unlock()
	if strings.TrimSpace(probeErr) == "" {
		if len(diagLines) > 0 {
			probeErr = diagLines[0]
		} else {
			probeErr = "端点测速超时无响应（端点被墙或 UDP/TCP 被丢弃）"
		}
	}
	if !homeOn {
		a.kernel.Stop()
		a.teardownTakeover()
	}
	_ = ctrl
	if len(altNames) > 0 {
		return fmt.Errorf("直连端点都连不通（%s）；检测到本地代理/前置（%s），经它拨 WARP 也失败。请确认本地代理本身能打开国外网站，或在设置里填它的端口/机场订阅，或刷新端点换一批、导入备份密钥后重试",
			probeErr, strings.Join(altNames, "、"))
	}
	return fmt.Errorf("直连端点都连不通（%s）；未检测到本地代理（已探测常见端口与系统代理设置）。请先打开本地代理软件再重试（HomeLink 会自动经它拨 WARP 端点），或在设置里填本地代理端口/机场订阅，或刷新端点换一批、导入备份密钥",
		probeErr)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			return false
		}
	}
	return true
}

// tryWarpViaAlt 直连全败后的本地代理前置回退：逐个 alt 前置尝试
// （delay 通的优先，delay 失败的也不直接放弃），竞速「经本地代理」
// MASQUE 变体，H2/TCP 优先真验证，delay 失败的变体也逐个真拨。
// 成功返回 true。
func (a *App) tryWarpViaAlt(ctx context.Context, gen uint64, eps []model.Endpoint, pref, manual, lastGood string, homeOn bool, altNames []string) bool {
	a.setWarpProgress(gen, 90, "直连不通，改走本地代理前置拨 WARP 端点…")
	a.addProbeDiag("WARP 直连端点全不通，改走本地代理/前置（" + strings.Join(altNames, "、") + "）拨号")
	ctrl := a.kernel.Control()
	// alt 顺序：delay 通的按延迟在前，失败/未测的排后逐个试。
	altResults := a.raceDelay(ctx, altNames, 5*time.Second, 250*time.Millisecond, 16, nil)
	altOrder := verifyOrder(altResults)
	seenAlt := map[string]bool{}
	for _, r := range altOrder {
		seenAlt[r.Name] = true
	}
	for _, name := range altNames {
		if !seenAlt[name] {
			altOrder = append(altOrder, delayResult{Name: name})
		}
	}
	// 变体候选：H2 在前（TCP，本地代理转发稳）、H3 在后，各取计划
	// 顺序，H2 最多 16 条、H3 最多 8 条。
	cands := warp.PlanCandidates(eps, pref, manual, lastGood)
	var viaNames []string
	for _, proto := range []string{"H2", "H3"} {
		limit := 16
		if proto == "H3" {
			limit = 8
		}
		count := 0
		for _, c := range cands {
			if c.Proto == proto && count < limit {
				viaNames = append(viaNames, kernel.ViaAltName(c.Name))
				count++
			}
		}
	}
	if len(viaNames) == 0 {
		return false
	}
	for i, alt := range altOrder {
		if i >= 3 || !a.alive(gen, ctx) {
			break
		}
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		if err := ctrl.Select(sctx, kernel.GroupAlt, alt.Name); err != nil {
			cancel()
			a.addProbeDiag("切本地前置组到 " + alt.Name + " 失败：" + err.Error())
			continue
		}
		cancel()
		if alt.OK {
			a.addProbeDiag(fmt.Sprintf("经本地代理 %s（delay %dms）拨 WARP 端点", alt.Name, alt.Delay))
		} else {
			a.addProbeDiag("本地代理 " + alt.Name + " delay 未通，仍尝试经它真拨 WARP 端点")
		}
		results := a.raceDelay(ctx, viaNames, 6*time.Second, 250*time.Millisecond, 16, nil)
		tested := map[string]bool{}
		for _, r := range results {
			tested[r.Name] = true
		}
		for _, name := range viaNames {
			if !tested[name] {
				results = append(results, delayResult{Name: name})
			}
		}
		verified := 0
		for _, r := range verifyOrderViaAlt(results) {
			if verified >= 6 || !a.alive(gen, ctx) {
				break
			}
			verified++
			a.setWarpProgress(gen, 94, "真流量验证经本地代理的端点…")
			if a.verifyEndpoint(ctx, r.Name, homeOn) {
				a.finalizeWarp(gen, r.Name, r.Delay)
				a.mu.Lock()
				a.modeNote = "WARP 直连不通，已改走本地代理前置拨号（" + alt.Name + "）"
				a.mu.Unlock()
				return true
			}
			a.addProbeDiag(r.Name + "：经本地代理 " + alt.Name + " 真流量不通，换下一条")
		}
	}
	return false
}

// verifyEndpoint 切组后真流量验证。连接阶段任一真流量证据通即算
// 连通（见 connectAccepted）：trace/浏览并行测，都不通再真拨 HTTP 204。
// 注意 cp.cloudflare.com 规则固定走前置测速组，必须把该组也切到
// 目标端点，否则浏览验证测的是测速组里残留的旧端点（多半是被重置
// 的快照 IPv4），会把好端点误判为不通——v6 真机就是这样全灭的。
func (a *App) verifyEndpoint(ctx context.Context, name string, homeOn bool) bool {
	ctrl := a.kernel.Control()
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := ctrl.Select(sctx, kernel.GroupWarp, name); err != nil {
		a.addProbeDiag(name + "：切 WARP 组失败 " + err.Error())
		return false
	}
	_ = ctrl.Select(sctx, kernel.GroupFront, name)
	_ = ctrl.Select(sctx, kernel.GroupFrontTest, name)
	if !homeOn {
		_ = ctrl.Select(sctx, kernel.GroupExit, kernel.GroupWarp)
	}
	traceCh := make(chan bool, 1)
	browseCh := make(chan bool, 1)
	go func() { traceCh <- a.probeTraffic(ctx) }()
	go func() { browseCh <- a.browseProbe(ctx) }()
	traceOK, browseOK := <-traceCh, <-browseCh
	if connectAccepted(traceOK, browseOK, false) {
		if traceOK && !browseOK {
			a.addProbeDiag(name + "：隧道真流量通、浏览验证未过，先连通接管，自检会修复浏览路径")
		}
		return true
	}
	code, err := a.trueDialProbe(ctx, name)
	if connectAccepted(false, false, trueDialOK(code, err)) {
		a.addProbeDiag(fmt.Sprintf("%s：真拨号通（HTTP %d），trace/浏览验证未过不否决，先连通接管", name, code))
		return true
	}
	return false
}

// failedPriority delay 失败候选的真拨优先序：IPv6 H3 最先（真机证据：
// IPv6 H3 真拨通、快照 IPv4 全被重置），快照最后，别浪费时间。
func failedPriority(name string) int {
	snapshot := strings.Contains(name, "优选快照")
	relay := strings.Contains(name, "投稿中继")
	v6 := strings.Contains(name, "IPv6") || strings.Contains(name, "[")
	h2 := protoOfName(name) == "h2"
	switch {
	case snapshot:
		return 6
	case v6 && !h2:
		return 0
	case v6 && h2:
		return 1
	case relay && !h2:
		return 2
	case relay && h2:
		return 3
	case !h2:
		return 4
	default:
		return 5
	}
}

// verifyOrder 真验证顺序：delay 通的（H3/H2 交错、按延迟）最先；
// delay 失败的不直接丢弃，按 failedPriority 排在其后逐个真拨——
// delay 测速（并发 16 条抢握手、HTTPS trace、4 秒超时）失败不等于
// 端点不通，真机出现过 delay 全败但真拨 HTTP 204 通。
func verifyOrder(results []delayResult) []delayResult {
	out := interleaveProto(results)
	var failed []delayResult
	for _, r := range results {
		if !r.OK {
			failed = append(failed, r)
		}
	}
	sort.SliceStable(failed, func(i, j int) bool {
		return failedPriority(failed[i].Name) < failedPriority(failed[j].Name)
	})
	return append(out, failed...)
}

// verifyOrderViaAlt 经本地代理时的真验证顺序：H2（TCP）优先——
// 本地代理的 socks UDP 转发常不可用、HTTP 代理根本没有 UDP，
// H3 变体多半拨不通；同协议内 delay 通的按延迟、失败的按优先序。
func verifyOrderViaAlt(results []delayResult) []delayResult {
	var out []delayResult
	for _, proto := range []string{"h2", "h3"} {
		var alive, failed []delayResult
		for _, r := range results {
			if protoOfName(r.Name) != proto {
				continue
			}
			if r.OK {
				alive = append(alive, r)
			} else {
				failed = append(failed, r)
			}
		}
		sort.Slice(alive, func(i, j int) bool { return alive[i].Delay < alive[j].Delay })
		sort.SliceStable(failed, func(i, j int) bool {
			return failedPriority(failed[i].Name) < failedPriority(failed[j].Name)
		})
		out = append(out, alive...)
		out = append(out, failed...)
	}
	return out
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
	// 连接途中被停用：不许收尾成已连接，断开恢复原网络。
	if a.authError() != nil {
		a.enforceAuth()
		return
	}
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
	baseName := strings.TrimSuffix(name, kernel.ViaAltSuffix)
	for i := range a.endpointRank {
		a.endpointRank[i].Current = a.endpointRank[i].Name == name || a.endpointRank[i].Name == baseName
	}
	a.warpResults = a.endpointRank
	a.mu.Unlock()
	// 上次成功记直连名，下次先试直连、通不过再走本地代理变体。
	warp.SaveLastGood(a.dir, baseName, delay)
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
	if err := a.authError(); err != nil {
		return err
	}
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
	// 家宽最终失败（含 ensureKernel 失败、超时）只停家宽：
	// 出口切回 WARP 组并重新接管，绝不连累已通的连接①。
	failFinal := func(err error) error {
		a.mu.Lock()
		warpOn := a.warpOn
		a.mu.Unlock()
		if warpOn {
			a.restoreWarpExit()
		}
		return err
	}
	err := a.tryHomeCountry(ctx, gen, cc, op)
	if err == nil {
		return nil
	}
	if !a.alive(gen, ctx) {
		return failFinal(err)
	}
	// 兜底换国家
	fallback := a.suggestCountry(cc)
	if fallback == "" || fallback == cc {
		return failFinal(err)
	}
	a.mu.Lock()
	a.homeFallbackNote = fmt.Sprintf("%s 家宽全拨不通，已自动换到 %s", cc, fallback)
	a.mu.Unlock()
	a.setHomeProgress(gen, 40, a.homeFallbackNote+"…")
	op2 := op
	op2.nodeIP = "" // 点选节点换国家后失效
	if err := a.tryHomeCountry(ctx, gen, fallback, op2); err != nil {
		return failFinal(err)
	}
	return nil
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
			// 家宽硬门禁：trace 通且真实浏览（域名 DNS+TLS+HTTP 经家宽出口）通，
			// 才算连通。只通 trace 的节点会假绿，换下一条。
			if a.probeTraffic(ctx) && a.browseProbe(ctx) {
				a.finalizeHome(gen, cc, r.Name, ipBy[r.Name], backups)
				return nil
			}
			a.addProbeDiag(r.Name + "：拨通但浏览验证不通（DNS/数据面），继续等下一条")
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
		// 出口切回 WARP 组并重新接管（内核被重建弄死时还会拉回来）。
		a.restoreWarpExit()
	} else {
		a.kernel.Stop()
		a.teardownTakeover()
	}
	return fmt.Errorf("%s 家宽节点全拨不通（逐条原因见排名），连接①不受影响；可换国家或刷新节点重试", cc)
}

func (a *App) finalizeHome(gen uint64, cc, name, ip string, backups []string) {
	if a.authError() != nil {
		a.enforceAuth()
		return
	}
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
	lastGood, _ := warp.LoadLastGood(a.dir)
	name, delay, proto, err := a.android.StartWarp(ctx, acctEntry.Account, pool.Endpoints, manual, lastGood,
		func(pct int, phase string) { a.setWarpProgress(gen, pct, phase) })
	if err != nil {
		return err
	}
	if aerr := a.authError(); aerr != nil {
		a.enforceAuth() // 连接途中被停用：拆 VPN
		return aerr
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
	a.syncLanShareServer()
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
		if aerr := a.authError(); aerr != nil {
			a.enforceAuth()
			return aerr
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
		a.syncLanShareServer()
		go a.runSelfCheck(false)
		return nil
	}
	err := try(cc, op.nodeIP)
	if err == nil {
		return nil
	}
	if !a.alive(gen, ctx) {
		a.android.StopHome() // 只摘家宽链，回纯 WARP
		return err
	}
	if fallback := a.suggestCountry(cc); fallback != "" && fallback != cc {
		a.mu.Lock()
		a.homeFallbackNote = fmt.Sprintf("%s 家宽全拨不通，已自动换到 %s", cc, fallback)
		a.mu.Unlock()
		a.setHomeProgress(gen, 40, a.homeFallbackNote+"…")
		if err := try(fallback, ""); err != nil {
			a.android.StopHome()
			return err
		}
		return nil
	}
	a.android.StopHome()
	return err
}
