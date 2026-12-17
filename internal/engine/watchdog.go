package engine

import (
	"context"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/warp"
)

// guardLoop 守护循环：12 秒一轮 TryLock，忙则跳过，不与用户操作抢。
func (a *App) guardLoop() {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		exiting := a.exiting
		a.mu.Unlock()
		if exiting {
			return
		}
		if !a.opMu.TryLock() {
			continue
		}
		a.guardTickLocked()
		a.opMu.Unlock()
	}
}

func (a *App) guardTickLocked() {
	// 登录失效（被停用/到期）：守护不许恢复连接，先断开恢复原网络。
	if a.authError() != nil {
		a.enforceAuth()
		return
	}
	if a.android != nil {
		a.androidGuardTickLocked()
		return
	}
	a.mu.Lock()
	warpOn, homeOn := a.warpOn, a.homeOn
	starting := a.warpStarting || a.homeStarting
	sysProxyOn, takeoverMode := a.sysProxyOn, a.takeoverMode
	a.mu.Unlock()
	if starting || (!warpOn && !homeOn) {
		return
	}
	if !a.kernel.Running() {
		// 状态说连着、内核却死了：系统代理指着死端口，所有网站打不开。
		// 立刻恢复（重建 WARP 内核并重新接管），拉不回来就拆接管恢复直连，
		// 不能装作还连着。
		a.log.Logf("守护发现内核未运行但状态为已连接，正在恢复")
		if warpOn {
			a.restoreWarpExit()
		} else {
			a.teardownTakeover()
			a.mu.Lock()
			a.homeOn = false
			a.homePhase = "已断开"
			a.lastError = "内核已停止，家宽连接已断开，已恢复直连；请重新开启连接"
			a.mu.Unlock()
		}
		return
	}
	// 系统代理被别的软件改走/PAC 抢优先级时，隧道探活仍通（直连混合端口），
	// 但浏览器流量进不来。发现漂移就重写接管。
	if sysProxyOn && takeoverMode != "port" && !a.sysProxyVerified() {
		a.log.Logf("守护发现系统代理接管未生效，正在重新接管")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		a.applyTakeover(ctx)
		cancel()
	}
	a.guardTick++
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// trace 与浏览任一通就算隧道活着：浏览目标被墙/DNS 抖动时不许
	// 把好连接拆掉重选（浏览不通由自检修复处理）。两者都不通才计失败。
	traceOK := a.probeTraffic(ctx)
	browseOK := a.browseProbe(ctx)
	if !connectAccepted(traceOK, browseOK, false) {
		a.mu.Lock()
		a.warpFailStreak++
		a.homeFailStreak++
		warpStreak, homeStreak := a.warpFailStreak, a.homeFailStreak
		pinned := a.homePinned
		a.mu.Unlock()
		if homeOn && pinned {
			a.setHomeProgress(0, 100, "钉死模式：当前链路已断，不自动换 IP")
			return
		}
		if homeOn && homeStreak >= 2 {
			a.homeFailover(ctx)
			return
		}
		if warpOn && !homeOn && warpStreak >= 2 {
			a.warpRecover(ctx)
		}
		return
	}
	a.mu.Lock()
	a.warpFailStreak, a.homeFailStreak = 0, 0
	a.warpError = ""
	delay, lastRetest := a.warpDelay, a.lastRetest
	a.mu.Unlock()
	if a.guardTick%5 == 0 {
		if homeOn {
			go a.prewarmBackups()
			go a.measureHomeExit()
		} else if warpOn {
			go a.measureWarpExit()
			go a.refreshWarpDelay()
		}
	}
	// 复测找更快（②未开才做）
	if warpOn && !homeOn {
		since := time.Since(lastRetest)
		if since > 5*time.Minute || (delay > 1500 && since > time.Minute) {
			a.retestFaster(ctx)
		}
	}
}

// 安卓自动重连上限与间隔：隧道断了先自己重连，限次防 VPN 权限被
// 系统收回等情形下反复弹授权；连不上就如实断开，不许开关假绿。
const (
	androidRecoverMaxTries = 3
	androidRecoverMinGap   = 30 * time.Second
)

// androidGuardTickLocked 安卓守护：状态说连着、引擎却已自拆
// （隧道泵出错时 onPumpError 只拆引擎、不通知 App）时自动重连，
// 家宽开着则连带恢复；重连期间用户手动断开（代号变化）不许复活。
// 调用方 guardLoop 已持 opMu，与用户连接操作串行。
func (a *App) androidGuardTickLocked() {
	a.mu.Lock()
	warpOn, homeOn := a.warpOn, a.homeOn
	starting := a.warpStarting || a.homeStarting
	homeCC, homePinned := a.homeCC, a.homePinned
	tries, lastTry := a.androidRecoverTries, a.androidRecoverAt
	a.mu.Unlock()
	if starting || !warpOn {
		return
	}
	if a.android.Active() {
		if tries != 0 {
			a.mu.Lock()
			a.androidRecoverTries = 0
			a.mu.Unlock()
		}
		return
	}
	if tries >= androidRecoverMaxTries {
		a.androidRecoverGiveUp(nil)
		return
	}
	if !lastTry.IsZero() && time.Since(lastTry) < androidRecoverMinGap {
		return
	}
	a.mu.Lock()
	a.androidRecoverTries++
	a.androidRecoverAt = time.Now()
	gen := a.opGen
	a.mu.Unlock()
	a.log.Logf("守护发现安卓隧道已断但状态为已连接，正在自动重连（第 %d/%d 次）", tries+1, androidRecoverMaxTries)
	a.setWarpProgress(0, 42, "链路中断，正在自动重连…")

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	recoverFn := a.androidRecoverFn
	var err error
	if recoverFn != nil {
		err = recoverFn(ctx)
	} else {
		err = a.startWarpAndroid(ctx, 0)
	}

	a.mu.Lock()
	stopped := a.opGen != gen || !a.warpOn
	a.mu.Unlock()
	if stopped {
		// 重连途中用户已手动断开：拆掉刚拉起的隧道，状态保持断开。
		a.android.StopWarp()
		a.mu.Lock()
		if !a.warpStarting {
			a.warpOn, a.homeOn = false, false
			a.warpPct, a.homePct = 0, 0
			a.warpPhase, a.homePhase = "", ""
		}
		a.mu.Unlock()
		return
	}
	if err != nil {
		a.log.Logf("安卓自动重连失败（第 %d/%d 次）: %v", tries+1, androidRecoverMaxTries, err)
		if tries+1 >= androidRecoverMaxTries {
			a.androidRecoverGiveUp(err)
		} else {
			a.setWarpProgress(0, 42, "链路中断，自动重连没成功，稍后再试…")
		}
		return
	}
	a.log.Logf("安卓自动重连成功")
	if homeOn {
		op := connectOp{kind: "home", cc: homeCC, pinned: homePinned}
		if herr := a.startHomeAndroid(ctx, 0, op, homeCC); herr != nil {
			a.mu.Lock()
			a.homeOn = false
			a.homePct = 0
			a.homePhase = "已断开"
			a.homeExitIP = ""
			a.lastError = "自动重连后家宽没恢复，已回纯 WARP 出口，可手动重新开启家宽"
			a.mu.Unlock()
			a.log.Logf("自动重连后家宽恢复失败，已回纯 WARP: %v", herr)
			a.syncLanShareServer()
		}
	}
}

// androidRecoverGiveUp 自动重连限次用尽：如实断开，开关不再假绿，
// 手机恢复直连，用户可手动重新开启。
func (a *App) androidRecoverGiveUp(err error) {
	a.android.StopWarp()
	a.mu.Lock()
	a.warpOn, a.homeOn = false, false
	a.warpPct, a.homePct = 0, 0
	a.warpPhase, a.homePhase = "已断开", "已断开"
	a.warpExitIP, a.homeExitIP = "", ""
	a.warpError = "链路中断，自动重连没成功，已断开，请手动重新开启连接"
	if err != nil {
		a.warpError += "（" + err.Error() + "）"
	}
	a.mu.Unlock()
	a.syncLanShareServer()
}

func (a *App) refreshWarpDelay() {
	a.mu.Lock()
	ep := a.warpEndpoint
	a.mu.Unlock()
	if ep == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if d, err := a.kernel.Control().Delay(ctx, ep, 12*time.Second); err == nil && d > 0 {
		a.mu.Lock()
		if a.warpEndpoint == ep {
			a.warpDelay = d
		}
		a.mu.Unlock()
	}
}

// retestFaster 定期复测：最快须快至少 40% 且差至少 300ms 才切，失败切回。
func (a *App) retestFaster(ctx context.Context) {
	a.mu.Lock()
	eps, pref, current, curDelay := a.cfgEps, a.epSettings.IPPref, a.warpEndpoint, a.warpDelay
	a.lastRetest = time.Now()
	a.mu.Unlock()
	var names []string
	for _, c := range warp.PlanCandidates(eps, pref, "", "") {
		if protoOfName(c.Name) == "h3" {
			names = append(names, c.Name)
		}
		if len(names) >= 16 {
			break
		}
	}
	if curDelay > 1500 {
		a.setWarpProgress(0, 100, "当前延迟较高，正在找更快端点…")
	}
	results := a.raceDelay(ctx, names, 6*time.Second, 1500*time.Millisecond, 16, nil)
	best := delayResult{}
	for _, r := range results {
		if r.OK && (best.Name == "" || r.Delay < best.Delay) {
			best = r
		}
	}
	if best.Name == "" || best.Name == current {
		return
	}
	if curDelay > 0 && !(best.Delay*5 <= curDelay*3 && curDelay-best.Delay >= 300) {
		return
	}
	if a.verifyEndpoint(ctx, best.Name, false) {
		a.mu.Lock()
		a.warpEndpoint, a.warpDelay, a.warpProto = best.Name, best.Delay, protoOfName(best.Name)
		a.mu.Unlock()
		warp.SaveLastGood(a.dir, best.Name, best.Delay)
		a.publishRank(results, 6*time.Second)
		a.setWarpProgress(0, 100, "WARP 已连通（已切换更快端点）")
		go a.measureWarpExit()
	} else {
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = a.kernel.Control().Select(sctx, kernel.GroupWarp, current)
		_ = a.kernel.Control().Select(sctx, kernel.GroupFront, current)
		_ = a.kernel.Control().Select(sctx, kernel.GroupExit, kernel.GroupWarp)
		cancel()
	}
}

// warpRecover ①连续失败换端点；换不回恢复系统代理防锁死。
func (a *App) warpRecover(ctx context.Context) {
	if a.authError() != nil {
		a.enforceAuth()
		return
	}
	a.setWarpProgress(0, 42, "链路中断，正在换端点…")
	if err := a.pickWarp(ctx, 0); err != nil {
		a.teardownTakeover()
		a.mu.Lock()
		a.warpOn = false
		a.warpError = "链路已断且换端点失败，已恢复原网络：" + err.Error()
		a.warpPhase = "已断开"
		a.warpPct = 0
		a.mu.Unlock()
	}
}

// homeFailover ②断线切换：备用在前、全部家宽在后，逐个验通。
func (a *App) homeFailover(ctx context.Context) {
	if a.authError() != nil {
		a.enforceAuth()
		return
	}
	a.mu.Lock()
	current, cc := a.homeName, a.homeCC
	candidates := append([]string(nil), a.backups...)
	for _, name := range a.homeNames {
		if name != current && !contains(candidates, name) {
			candidates = append(candidates, name)
		}
	}
	ipBy := a.homeIPBy
	a.mu.Unlock()
	ctrl := a.kernel.Control()
	for _, name := range candidates {
		if name == current {
			continue
		}
		d, err := ctrl.Delay(ctx, name, 8*time.Second)
		if err != nil || d <= 0 {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = ctrl.Select(sctx, kernel.GroupHome, name)
		_ = ctrl.Select(sctx, kernel.GroupExit, kernel.GroupHome)
		cancel()
		if a.probeTraffic(ctx) && a.browseProbe(ctx) {
			a.mu.Lock()
			a.homeName, a.homeIP = name, ipBy[name]
			a.failovers++
			a.homeFailStreak, a.warpFailStreak = 0, 0
			a.mu.Unlock()
			a.setHomeProgress(0, 100, "家宽已自动接上新节点")
			a.log.Logf("家宽 failover 成功：%s", name)
			go a.measureHomeExit()
			go a.prewarmBackups()
			return
		}
	}
	// 家宽全拨不通怀疑前置死了：①开着先重选端点再重拨一轮
	a.mu.Lock()
	warpOn := a.warpOn
	a.mu.Unlock()
	if warpOn {
		a.setHomeProgress(0, 60, "家宽全不通，怀疑前置中断，正在重选端点…")
		if err := a.pickWarp(ctx, 0); err == nil {
			op := connectOp{kind: "home", cc: cc}
			if err := a.pickHome(ctx, 0, cc, op); err == nil {
				a.mu.Lock()
				a.failovers++
				a.homeFailStreak = 0
				a.mu.Unlock()
				return
			}
		}
	}
	a.mu.Lock()
	a.lastError = "家宽链路已断，守护会继续重试；也可手动断开后换国家"
	a.mu.Unlock()
	a.setHomeProgress(0, 100, "家宽链路中断，守护重试中")
}
