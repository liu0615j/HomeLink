package engine

import (
	"context"
	"errors"
	"time"

	"homelink/internal/kernel"
)

// opBudget 是单次连接操作的总预算；看门狗在预算+2 秒后强制收尾。
// 变量而非常量，方便测试缩短。
var (
	opBudget        = 90 * time.Second
	opWatchdogDelay = 92 * time.Second
)

const (
	homeTimeoutText = "家宽连接超时（90 秒内未完成），已自动停止家宽；WARP 连接不受影响，可换国家或刷新节点后重试"
	warpTimeoutText = "连接超时（90 秒内未完成），已自动停止；请检查网络后重试，或点刷新端点换一批"
)

// opErrorText 把连接操作错误翻成面板要显示的文字。
// ctx 超时也要写明原因，不能因为 ctx.Err()!=nil 就吞掉不报；
// ctx 被主动取消（用户断开）时不报，返回 ok=false。
func opErrorText(kind string, err error, ctxErr error) (string, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		if kind == "home" {
			return homeTimeoutText, true
		}
		return warpTimeoutText, true
	}
	if ctxErr != nil {
		return "", false
	}
	return err.Error(), true
}

// connectOp 是一次排队的连接请求；同 kind 只保留最新意图。
type connectOp struct {
	kind   string // warp / home
	cc     string
	pinned bool
	nodeIP string
}

// enqueuePending 把 op 放入队列，同 kind 替换旧的。纯逻辑，可测。
func enqueuePending(pending []connectOp, op connectOp) []connectOp {
	out := pending[:0]
	for _, p := range pending {
		if p.kind != op.kind {
			out = append(out, p)
		}
	}
	return append(out, op)
}

// submitConnectOp 异步受理连接请求：立即标记 starting，接口立刻返回。
// 已有流程在跑时排队；旧流程退出前不更换全局 context，防旧竞速复活。
func (a *App) submitConnectOp(op connectOp) {
	// 谷歌登录门禁（引擎层）：未登录/待同意/被停用不受理任何连接请求，
	// 覆盖面板开关、注册 WARP 账户后的自动连接、点选端点重连等入口。
	if err := a.authError(); err != nil {
		a.mu.Lock()
		if op.kind == "warp" {
			a.warpStarting = false
			a.warpError = err.Error()
			a.warpPhase = a.authPhase()
		} else {
			a.homeStarting = false
			a.lastError = err.Error()
			a.homePhase = a.authPhase()
		}
		a.mu.Unlock()
		return
	}
	a.mu.Lock()
	if a.exiting {
		a.mu.Unlock()
		return
	}
	if op.kind == "warp" {
		a.warpStarting = true
		a.warpError = ""
		a.warpPhase = "正在重新连接…"
		if a.warpPct == 0 || a.warpPct >= 100 {
			a.warpPct = 5
		}
	} else {
		a.homeStarting = true
		a.lastError = ""
		a.homePhase = "正在重新连接…"
		a.homeCC = op.cc
		a.homePinned = op.pinned
		a.preferredHomeIP = op.nodeIP
		if a.homePct == 0 || a.homePct >= 100 {
			a.homePct = 5
		}
	}
	if a.opActive {
		a.pending = enqueuePending(a.pending, op)
		a.mu.Unlock()
		return
	}
	a.opActive = true
	a.mu.Unlock()
	go a.runConnectOp(op)
}

// runConnectOp 执行一轮连接：拿操作锁后新建 90 秒预算 context 并递增代号，
// 看门狗在预算+2 秒后强制收尾；结束后排空队列中的下一个请求。
func (a *App) runConnectOp(op connectOp) {
	a.opMu.Lock()
	a.mu.Lock()
	a.opGen++
	gen := a.opGen
	ctx, cancel := context.WithTimeout(context.Background(), opBudget)
	a.opCtx, a.opCancel = ctx, cancel
	a.mu.Unlock()

	go a.opWatchdog(gen, op.kind)

	var err error
	if op.kind == "warp" {
		err = a.startWarp(ctx, gen)
	} else {
		err = a.startHome(ctx, gen, op)
	}

	a.mu.Lock()
	// 只清理自己那轮；代号已被作废说明强制断开/看门狗接管了状态，不再回写。
	if gen == a.opGen {
		if op.kind == "warp" {
			a.warpStarting = false
			if text, ok := opErrorText(op.kind, err, ctx.Err()); ok {
				a.warpError = text
				a.warpPhase = "连接失败"
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					a.warpPhase = "连接超时"
				}
			}
		} else {
			a.homeStarting = false
			if text, ok := opErrorText(op.kind, err, ctx.Err()); ok {
				a.lastError = text
				a.homePhase = "连接失败"
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					a.homePhase = "连接超时"
				}
			}
		}
	}
	cancel()
	a.opActive = false
	var next *connectOp
	if len(a.pending) > 0 && !a.exiting {
		n := a.pending[0]
		a.pending = a.pending[1:]
		next = &n
		a.opActive = true
	}
	a.mu.Unlock()
	a.opMu.Unlock()
	if op.kind == "home" {
		// 家宽这轮结束了，补跑连接中延后的自检/DNS 热重载
		//（若下一轮又是家宽，补跑时会被再次延后，不会并发打架）。
		a.flushDeferredAfterHome()
	}
	if next != nil {
		go a.runConnectOp(*next)
	}
}

// opWatchdog 保证连接必有结果：预算+2 秒仍 starting 则强制收尾并写人话错误。
// 家宽超时只停家宽，绝不把已通的 WARP 一起杀掉。
func (a *App) opWatchdog(gen uint64, kind string) {
	time.Sleep(opWatchdogDelay)
	a.mu.Lock()
	still := gen == a.opGen && ((kind == "warp" && a.warpStarting) || (kind == "home" && a.homeStarting))
	a.mu.Unlock()
	if !still {
		return
	}
	a.log.Logf("连接操作超时，看门狗强制收尾（%s）", kind)
	if kind == "home" {
		a.stopHomeTimeout(gen)
		return
	}
	a.forceStopAll()
	a.mu.Lock()
	a.warpError = warpTimeoutText
	a.warpPhase = "连接超时"
	a.mu.Unlock()
}

// stopHomeTimeout 家宽操作超时收尾：作废本轮代号防旧流程复活、取消 context、
// 只清家宽状态并写明 lastError，出口切回 WARP 组并重新接管。
func (a *App) stopHomeTimeout(gen uint64) {
	a.mu.Lock()
	if gen != a.opGen || !a.homeStarting {
		a.mu.Unlock()
		return
	}
	a.opGen++ // 作废旧代号，卡住的家宽流程回来也不许再写状态/复活
	a.pending = removeKind(a.pending, "home")
	cancel := a.opCancel
	warpOn, warpStarting := a.warpOn, a.warpStarting
	a.homeOn, a.homeStarting = false, false
	a.homePct = 0
	a.homePhase = "连接超时"
	a.homeExitIP = ""
	a.backups = nil
	a.lastError = homeTimeoutText
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if a.android != nil {
		a.android.StopHome()
	} else if warpOn {
		a.restoreWarpExit()
	} else if !warpStarting {
		// 纯 alt 前置家宽超时：停内核拆接管，但不动排队中的其他意图
		//（pending 里的 warp 已保留，轮到它会自己重建内核）。
		a.kernel.Stop()
		a.teardownTakeover()
	}
	a.flushDeferredAfterHome()
}

// alive 判断本轮操作是否仍有效（未被取消/作废）。
func (a *App) alive(gen uint64, ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return gen == 0 || gen == a.opGen
}

// forceStopAll 强制断开：不等操作锁，取消排队与 context、清状态、杀内核，
// 拆接管最多等 300ms 就返回，拆除在后台继续。断开接口秒响应。
func (a *App) forceStopAll() {
	a.stopLanShareServer()
	a.mu.Lock()
	a.pending = nil
	a.opGen++ // 作废旧代号，旧流程不许再写状态
	cancel := a.opCancel
	a.warpOn, a.warpStarting = false, false
	a.homeOn, a.homeStarting = false, false
	a.warpPct, a.homePct = 0, 0
	a.warpPhase, a.homePhase = "", ""
	a.warpExitIP, a.homeExitIP = "", ""
	a.backups = nil
	a.autoRepaired = false
	a.dnsState = "bootstrap"
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if a.android != nil {
		a.android.StopHome()
		a.android.StopWarp()
	}
	a.kernel.Stop()
	done := make(chan struct{})
	go func() {
		a.teardownTakeover()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	a.log.Logf("已断开全部连接")
}

// restoreWarpExit 家宽失败/超时/关闭后把出口切回 WARP 组并重新接管，
// 保证已通的连接①继续可用。家宽重建内核失败时内核可能已死：
// 先尝试以纯 WARP 配置把内核拉回来；拉不回来则拆接管恢复直连并如实报错，
// 不能让系统代理指着死端口。返回 WARP 出口是否已恢复。
func (a *App) restoreWarpExit() bool {
	// 未放行时不许恢复出口接管，改为全断并恢复原网络。
	if err := a.authError(); err != nil {
		a.forceStopAll()
		a.mu.Lock()
		a.warpError = err.Error()
		a.warpPhase = "已断开"
		a.lastError = err.Error()
		a.mu.Unlock()
		return false
	}
	if a.warpRestoreFn != nil {
		return a.warpRestoreFn()
	}
	a.mu.Lock()
	warpOn, warpEp := a.warpOn, a.warpEndpoint
	a.mu.Unlock()
	if !warpOn || a.android != nil {
		return false
	}
	if !a.kernel.Running() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := a.ensureKernel(ctx, 0, "", "")
		cancel()
		if err != nil {
			a.teardownTakeover()
			a.mu.Lock()
			a.warpOn = false
			a.warpPct = 0
			a.warpPhase = "连接失败"
			a.warpError = "家宽失败后 WARP 内核也没能恢复（" + err.Error() + "），已恢复直连，请重新开启连接"
			a.mu.Unlock()
			a.log.Logf("家宽失败后恢复 WARP 内核失败：%v", err)
			return false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ctrl := a.kernel.Control()
	if warpEp != "" {
		_ = ctrl.Select(ctx, kernel.GroupWarp, warpEp)
		_ = ctrl.Select(ctx, kernel.GroupFront, warpEp)
	}
	_ = ctrl.Select(ctx, kernel.GroupExit, kernel.GroupWarp)
	a.applyTakeover(ctx)
	go a.measureWarpExit()
	return true
}

// stopHomeOnly 关②不影响①：出口切回 WARP 组并重新接管；
// ①没开且没在连才全停，①正在连接时不许误杀。
func (a *App) stopHomeOnly() {
	a.mu.Lock()
	a.pending = removeKind(a.pending, "home")
	warpOn, warpStarting := a.warpOn, a.warpStarting
	a.homeOn, a.homeStarting = false, false
	a.homePct = 0
	a.homePhase = ""
	a.homeExitIP = ""
	a.backups = nil
	a.mu.Unlock()
	if a.android != nil {
		a.android.StopHome()
		a.syncLanShareServer()
		return
	}
	if !warpOn {
		if !warpStarting {
			a.forceStopAll()
		}
		return
	}
	go a.restoreWarpExit()
}

func removeKind(pending []connectOp, kind string) []connectOp {
	out := pending[:0]
	for _, p := range pending {
		if p.kind != kind {
			out = append(out, p)
		}
	}
	return out
}
