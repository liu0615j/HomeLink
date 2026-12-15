package engine

import (
	"context"

	"homelink/internal/kernel"
	"time"
)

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
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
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
	// 只清理自己那轮；代号已被作废说明强制断开接管了状态，不再回写。
	if gen == a.opGen {
		if op.kind == "warp" {
			a.warpStarting = false
			if err != nil && ctx.Err() == nil {
				a.warpError = err.Error()
				a.warpPhase = "连接失败"
			}
		} else {
			a.homeStarting = false
			if err != nil && ctx.Err() == nil {
				a.lastError = err.Error()
				a.homePhase = "连接失败"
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
	if next != nil {
		go a.runConnectOp(*next)
	}
}

// opWatchdog 保证连接必有结果：预算+2 秒仍 starting 则强制全停并写人话错误。
func (a *App) opWatchdog(gen uint64, kind string) {
	time.Sleep(92 * time.Second)
	a.mu.Lock()
	still := gen == a.opGen && ((kind == "warp" && a.warpStarting) || (kind == "home" && a.homeStarting))
	a.mu.Unlock()
	if !still {
		return
	}
	a.log.Logf("连接操作超时，看门狗强制收尾")
	a.forceStopAll()
	a.mu.Lock()
	if kind == "warp" {
		a.warpError = "连接超时（90 秒内未完成），已自动停止；请检查网络后重试，或点刷新端点换一批"
		a.warpPhase = "连接超时"
	} else {
		a.lastError = "家宽连接超时（90 秒内未完成），已自动停止；请换国家或刷新节点后重试"
		a.homePhase = "连接超时"
	}
	a.mu.Unlock()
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

// stopHomeOnly 关②不影响①：出口切回 WARP 组；①没开则全停。
func (a *App) stopHomeOnly() {
	a.mu.Lock()
	a.pending = removeKind(a.pending, "home")
	warpOn := a.warpOn
	a.homeOn, a.homeStarting = false, false
	a.homePct = 0
	a.homePhase = ""
	a.homeExitIP = ""
	a.backups = nil
	a.mu.Unlock()
	if a.android != nil {
		a.android.StopHome()
		return
	}
	if !warpOn {
		a.forceStopAll()
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = a.kernel.Control().Select(ctx, kernel.GroupExit, kernel.GroupWarp)
		a.measureWarpExit()
	}()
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
