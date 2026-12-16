package engine

import (
	"context"
	"net/http"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/warp"
)

// runSelfCheck 连接后自检（后台，不阻塞连接）：国内站 + 国外真探活。
// 失败且本轮未自动修复过则跑修复序列（manual=true 时强制）。
func (a *App) runSelfCheck(manual bool) {
	if a.activationError() != nil {
		return // 未激活/已停用不自检修复（修复会重新接管/换端点）
	}
	a.mu.Lock()
	if a.selfCheck.Running {
		a.mu.Unlock()
		return
	}
	if a.homeStarting {
		// 家宽拨号中不自检/不修复：修复序列会切组、热重载、换端点，
		// 与家宽验证并发必然打架。延后到家宽这轮结束补跑。
		a.selfCheckPending = true
		a.selfCheck.Note = "家宽连接中，自检延后"
		a.mu.Unlock()
		return
	}
	connected := a.warpOn || a.homeOn
	already := a.autoRepaired
	a.selfCheck.Running = true
	a.selfCheck.Done = false
	a.selfCheck.Note = "自检中…"
	a.mu.Unlock()
	if !connected {
		a.finishSelfCheck(false, false, "未连接，开启连接后会自动自检")
		return
	}
	cnOK, foreignOK := a.checkBoth()
	note := selfCheckNote(cnOK, foreignOK, a.takeoverMode)
	a.finishSelfCheck(cnOK, foreignOK, note)
	if cnOK && foreignOK {
		return
	}
	if already && !manual {
		return
	}
	// 自检期间家宽刚开始（一键双连）：修复序列延后，别和拨号抢组。
	a.mu.Lock()
	if a.homeStarting {
		a.selfCheckPending = true
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	a.mu.Lock()
	a.autoRepaired = true
	a.selfCheck.Repairing = true
	a.mu.Unlock()
	a.repairSequence()
	a.mu.Lock()
	a.selfCheck.Repairing = false
	homeOn, warpOn := a.homeOn, a.warpOn
	done, cnOK, foreignOK := a.selfCheck.Done, a.selfCheck.CnOK, a.selfCheck.ForeignOK
	a.mu.Unlock()
	// 家宽开着但浏览仍不通：不许假绿。自动切回 WARP 出口并恢复接管，
	// 至少网站能开；原因写明在 lastError。
	if homeOn && done && !(cnOK && foreignOK) {
		a.log.Logf("家宽浏览验证失败，自动切回 WARP 出口")
		a.stopHomeOnly()
		a.mu.Lock()
		if warpOn {
			a.lastError = "家宽出口浏览验证失败（DNS/数据面不通），已自动切回 WARP 出口；可换国家或刷新节点后重试"
		} else {
			a.lastError = "家宽出口浏览验证失败（DNS/数据面不通），已断开家宽；请先开启连接①或换国家重试"
		}
		a.mu.Unlock()
		a.finishSelfCheck(cnOK, foreignOK, "家宽浏览不通，已自动切回 WARP 出口")
	}
}

func (a *App) checkBoth() (cnOK, foreignOK bool) {
	if a.android != nil {
		a.mu.Lock()
		foreignOK = a.warpOn && a.android.Active()
		a.mu.Unlock()
		return true, foreignOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.baidu.com/", nil)
	resp, err := a.proxyClient(4 * time.Second).Do(req)
	cancel()
	if err == nil {
		cnOK = resp.StatusCode >= 200 && resp.StatusCode < 500
		resp.Body.Close()
	}
	// 国外真测浏览路径：trace（IP）+ 带域名 HTTPS（DNS/TLS/HTTP 经本地代理）。
	foreignOK = a.probeTraffic(context.Background()) && a.browseProbe(context.Background())
	return cnOK, foreignOK
}

func selfCheckNote(cnOK, foreignOK bool, mode string) string {
	switch {
	case cnOK && foreignOK:
		return "自检通过：国内直连与国外隧道都通"
	case cnOK && !foreignOK:
		if mode == "tun" {
			return "国内通、国外不通：可能是 TUN 问题，点一键修复试试"
		}
		return "国内通、国外不通：隧道或 DNS 有问题，点一键修复试试"
	case !cnOK && foreignOK:
		return "国外通、国内不通：分流规则有问题，点一键修复试试"
	default:
		return "国内国外都不通：先点一键恢复网络，确认原网络是否正常"
	}
}

func (a *App) finishSelfCheck(cnOK, foreignOK bool, note string) {
	a.mu.Lock()
	a.selfCheck = selfCheckState{
		Running: false, Done: true, CnOK: cnOK, ForeignOK: foreignOK,
		Note: note, At: time.Now().Format("15:04:05"),
	}
	a.mu.Unlock()
	a.log.Logf("自检：国内=%v 国外=%v %s", cnOK, foreignOK, note)
}

// repairSequence 自动修复三步，每步复测、通了就停。
func (a *App) repairSequence() {
	if a.activationError() != nil {
		return
	}
	step := func(note string) {
		a.mu.Lock()
		a.selfCheck.Note = note
		a.mu.Unlock()
	}
	// 1. 智能分流 + 按当前接管方式重新接管（不擅自改用户的接管选择，
	// 以前强制切系统代理并持久化，会把 TUN/仅端口选择冲掉）。
	step("自动修复 1/3：智能分流 + 重新接管…")
	a.switchRouteMode("smart")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.applyTakeover(ctx)
	cancel()
	time.Sleep(800 * time.Millisecond)
	if cn, fo := a.checkBoth(); cn && fo {
		a.finishSelfCheck(cn, fo, "自动修复成功（重新接管+智能分流）")
		return
	}
	// 2. DNS 降级普通 UDP 并热重载
	step("自动修复 2/3：DNS 降级为普通解析…")
	a.mu.Lock()
	a.dnsState = "degraded"
	a.mu.Unlock()
	ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
	_ = a.reloadConfig(ctx)
	_ = a.kernel.Control().FlushDNS(ctx)
	cancel()
	time.Sleep(500 * time.Millisecond)
	if cn, fo := a.checkBoth(); cn && fo {
		a.finishSelfCheck(cn, fo, "自动修复成功（DNS 降级）")
		return
	}
	// 3. 换推荐端点（②开着时不换前置）
	a.mu.Lock()
	homeOn := a.homeOn
	a.mu.Unlock()
	if !homeOn && a.android == nil {
		step("自动修复 3/3：换推荐端点…")
		if a.tryRankEndpoints() {
			if cn, fo := a.checkBoth(); cn && fo {
				a.finishSelfCheck(cn, fo, "自动修复成功（已换端点）")
				return
			}
		}
	}
	cn, fo := a.checkBoth()
	a.finishSelfCheck(cn, fo, "自动修复未完全成功：可一键恢复网络确认原网络，或导入备份密钥/换账户重试")
}

// tryRankEndpoints 按排名逐个切非当前端点真探活，通则更新，失败切回。
func (a *App) tryRankEndpoints() bool {
	a.mu.Lock()
	rank := append([]struct {
		Name  string
		Delay int
		OK    bool
	}{}, func() (out []struct {
		Name  string
		Delay int
		OK    bool
	}) {
		for _, r := range a.endpointRank {
			out = append(out, struct {
				Name  string
				Delay int
				OK    bool
			}{r.Name, r.DelayMs, r.OK})
		}
		return out
	}()...)
	current := a.warpEndpoint
	a.mu.Unlock()
	for _, r := range rank {
		if !r.OK || r.Name == current {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		ok := a.verifyEndpoint(ctx, r.Name, false)
		cancel()
		if ok {
			a.mu.Lock()
			a.warpEndpoint, a.warpDelay, a.warpProto = r.Name, r.Delay, protoOfName(r.Name)
			a.mu.Unlock()
			warp.SaveLastGood(a.dir, r.Name, r.Delay)
			go a.measureWarpExit()
			return true
		}
	}
	// 切回原端点
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	_ = a.kernel.Control().Select(ctx, kernel.GroupWarp, current)
	_ = a.kernel.Control().Select(ctx, kernel.GroupFront, current)
	_ = a.kernel.Control().Select(ctx, kernel.GroupExit, kernel.GroupWarp)
	cancel()
	return false
}
