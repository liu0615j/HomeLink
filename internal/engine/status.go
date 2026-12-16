package engine

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"homelink/internal/diag"
	"homelink/internal/model"
	"homelink/internal/platform"
)

var homeCountryOrder = []string{"JP", "US", "KR", "GB", "DE"}

var countryLabels = map[string]string{
	"JP": "日本", "US": "美国", "KR": "韩国", "GB": "英国", "DE": "德国",
	"FR": "法国", "CA": "加拿大", "AU": "澳大利亚", "NL": "荷兰", "SG": "新加坡",
	"TW": "台湾", "HK": "香港", "IN": "印度", "BR": "巴西", "ES": "西班牙",
	"IT": "意大利", "SE": "瑞典", "CH": "瑞士", "PL": "波兰", "TR": "土耳其",
	"VN": "越南", "TH": "泰国", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
}

func countryLabel(cc string) string {
	if label, ok := countryLabels[cc]; ok {
		return label
	}
	return cc
}

// homePreloadData 组装各国节点数与推荐（固定顺序在前，其余按节点数降序）。
func (a *App) homePreloadData() map[string]any {
	if a.activationError() != nil {
		// 未激活不下发家宽节点列表（与 hunter 下载门禁一致）
		return map[string]any{"loading": false, "updatedAt": "", "countries": []map[string]any{}}
	}
	countries := a.nodes.HomeCountries()
	byCC := map[string]int{}
	for i, hc := range countries {
		byCC[hc.CC] = i
	}
	var ordered []int
	used := map[string]bool{}
	for _, cc := range homeCountryOrder {
		if i, ok := byCC[cc]; ok {
			ordered = append(ordered, i)
			used[cc] = true
		}
	}
	var rest []int
	for i, hc := range countries {
		if !used[hc.CC] {
			rest = append(rest, i)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return countries[rest[i]].Count > countries[rest[j]].Count })
	ordered = append(ordered, rest...)

	list := []map[string]any{}
	for _, i := range ordered {
		hc := countries[i]
		label := hc.Label
		if label == "" {
			label = countryLabel(hc.CC)
		}
		nodesList := []map[string]any{}
		recommended := ""
		for j, n := range hc.Nodes {
			nodesList = append(nodesList, map[string]any{
				"ip": n.IP, "operator": n.Operator, "ping": n.Ping, "recommended": j == 0,
			})
			if j == 0 {
				recommended = fmt.Sprintf("推荐 %s %s（%s，约 %dms）", label, n.IP, n.Operator, n.Ping)
			}
		}
		list = append(list, map[string]any{
			"cc": hc.CC, "label": label, "count": hc.Count,
			"recommended": recommended, "nodes": nodesList,
		})
	}
	a.mu.Lock()
	loading := a.homeRefreshing
	updated := ""
	if !a.preloadAt.IsZero() {
		updated = a.preloadAt.Format("15:04:05")
	}
	a.mu.Unlock()
	if len(list) == 0 {
		loading = true
		go a.preloadHome()
	}
	return map[string]any{"loading": loading, "updatedAt": updated, "countries": list}
}

// firstGuide 五步引导进度按状态推导。
func (a *App) firstGuide() map[string]any {
	a.mu.Lock()
	warpOn, homeOn := a.warpOn, a.homeOn
	scDone, scOK := a.selfCheck.Done, a.selfCheck.CnOK && a.selfCheck.ForeignOK
	guideDone := a.guideDone
	a.mu.Unlock()
	hasAcct := len(a.accts.List()) > 0
	step := 1
	switch {
	case homeOn:
		step = 5
		if !guideDone {
			a.mu.Lock()
			a.guideDone = true
			zeroLog := a.log.ZeroLog()
			a.mu.Unlock()
			a.savePrivacy(zeroLog, true)
		}
	case scDone && scOK:
		step = 4
	case warpOn:
		step = 3
	case hasAcct:
		step = 2
	}
	done := guideDone || step == 5
	return map[string]any{
		"step": step, "total": 5, "done": done, "show": !done,
		"steps": []string{
			"注册或导入 WARP 账户",
			"连接 WARP 验证隧道",
			"自检国内与国外连通",
			"开启家宽查看住宅出口",
			"完成",
		},
	}
}

func (a *App) savePrivacy(zeroLog, guideDone bool) {
	// 经 diag 持久化
	_ = diag.SavePrivacy(a.dir, zeroLog, guideDone)
}

// statusData 组装 status JSON 全字段（notes-core §17）。
func (a *App) statusData() map[string]any {
	verified := a.sysProxyVerified()
	kernelRunning := a.kernel.Running()
	a.mu.Lock()
	s := map[string]any{}
	// ①
	s["warpOn"] = a.warpOn
	s["warpStarting"] = a.warpStarting
	s["warpPhase"] = a.warpPhase
	s["warpPct"] = a.warpPct
	s["portNote"] = a.portNote
	s["warpFront"] = a.warpEndpoint
	s["warpDelay"] = a.warpDelay
	s["warpExitIP"] = a.warpExitIP
	s["warpError"] = a.warpError
	s["warpResults"] = orEmpty(a.warpResults)
	s["ipPref"] = a.epSettings.IPPref
	s["endpointRank"] = orEmpty(a.endpointRank)
	s["manualEndpoint"] = a.manualEndpoint
	s["endpointInfo"] = a.endpointInfo
	s["endpointSetting"] = map[string]any{
		"accountType": a.epSettings.AccountType,
		"customSubs":  strings.Join(a.epSettings.Subs, "\n"),
		"manual":      a.epSettings.Manual,
		"useV6":       a.epSettings.UseV6,
	}
	// ②
	s["homeOn"] = a.homeOn
	s["homeStarting"] = a.homeStarting
	s["homePhase"] = a.homePhase
	s["homePct"] = a.homePct
	s["canHome"] = a.warpOn || a.subscription != "" || a.localPort > 0 || len(a.altCache) > 0
	s["homeRank"] = orEmpty(a.homeRank)
	s["homeFallbackNote"] = a.homeFallbackNote
	s["preferredHomeIP"] = a.preferredHomeIP
	s["currentHome"] = a.homeName
	s["currentIP"] = a.homeIP
	s["nodeIP"] = a.homeIP
	s["exitIP"] = a.homeExitIP
	s["country"] = a.homeCC
	s["backups"] = orEmptyStr(a.backups)
	s["backupCount"] = len(a.backups)
	s["failovers"] = a.failovers
	// 兼容旧面板
	s["running"] = a.warpOn || a.homeOn
	s["starting"] = a.warpStarting || a.homeStarting
	s["pinned"] = a.homePinned
	s["frontSource"] = "masque"
	s["frontSourceLabel"] = "WARP MASQUE 前置"
	s["frontCount"] = a.frontCount
	s["phase"] = a.homePhase
	if s["phase"] == "" {
		s["phase"] = a.warpPhase
	}
	if !a.startedAt.IsZero() {
		s["startedAt"] = a.startedAt.Format("15:04:05")
	} else {
		s["startedAt"] = ""
	}
	// 账户/首次
	s["masqueReg"] = a.regStatus
	s["frontResults"] = orEmpty(a.warpResults)
	// 接管/平台
	s["sysProxyOn"] = a.sysProxyOn
	s["sysProxyVerified"] = verified
	s["kernelRunning"] = kernelRunning
	s["tunOn"] = a.tunOn
	s["takeoverMode"] = a.takeoverMode
	s["modeNote"] = a.modeNote
	s["proxyAddr"] = a.proxyAddrLocked()
	s["exiting"] = a.exiting
	// 分流/自检/隐私
	s["routeMode"] = a.routeMode
	s["selfCheck"] = a.selfCheck
	s["zeroLog"] = a.log.ZeroLog()
	s["privacyNote"] = "零日志开启时日志只留内存、不写文件；激活码只在本机验证、不上传，软件只会向 GitHub 拉取公开的停用名单（不发送激活码和个人信息），账户密钥只存本机。但流量经过的 WARP 与家宽运营方能看到连接记录，这不是绝对匿名。"
	// 刷新
	s["epRefreshing"] = a.epRefreshing
	s["epRefreshPhase"] = a.epRefreshPhase
	s["epRefreshPct"] = a.epRefreshPct
	s["epRefreshNote"] = a.epRefreshNote
	s["homeRefreshing"] = a.homeRefreshing
	s["homeRefreshPhase"] = a.homeRefreshPhase
	s["homeRefreshNote"] = a.homeRefreshNote
	// 诊断/杂项
	s["version"] = model.Version
	s["lastProbeOK"] = a.lastProbeOK
	s["lastProbeError"] = a.lastProbeErr
	s["lastProbeTarget"] = a.lastProbeTgt
	s["probeDiag"] = orEmptyStr(a.probeDiag)
	s["warpProto"] = a.warpProto
	s["lastError"] = a.lastError
	s["hasSubscription"] = a.subscription != ""
	s["localPort"] = a.localPort
	s["mixedPort"] = a.mixedPort
	s["ctrlPort"] = a.ctrlPort
	s["dnsPort"] = a.dnsPort
	warpOn, homeOn := a.warpOn, a.homeOn
	a.mu.Unlock()

	// 注册激活状态（面板据此先弹激活界面）
	activated, actName, actReason := a.activationStatus()
	s["activation"] = map[string]any{
		"activated": activated, "name": actName, "reason": actReason,
	}

	// 账户列表（只露密钥尾号）
	accounts := a.accts.List()
	current, hasCurrent := a.accts.Current()
	acctList := []map[string]any{}
	for _, e := range accounts {
		acctList = append(acctList, map[string]any{
			"id": e.ID, "name": e.Name,
			"createdAt": e.CreatedAt.Format("2006-01-02 15:04"),
			"current":   hasCurrent && e.ID == current.ID,
			"keyTail":   keyTail(e.Account.PrivateKey),
			"v4":        stripPrefix(e.Account.V4),
		})
	}
	s["warpAccounts"] = acctList
	s["firstRun"] = len(accounts) == 0
	if hasCurrent {
		s["warpV4"] = stripPrefix(current.Account.V4)
		s["warpV6"] = stripPrefix(current.Account.V6)
	} else {
		s["warpV4"] = ""
		s["warpV6"] = ""
	}

	// 建议国家
	suggest := a.suggestCountry("")
	s["homeSuggestCC"] = suggest
	s["homeSuggestLabel"] = countryLabel(suggest)
	s["homePreload"] = a.homePreloadData()
	s["firstGuide"] = a.firstGuide()
	s["modeStatus"] = a.modeStatusText()
	s["isAdmin"] = platform.IsAdmin()
	s["kernelLog"] = a.log.Tail(8)

	// 平台/安卓
	if a.android != nil {
		s["platform"] = "android"
		s["usqueEngine"] = true
		s["vpnWant"] = a.android.VpnWant()
		s["vpnOn"] = a.android.Active()
		s["vpnVerified"] = warpOn && a.android.WarpExitIP() != ""
		if warpOn {
			s["vpnPhase"] = "全机接管开启"
		} else {
			s["vpnPhase"] = ""
		}
		up, down := a.android.Traffic()
		s["trafficUp"], s["trafficDown"] = up, down
	} else {
		s["platform"] = runtime.GOOS
		s["usqueEngine"] = false
		s["vpnWant"] = false
		s["vpnOn"] = false
		s["vpnVerified"] = false
		s["vpnPhase"] = ""
		var up, down int64
		if (warpOn || homeOn) && a.kernel.Running() {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			up, down, _ = a.kernel.Control().Traffic(ctx)
			cancel()
		}
		s["trafficUp"], s["trafficDown"] = up, down
	}
	return s
}

func orEmpty(rows []model.EndpointResult) []model.EndpointResult {
	if rows == nil {
		return []model.EndpointResult{}
	}
	return rows
}

func orEmptyStr(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}
