package iosbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"homelink/internal/androidengine"
	"homelink/internal/warp"
)

// 连接编排（扩展进程内运行）：连接① WARP MASQUE，连接②家宽链式，
// 与安卓 startWarpAndroid/startHomeAndroid 同一顺序与门禁。

func (c *core) dataDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dir
}

func (c *core) requireConfigured() error {
	if c.dataDir() == "" {
		return errors.New("核心未配置：请先调用 Configure")
	}
	return nil
}

// HasAccount 是否已有 WARP 账户。
func HasAccount() bool {
	g.mu.Lock()
	accts := g.accts
	g.mu.Unlock()
	if accts == nil {
		return false
	}
	_, ok := accts.Current()
	return ok
}

// AccountV4 当前账户的隧道 IPv4 地址（扩展设隧道地址用），无账户返回空串。
func AccountV4() string {
	g.mu.Lock()
	accts := g.accts
	g.mu.Unlock()
	if accts == nil {
		return ""
	}
	entry, ok := accts.Current()
	if !ok {
		return ""
	}
	return stripPrefix(entry.Account.V4)
}

func stripPrefix(s string) string {
	if i := strings.Index(s, "/"); i >= 0 {
		return s[:i]
	}
	return s
}

// RegisterAccount 注册一个 WARP 账户并设为当前（阻塞，Swift 侧放后台队列）。
// 这是给本机生成 WARP 密钥，不是注册发布者的账号；免费、不用邮箱。
// 返回空串 = 成功。未登录也可以注册（与 Windows/安卓一致），
// 但注册后不自动连接，连接仍需谷歌登录并被同意。
func RegisterAccount() string {
	if err := g.requireConfigured(); err != nil {
		return err.Error()
	}
	g.mu.Lock()
	accts := g.accts
	g.mu.Unlock()
	if accts == nil {
		return "账户存储未就绪"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	acct, err := warp.Register(ctx, "")
	if err != nil {
		return "注册 WARP 账户失败：" + err.Error()
	}
	if _, err := accts.Add("", acct, true); err != nil {
		return "保存 WARP 账户失败：" + err.Error()
	}
	g.logf("WARP 账户已注册")
	return ""
}

// StartConnection 启动连接（阻塞到连通或失败，最长约 90 秒，
// Swift 侧必须放后台队列调用）。homeCC 为空只连 WARP；
// 非空（如 "JP"）在 WARP 通后再链家宽，家宽失败只摘家宽、
// WARP 保持连通并返回家宽错误原因。
// 返回空串 = 全部连通。未登录/待同意/被停用/到期直接拒绝（引擎层门禁）。
func StartConnection(homeCC string) string {
	if err := g.requireConfigured(); err != nil {
		return err.Error()
	}
	if err := g.authError(); err != nil {
		phase := g.authPhase()
		g.mu.Lock()
		g.lastError = err.Error()
		g.phase = phase
		g.mu.Unlock()
		return err.Error()
	}
	homeCC = strings.ToUpper(strings.TrimSpace(homeCC))

	g.mu.Lock()
	if g.starting {
		g.mu.Unlock()
		return "正在连接中，请稍等"
	}
	if g.warpOn && (homeCC == "" || g.homeOn) {
		g.mu.Unlock()
		return ""
	}
	alreadyWarp := g.warpOn
	g.starting = true
	g.generation++
	gen := g.generation
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	g.cancel = cancel
	g.lastError = ""
	g.mu.Unlock()
	defer func() {
		cancel()
		g.mu.Lock()
		if gen == g.generation {
			g.starting = false
			g.cancel = nil
		}
		g.mu.Unlock()
	}()

	if !alreadyWarp {
		if err := g.startWarp(ctx, gen); err != nil {
			g.failStart(gen, err)
			return err.Error()
		}
	}
	if homeCC == "" {
		return ""
	}
	if err := g.startHome(ctx, gen, homeCC); err != nil {
		// 家宽失败不连累已通的 WARP（与安卓一致）。
		g.mu.Lock()
		if gen == g.generation {
			g.lastError = err.Error()
			g.phase = "家宽连接失败，WARP 保持连接"
		}
		g.mu.Unlock()
		return err.Error()
	}
	return ""
}

func (c *core) failStart(gen uint64, err error) {
	c.mu.Lock()
	if gen == c.generation {
		c.lastError = err.Error()
		c.phase = "连接失败"
		c.pct = 0
	}
	backend := c.backend
	c.backend = nil
	c.device = nil
	c.warpOn, c.homeOn = false, false
	c.mu.Unlock()
	if backend != nil {
		backend.StopWarp()
	}
}

func (c *core) startWarp(ctx context.Context, gen uint64) error {
	c.mu.Lock()
	accts, dir := c.accts, c.dir
	c.mu.Unlock()
	if accts == nil {
		return errors.New("账户存储未就绪")
	}
	entry, ok := accts.Current()
	if !ok {
		return errors.New("还没有 WARP 账户：请先注册或导入")
	}
	c.setProgress(15, "拉取端点池…")
	settings := warp.LoadEndpointSettings(dir)
	pool := warp.FetchPool(ctx, dir, settings, false)
	if len(pool.Endpoints) == 0 {
		return errors.New("端点池为空，请检查网络后重试")
	}

	// 每次连接新建包设备与后端：旧设备在断开时已关闭，不能复用。
	device := androidengine.NewMemoryPacketDevice(0)
	device.OnPacket = func(pkt []byte) {
		c.mu.Lock()
		h := c.packetHandler
		c.mu.Unlock()
		if h != nil {
			h.OnPacket(pkt)
		}
	}
	backend := androidengine.NewWithPacketDevice(dir, func(s string) { c.logf("%s", s) }, device)
	c.mu.Lock()
	c.backend, c.device = backend, device
	c.mu.Unlock()

	lastGood, _ := warp.LoadLastGood(dir)
	name, delay, _, err := backend.StartWarp(ctx, entry.Account, pool.Endpoints, "", lastGood,
		func(pct int, phase string) { c.setProgress(pct, phase) })
	if err != nil {
		return err
	}
	if aerr := c.authError(); aerr != nil {
		c.enforceAuth() // 连接途中被停用：拆隧道
		return aerr
	}
	c.mu.Lock()
	if gen == c.generation {
		c.warpOn = true
		c.endpoint = name
		c.delayMs = delay
		c.phase = "WARP 已连通"
		c.pct = 100
	}
	c.mu.Unlock()
	warp.SaveLastGood(dir, name, delay)
	c.syncLanShareServer()
	return nil
}

func (c *core) startHome(ctx context.Context, gen uint64, cc string) error {
	c.mu.Lock()
	backend, store := c.backend, c.nodeStore
	warpOn := c.warpOn
	c.mu.Unlock()
	if !warpOn || backend == nil {
		return errors.New("请先开启连接①，再开启家宽链式")
	}
	if store == nil {
		return errors.New("节点池未就绪")
	}
	try := func(country string) error {
		cands := store.HomeCandidates(country, 8, "")
		if len(cands) == 0 {
			// 节点池可能还没拉过：刷新一次再试。
			c.setProgress(40, "刷新家宽节点…")
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			_ = store.Refresh(rctx)
			cancel()
			cands = store.HomeCandidates(country, 8, "")
		}
		if len(cands) == 0 {
			return fmt.Errorf("%s 暂无可用家宽节点，请刷新节点后重试", country)
		}
		node, _, err := backend.StartHome(ctx, country, cands, false,
			func(pct int, phase string) { c.setProgress(pct, phase) })
		if err != nil {
			return err
		}
		if aerr := c.authError(); aerr != nil {
			c.enforceAuth()
			return aerr
		}
		c.mu.Lock()
		if gen == c.generation {
			c.homeOn = true
			c.homeCC = country
			c.homeName = fmt.Sprintf("%s家宽 %s", country, node.IP)
			c.phase = "家宽已连通"
			c.pct = 100
		}
		c.mu.Unlock()
		return nil
	}
	err := try(cc)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		backend.StopHome()
		return err
	}
	// 兜底换国家（与安卓一致的顺序）。
	for _, fb := range []string{"JP", "US", "KR", "GB", "DE"} {
		if fb == cc || len(store.HomeCandidates(fb, 1, "")) == 0 {
			continue
		}
		c.setProgress(40, fmt.Sprintf("%s 家宽全拨不通，已自动换到 %s…", cc, fb))
		if err := try(fb); err != nil {
			backend.StopHome()
			return err
		}
		return nil
	}
	backend.StopHome() // 只摘家宽链，回纯 WARP
	return err
}

// StopConnection 断开全部连接（家宽 + WARP），任意状态可调、幂等。
func StopConnection() {
	g.stopLanShareServer()
	g.mu.Lock()
	g.generation++ // 作废正在进行的连接流程
	cancel := g.cancel
	backend := g.backend
	g.backend, g.device = nil, nil
	g.warpOn, g.homeOn, g.starting = false, false, false
	g.pct = 0
	g.phase = ""
	g.endpoint, g.homeName, g.homeCC = "", "", ""
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if backend != nil {
		backend.StopHome()
		backend.StopWarp() // 连带关闭包设备，唤醒包泵
	}
}

// StopHome 只摘家宽链，回纯 WARP。
func StopHome() {
	g.mu.Lock()
	backend := g.backend
	g.homeOn = false
	g.homeName, g.homeCC = "", ""
	if g.warpOn {
		g.phase = "WARP 已连通"
	}
	g.mu.Unlock()
	if backend != nil {
		backend.StopHome()
	}
}

// InjectPacket 把系统来的一个 IP 包喂给引擎
// （Swift 侧 packetFlow.readPackets 回调里逐包调用）。
// 未连接/队列满返回 false。
func InjectPacket(pkt []byte) bool {
	g.mu.Lock()
	device := g.device
	g.mu.Unlock()
	if device == nil {
		return false
	}
	return device.InjectPacket(pkt)
}

// StatusJSON 返回连接状态 JSON（字段与面板 status 的子集对齐）。
func StatusJSON() string {
	g.mu.Lock()
	backend := g.backend
	s := map[string]any{
		"version":    Version(),
		"starting":   g.starting,
		"warpOn":     g.warpOn,
		"homeOn":     g.homeOn,
		"phase":      g.phase,
		"pct":        g.pct,
		"endpoint":   g.endpoint,
		"delayMs":    g.delayMs,
		"homeName":   g.homeName,
		"homeCC":     g.homeCC,
		"lastError":  g.lastError,
		"hasAccount": false,
		"warpV4":     "",
	}
	accts := g.accts
	g.mu.Unlock()
	if accts != nil {
		if entry, ok := accts.Current(); ok {
			s["hasAccount"] = true
			s["warpV4"] = stripPrefix(entry.Account.V4)
		}
	}
	if backend != nil {
		up, down := backend.Traffic()
		s["trafficUp"], s["trafficDown"] = up, down
		s["warpExitIP"] = backend.WarpExitIP()
		s["homeExitIP"] = backend.HomeExitIP()
		s["vpnOn"] = backend.Active()
	} else {
		s["trafficUp"], s["trafficDown"] = int64(0), int64(0)
		s["warpExitIP"], s["homeExitIP"] = "", ""
		s["vpnOn"] = false
	}
	s["auth"] = g.authState()
	s["lanShare"] = g.lanShareStatus()
	data, _ := json.Marshal(s)
	return string(data)
}
