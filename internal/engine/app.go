// Package engine 是 HomeLink 的连接编排与 HTTP 服务层：
// 双连接状态机、操作队列、竞速选端点/家宽、守护循环、接管模式、
// 自检修复、首次引导，以及守护面板与节点列表两套路由。
package engine

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"homelink/internal/androidengine"
	"homelink/internal/auth"
	"homelink/internal/diag"
	"homelink/internal/kernel"
	"homelink/internal/lanshare"
	"homelink/internal/model"
	"homelink/internal/nodes"
	"homelink/internal/platform"
	"homelink/internal/warp"
)

// App 是引擎单例：状态锁 mu 保护字段，操作锁 opMu 串行化开/关/切模式。
type App struct {
	dir     string
	log     *diag.LogRing
	nodes   *nodes.Store
	accts   *warp.AccountStore
	kernel  *kernel.Manager
	android *androidengine.Backend // 仅安卓模式非空
	server  *http.Server

	mu   sync.Mutex
	opMu sync.Mutex

	// 谷歌登录（auth.Manager 内部自带锁）
	authMgr       *auth.Manager
	authPending   *pendingOAuth // 进行中的 OAuth 登录（authMu 保护）
	authLastError string        // 最近一次谷歌登录失败原因（已脱敏，authMu 保护）
	authMu        sync.Mutex

	// 局域网代理共享
	lanShare  bool
	lanMu     sync.Mutex
	lanServer *lanshare.Server
	lanNote   string

	// 设置（持久化）
	takeoverMode string // sysproxy/tun/port
	routeMode    string // smart/global/direct
	subscription string
	localPort    int
	epSettings   warp.EndpointSettings
	guideDone    bool
	cfgLanShare  bool // 当前内核配置里的共享开关（判断要不要重建）

	// 连接①
	warpOn, warpStarting bool
	warpPhase            string
	warpPct              int
	warpEndpoint         string
	warpDelay            int
	warpExitIP           string
	warpError            string
	warpProto            string
	warpResults          []model.EndpointResult
	endpointRank         []model.EndpointResult
	manualEndpoint       string
	endpointInfo         string
	regStatus            string
	lastRetest           time.Time

	// 连接②
	homeOn, homeStarting bool
	homePhase            string
	homePct              int
	homeCC               string
	homeName             string
	homeIP               string
	homeExitIP           string
	homePinned           bool
	preferredHomeIP      string
	homeFallbackNote     string
	homeRank             []model.EndpointResult
	backups              []string
	failovers            int
	homeFailStreak       int
	warpFailStreak       int
	lastError            string
	startedAt            time.Time

	// 接管/DNS
	sysProxyOn       bool
	tunOn            bool
	modeNote         string
	portNote         string
	dnsState         string // bootstrap/ready/degraded
	dnsReload        bool   // 热重载单飞
	dnsReadyPending  bool   // 家宽连接中延后的 DNS ready 热重载
	selfCheckPending bool   // 家宽连接中延后的自检

	// 内核配置快照（热重载/快速重启复用）
	cfgAcct     *model.WarpAccount
	cfgEps      []model.Endpoint
	cfgAlt      []kernel.AltEntry
	cfgHome     []model.Node
	cfgHomeCC   string
	masqueNames []string
	altNames    []string
	homeNames   []string
	homeIPBy    map[string]string
	mixedPort   int
	ctrlPort    int
	dnsPort     int

	// 操作队列
	opActive bool
	opGen    uint64
	opCtx    context.Context
	opCancel context.CancelFunc
	pending  []connectOp
	exiting  bool

	// 刷新/自检
	epRefreshing, homeRefreshing bool
	epRefreshPhase               string
	epRefreshPct                 int
	epRefreshNote                string
	homeRefreshPhase             string
	homeRefreshNote              string
	selfCheck                    selfCheckState
	autoRepaired                 bool

	// 诊断
	probeDiag    []string
	lastProbeOK  bool
	lastProbeErr string
	lastProbeTgt string
	kernelExit   string
	frontCount   int
	altCache     []kernel.AltEntry
	altCacheAt   time.Time
	subCache     []kernel.AltEntry
	subCacheURL  string
	subCacheAt   time.Time
	localCache   []kernel.AltEntry
	localCacheAt time.Time
	preloadAt    time.Time
	preloadTryAt time.Time
	guardTick    int
	exitFn       func(int)

	// warpRestoreFn 测试接缝：非空时替代 restoreWarpExit 的真实恢复动作。
	warpRestoreFn func() bool

	// 安卓自动重连（guardLoop 用）：隧道泵出错后引擎自拆，但 warpOn
	// 仍为真，守护据此限次重连；连上并被守护确认存活后清零。
	androidRecoverTries int
	androidRecoverAt    time.Time
	// androidRecoverFn 测试接缝：非空时替代 startWarpAndroid。
	androidRecoverFn func(ctx context.Context) error
}

type selfCheckState struct {
	Running   bool   `json:"running"`
	Repairing bool   `json:"repairing"`
	Done      bool   `json:"done"`
	CnOK      bool   `json:"cnOK"`
	ForeignOK bool   `json:"foreignOK"`
	Note      string `json:"note"`
	At        string `json:"at"`
}

// DataDir 返回数据目录：HL_DATA_DIR 下 link/，否则用户缓存 HomeLink/link。
func DataDir() string {
	if v := strings.TrimSpace(os.Getenv("HL_DATA_DIR")); v != "" {
		return filepath.Join(v, "link")
	}
	cache, err := os.UserCacheDir()
	if err != nil || cache == "" {
		cache = os.TempDir()
	}
	return filepath.Join(cache, "HomeLink", "link")
}

func NewApp() *App {
	dir := DataDir()
	_ = os.MkdirAll(dir, 0o700)
	zeroLog, guideDone := diag.LoadPrivacy(dir)
	a := &App{
		dir:          dir,
		log:          diag.NewLogRing(dir, zeroLog),
		takeoverMode: "sysproxy",
		routeMode:    "smart",
		dnsState:     "bootstrap",
		guideDone:    guideDone,
		mixedPort:    model.DefaultMixedPort,
		ctrlPort:     model.DefaultCtrlPort,
		dnsPort:      model.DefaultDNSPort,
		exitFn:       os.Exit,
	}
	a.loadSettings()
	a.initAuth()
	// 注意：不在 NewApp 里清系统代理残留。二次双击时本进程只是唤起已有
	// 窗口就退出，若在这里清，会把正在运行实例接管的系统代理误关。
	// 清理改到确认单实例、真正起服务时（见 ClearStaleProxy，由入口调用）。
	cacheDir := dir
	if v := strings.TrimSpace(os.Getenv("HL_CACHE_DIR")); v != "" {
		cacheDir = v
	}
	a.nodes = nodes.NewStore(cacheDir)
	a.accts, _ = warp.OpenAccountStore(dir)
	a.kernel = kernel.NewManager(dir, a.log)
	if nodes.AndroidMode() {
		a.android = androidengine.New(dir, func(s string) { a.log.Logf("%s", s) })
	}
	if _, ok := a.accts.Current(); ok {
		a.regStatus = "已保存账户"
	} else {
		a.regStatus = "未注册：请先注册或导入 WARP 账户"
	}
	return a
}

// Nodes 暴露节点池给入口做启动预载。
func (a *App) Nodes() *nodes.Store { return a.nodes }

// ClearStaleProxy 清上次异常退出残留在自己端口上的系统代理。
// 必须在确认单实例、真正起服务之后调用（入口 runServe），
// 不能在 NewApp 里无条件执行，否则二次双击会误清活实例的接管。
// platform 侧还会再确认自己端口上没有活着的监听者才清。
func (a *App) ClearStaleProxy() {
	platform.ClearStaleOwnProxy(a.proxyAddr())
}

// Logf 写引擎事件日志。
func (a *App) Logf(format string, args ...any) { a.log.Logf(format, args...) }

func (a *App) readTextFile(name string) string {
	data, err := os.ReadFile(filepath.Join(a.dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (a *App) writeTextFile(name, content string) {
	if strings.TrimSpace(content) == "" {
		_ = os.Remove(filepath.Join(a.dir, name))
		return
	}
	tmp := filepath.Join(a.dir, name+".tmp")
	if os.WriteFile(tmp, []byte(content), 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(a.dir, name))
	}
}

func (a *App) loadSettings() {
	// 接管模式与显式标记迁移：旧残留 TUN 且无显式标记时重置为系统代理。
	mode := a.readTextFile("takeover.txt")
	explicit := a.readTextFile("takeover-explicit.txt") != ""
	switch mode {
	case "sysproxy", "tun", "port":
		a.takeoverMode = mode
	}
	if a.takeoverMode == "tun" && !explicit {
		a.takeoverMode = "sysproxy"
		a.writeTextFile("takeover.txt", "sysproxy")
		a.writeTextFile("takeover-explicit.txt", "1")
	}
	if r := a.readTextFile("route.txt"); r == "smart" || r == "global" || r == "direct" {
		a.routeMode = r
	}
	a.subscription = a.readTextFile("subscription.txt")
	a.lanShare = a.readTextFile("lanshare.txt") == "1"
	if p, err := strconv.Atoi(a.readTextFile("localport.txt")); err == nil && p > 0 && p < 65536 {
		a.localPort = p
	}
	a.epSettings = warp.LoadEndpointSettings(a.dir)
	if a.epSettings.IPPref == "" {
		a.epSettings.IPPref = "auto"
	}
	if a.epSettings.AccountType == "" {
		a.epSettings.AccountType = "warp"
	}
}

func (a *App) saveEndpointSettings() {
	_ = warp.SaveEndpointSettings(a.dir, a.epSettings)
}

// Serve 启动 HTTP 服务并阻塞；同时拉起心跳看守与守护循环。
func (a *App) Serve(addr string) error {
	mux := http.NewServeMux()
	a.routes(mux)
	a.server = &http.Server{Addr: addr, Handler: mux}
	go a.heartbeatWatcher()
	go a.guardLoop()
	go a.authLoop()
	go a.preloadHome()
	a.log.Logf("面板服务启动 http://%s/", addr)
	return a.server.ListenAndServe()
}

// Shutdown 全停：断双连接、拆接管、关服务与日志。
func (a *App) Shutdown() {
	a.forceStopAll()
	if a.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = a.server.Shutdown(ctx)
		cancel()
	}
	a.log.Close()
}

func (a *App) setWarpProgress(gen uint64, pct int, phase string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != 0 && gen != a.opGen {
		return
	}
	a.warpPct, a.warpPhase = pct, phase
}

func (a *App) setHomeProgress(gen uint64, pct int, phase string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != 0 && gen != a.opGen {
		return
	}
	a.homePct, a.homePhase = pct, phase
}

func (a *App) addProbeDiag(line string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.probeDiag = append(a.probeDiag, line)
	if len(a.probeDiag) > 60 {
		a.probeDiag = a.probeDiag[len(a.probeDiag)-60:]
	}
}

func (a *App) connectedLocked() bool {
	return a.warpOn || a.homeOn || a.warpStarting || a.homeStarting
}

func keyTail(priv string) string {
	s := strings.TrimRight(priv, "=")
	if len(s) > 4 {
		s = s[len(s)-4:]
	}
	return "••••" + s
}

func stripPrefix(ip string) string {
	if i := strings.Index(ip, "/"); i >= 0 {
		return ip[:i]
	}
	return ip
}

func protoOfName(name string) string {
	if strings.Contains(name, "·H2 ") {
		return "h2"
	}
	return "h3"
}

func isV6Name(name string) bool {
	return strings.Contains(name, "[") || strings.Contains(name, "IPv6")
}
