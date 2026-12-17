package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"runtime"
	"time"

	"homelink/internal/auth"
	"homelink/internal/nodes"
)

// 谷歌登录门禁：只有发布者同意的谷歌邮箱能连接。登录走系统浏览器
// OAuth + PKCE（Windows 本机 loopback 回跳，安卓自定义 scheme 回跳），
// 后台判定 pending/approved/disabled/subscription_expired，approved
// 凭 7 天 Ed25519 断言离线放行；周期复查发现停用/到期立即断开。

const (
	authCheckPeriod  = 2 * time.Minute
	authCheckTimeout = 20 * time.Second
	// 回跳有效期给足 15 分钟：用户可能要在系统浏览器里输密码、
	// 做两步验证，5 分钟很容易超时导致回跳端口已关。
	oauthPendingTTL = 15 * time.Minute
	// 安卓回跳用 reversed client ID scheme（与 iosbridge 一致）：
	// Android 类型客户端 + 自定义 scheme 被 Google 400 拒绝，
	// 安卓改走 iOS 类型客户端，见 auth.DefaultConfig。
	androidRedirect = "com.googleusercontent.apps.386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si:/oauth2redirect"
)

type pendingOAuth struct {
	state       string
	nonce       string
	verifier    string
	redirectURI string
	expiresAt   time.Time
	server      *http.Server // Windows loopback 回跳服务器，安卓为 nil
}

func authPlatform() string {
	if nodes.AndroidMode() {
		return auth.PlatformAndroid
	}
	if runtime.GOOS == "darwin" {
		return auth.PlatformIOS
	}
	return auth.PlatformWindows
}

func (a *App) initAuth() {
	a.authMgr = auth.NewManager(a.dir, auth.DefaultConfig(authPlatform()))
	_ = a.authMgr.Load()
}

func (a *App) authState() auth.State {
	if a.authMgr == nil {
		return auth.State{Status: auth.StatusLoggedOut, Reason: "还没登录谷歌账号，请先登录"}
	}
	st := a.authMgr.State()
	// 最近一次登录失败原因只在未登录时顶替通用提示，让面板弹窗能
	// 显示真实原因；pending/disabled/到期等正常状态的 reason 不动。
	if !st.LoggedIn && st.Status == auth.StatusLoggedOut {
		a.authMu.Lock()
		lastErr := a.authLastError
		a.authMu.Unlock()
		if lastErr != "" {
			st.Reason = "上次谷歌登录没完成：" + lastErr
		}
	}
	return st
}

// recordAuthLoginError 记录最近一次登录失败原因并写日志。
// err 必须已脱敏（auth 包的错误只含中文说明与谷歌错误码），
// 绝不把 code/state/token/secret 拼进这里。
func (a *App) recordAuthLoginError(err error) {
	if err == nil {
		return
	}
	a.authMu.Lock()
	a.authLastError = err.Error()
	a.authMu.Unlock()
	if a.log != nil {
		a.log.Logf("谷歌登录失败：%s", err.Error())
	}
}

func (a *App) clearAuthLoginError() {
	a.authMu.Lock()
	a.authLastError = ""
	a.authMu.Unlock()
}

// authError 未登录/待同意/被停用/到期时返回中文原因，已同意返回 nil。
func (a *App) authError() error {
	if a.authMgr == nil {
		return errors.New("还没登录谷歌账号，请先登录")
	}
	return a.authMgr.Allowed()
}

func (a *App) authPhase() string {
	switch a.authState().Status {
	case auth.StatusPending:
		return "等待同意"
	case auth.StatusDisabled:
		return "账号已停用"
	case auth.StatusSubscriptionExpired:
		return "订阅已到期"
	case auth.StatusUnconfigured:
		return "登录未配置"
	default:
		return "未登录"
	}
}

// requireAuth HTTP 门禁：未放行时写 403 + 中文原因并返回 false。
func (a *App) requireAuth(w http.ResponseWriter) bool {
	if err := a.authError(); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return false
	}
	return true
}

// beginAuthLogin 发起谷歌登录，返回授权 URL。Windows 同时在本机
// 127.0.0.1 随机端口起回跳服务器并由调用方打开系统浏览器；
// 安卓返回 URL 给面板经 Java 桥打开系统浏览器，回跳走自定义 scheme。
func (a *App) beginAuthLogin() (string, error) {
	if a.authMgr == nil {
		return "", errors.New("登录服务未就绪")
	}
	if err := a.authMgr.LoginError(); err != nil {
		return "", err
	}
	verifier, _, err := auth.NewPKCE()
	if err != nil {
		return "", errors.New("生成登录参数失败，请重试")
	}
	state, err := auth.NewOAuthState()
	if err != nil {
		return "", errors.New("生成登录参数失败，请重试")
	}
	nonce, err := auth.NewOAuthState()
	if err != nil {
		return "", errors.New("生成登录参数失败，请重试")
	}
	p := &pendingOAuth{
		state: state, nonce: nonce, verifier: verifier,
		expiresAt: time.Now().Add(oauthPendingTTL),
	}
	if a.android != nil {
		p.redirectURI = androidRedirect
	} else {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", errors.New("本机登录回跳端口打开失败，请重试")
		}
		p.redirectURI = fmt.Sprintf("http://%s/oauth2callback", ln.Addr().String())
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth2callback", a.oauthCallbackHandler)
		p.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = p.server.Serve(ln) }()
	}
	url, err := a.authMgr.AuthorizationURL(p.redirectURI, state, nonce, verifier)
	if err != nil {
		if p.server != nil {
			_ = p.server.Close()
		}
		return "", err
	}
	a.authMu.Lock()
	old := a.authPending
	a.authPending = p
	a.authLastError = "" // 新一轮登录开始，清掉上次失败提示
	a.authMu.Unlock()
	if old != nil && old.server != nil {
		_ = old.server.Close()
	}
	// 过期自动清理回跳服务器，不长期占端口。
	go func() {
		time.Sleep(oauthPendingTTL)
		a.authMu.Lock()
		if a.authPending == p {
			a.authPending = nil
		}
		a.authMu.Unlock()
		if p.server != nil {
			_ = p.server.Close()
		}
	}()
	return url, nil
}

// takePendingOAuth 取出并清掉进行中的登录。过期时也把 p 返回，
// 由调用方决定何时关回跳服务器：Windows handler 必须先把响应
// 页面写完再关，否则 Close 会掐掉活跃连接，浏览器只剩错误页，
// 真实失败原因被掩盖（刷新后就是“拒绝连接”）。
// state 不匹配时 pending 仍有效（等真正的回跳），返回 nil。
func (a *App) takePendingOAuth(state string) (*pendingOAuth, error) {
	a.authMu.Lock()
	p := a.authPending
	if p == nil {
		a.authMu.Unlock()
		return nil, errors.New("登录已过期，请重新点谷歌登录")
	}
	if time.Now().After(p.expiresAt) {
		a.authPending = nil
		a.authMu.Unlock()
		return p, errors.New("登录已过期，请重新点谷歌登录")
	}
	if state == "" || state != p.state {
		a.authMu.Unlock()
		return nil, errors.New("登录回跳校验失败，请重新点谷歌登录")
	}
	a.authPending = nil
	a.authMu.Unlock()
	return p, nil
}

// completeAuthLogin 用授权码换 token 并交后台判定。code 不进日志。
// 本入口在返回前关掉回跳服务器，适合安卓 callback 路由这类
// 不在回跳服务器上写响应的调用方；Windows handler 用
// completeAuthLoginDeferred，自己在写完页面后再关。
func (a *App) completeAuthLogin(ctx context.Context, code, state, oauthErr string) (auth.State, error) {
	st, server, err := a.completeAuthLoginDeferred(ctx, code, state, oauthErr)
	if server != nil {
		_ = server.Close()
	}
	return st, err
}

// completeAuthLoginDeferred 同 completeAuthLogin，但不关回跳
// 服务器，而是把它返回给调用方在响应写完后关闭（安卓为 nil）。
func (a *App) completeAuthLoginDeferred(ctx context.Context, code, state, oauthErr string) (auth.State, *http.Server, error) {
	p, err := a.takePendingOAuth(state)
	var server *http.Server
	if p != nil {
		server = p.server
	}
	if err != nil {
		a.recordAuthLoginError(err)
		return a.authState(), server, err
	}
	if oauthErr != "" || code == "" {
		err := errors.New("谷歌登录没有完成，请重新点谷歌登录")
		a.recordAuthLoginError(err)
		return a.authState(), server, err
	}
	st, err := a.authMgr.LoginWithCode(ctx, code, p.redirectURI, p.verifier, p.nonce)
	if err != nil {
		a.recordAuthLoginError(err)
		// LoginWithCode 失败时返回的 st 可能不含失败原因，
		// 用 authState() 叠加最近失败原因后给面板/页面显示。
		if !st.LoggedIn {
			st = a.authState()
		}
		return st, server, err
	}
	a.clearAuthLoginError()
	if a.log != nil {
		a.log.Logf("谷歌登录完成：%s（状态 %s）", st.Email, st.Status)
	}
	a.enforceAuth()
	return st, server, nil
}

func (a *App) oauthCallbackHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st, server, err := a.completeAuthLoginDeferred(ctx, q.Get("code"), q.Get("state"), q.Get("error"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	title, body := "登录完成", "可以关掉这个页面，回到家链了。"
	if err != nil {
		title, body = "登录没完成", err.Error()
	} else if st.Status == auth.StatusPending {
		title, body = "已提交", "账号等待发布者同意，同意后回到家链就能连接。可以关掉这个页面。"
	} else if !st.Allowed && st.Reason != "" {
		title, body = "暂时不能连接", st.Reason
	}
	fmt.Fprintf(w, "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"+
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"+
		"<title>%s</title></head><body style=\"font-family:sans-serif;background:#fff;color:#111;"+
		"max-width:420px;margin:12vh auto;padding:24px\"><h1>%s</h1><p>%s</p></body></html>",
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(body))
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// 响应已写完，再异步优雅关闭回跳服务器；不能在写响应前 Close，
	// 那会掐掉当前连接，浏览器只会显示无法访问此页面。
	if server != nil {
		go func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			_ = server.Shutdown(shutdownCtx)
			_ = server.Close()
		}()
	}
}

// checkAuthNow 立即向后台复查一次；被停用/到期则断开。
func (a *App) checkAuthNow(ctx context.Context) auth.State {
	if a.authMgr == nil {
		return a.authState()
	}
	st, _ := a.authMgr.Check(ctx)
	a.enforceAuth()
	return st
}

// enforceAuth 若当前不放行但连接开着或正在连，立即全断并恢复原网络。
func (a *App) enforceAuth() {
	err := a.authError()
	if err == nil {
		return
	}
	a.mu.Lock()
	connected := a.connectedLocked()
	a.mu.Unlock()
	a.stopLanShareServer()
	if !connected {
		return
	}
	a.log.Logf("登录状态失效（%s），断开现有连接", err.Error())
	a.forceStopAll()
	a.mu.Lock()
	a.warpError = err.Error()
	a.warpPhase = "已断开"
	a.lastError = err.Error()
	a.homePhase = "已断开"
	a.mu.Unlock()
}

// authLoop 周期复查后台状态（Windows 与安卓都跑）：
// 启动先查一次，之后每 2 分钟一次；后台不可达时凭断言宽限，
// 明确停用/到期/断言过期则断开。
func (a *App) authLoop() {
	check := func() {
		if !a.authState().LoggedIn {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), authCheckTimeout)
		a.checkAuthNow(ctx)
		cancel()
	}
	check()
	ticker := time.NewTicker(authCheckPeriod)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		exiting := a.exiting
		a.mu.Unlock()
		if exiting {
			return
		}
		check()
		// 断言在两次复查之间过期也要及时断。
		a.enforceAuth()
	}
}

// logoutAuth 退出谷歌登录：先断连接，再清本机会话。
func (a *App) logoutAuth() error {
	a.forceStopAll()
	a.authMu.Lock()
	p := a.authPending
	a.authPending = nil
	a.authLastError = ""
	a.authMu.Unlock()
	if p != nil && p.server != nil {
		_ = p.server.Close()
	}
	if a.authMgr == nil {
		return nil
	}
	return a.authMgr.Logout()
}

// clearAuthState 重置/卸载后清内存登录状态（文件已被 ResetData 删除）。
func (a *App) clearAuthState() {
	a.authMu.Lock()
	p := a.authPending
	a.authPending = nil
	a.authLastError = ""
	a.authMu.Unlock()
	if p != nil && p.server != nil {
		_ = p.server.Close()
	}
	a.stopLanShareServer()
	a.mu.Lock()
	a.lanShare = false
	a.cfgLanShare = false
	a.mu.Unlock()
	a.initAuth() // 数据目录已清空，重新加载为未登录
}
