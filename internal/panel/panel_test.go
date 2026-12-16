package panel

import (
	"strings"
	"testing"
)

// 回归：首页开关 WARP 已通就变绿（不能被家宽连接中压住），
// 测速结果对象不能直接 esc 渲染成 [object Object]。
func TestPanelHomeSwitchAndResultRendering(t *testing.T) {
	html := PanelHTML()
	if strings.Contains(html, `big.classList.toggle("connected",anyOn&&!anyStarting)`) {
		t.Error("开关变绿不应被 anyStarting 压住")
	}
	if !strings.Contains(html, `big.classList.toggle("connected",anyOn)`) {
		t.Error("开关应在 anyOn 时变绿")
	}
	if strings.Contains(html, "esc(t)") {
		t.Error("测速结果对象不许直接 esc（会显示 [object Object]）")
	}
	if !strings.Contains(html, "esc(resultText(t))") || !strings.Contains(html, "function resultText(r)") {
		t.Error("测速结果应经 resultText 渲染成可读文字")
	}
	if strings.Contains(html, "__VERSION__") {
		t.Error("版本占位符应已替换")
	}
	// 谷歌登录：弹窗先于 WARP 欢迎界面，未同意不弹欢迎界面；
	// 代理共享默认关、不用密码文案在；WARP「注册新账户」文案不改。
	for _, want := range []string{
		`id="authWrap"`, "谷歌登录", "等待发布者同意",
		"/api/guardian/auth/login", "/api/guardian/auth/check",
		"/api/guardian/auth/logout", "退出登录", "注册新账户（推荐）",
		"authState().allowed", `id="lanShareSwitch"`, "代理共享",
		"只在自己家 Wi-Fi 打开", "/api/guardian/lanshare",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("面板应包含 %q", want)
		}
	}
	if strings.Contains(html, "激活码") {
		t.Error("面板不应再有激活码文案")
	}
	if strings.Contains(html, "没有自己的服务器") {
		t.Error("隐私文案不应再宣称没有自己的服务器")
	}
}
