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
	// 注册激活：弹窗先于 WARP 欢迎界面，未激活不弹欢迎界面，
	// 设置页能看到已注册名字，WARP「注册新账户」文案不改。
	for _, want := range []string{
		`id="activationWrap"`, "注册激活", "没有激活码请找发布者领取",
		"/api/guardian/activation", "已注册：", "注册新账户（推荐）",
		"activationState().activated",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("面板应包含 %q", want)
		}
	}
	if strings.Contains(html, "没有自己的服务器") {
		t.Error("隐私文案不应再宣称没有自己的服务器")
	}
}
