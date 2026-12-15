// Package panel 内嵌两块本地面板页面与图标资源。
//
// 新面板是六页单页应用（首页 / WARP / 住宅 / 账户 / 设置 / 日志），
// 旧面板是节点列表页（/hunter）。两块页面的 HTML/CSS/JS 均为本项目自写，
// 只通过 HTTP API 与后端通信，字段契约见 engine 的 status 接口。
package panel

import (
	_ "embed"
	"strings"

	"homelink/internal/model"
)

//go:embed panel.html
var panelHTMLRaw string

//go:embed hunter.html
var hunterHTMLRaw string

//go:embed favicon.ico
var faviconICO []byte

//go:embed icon.png
var iconPNG []byte

// PanelHTML 返回新面板页面，版本占位符已替换为当前版本号。
func PanelHTML() string {
	return strings.ReplaceAll(panelHTMLRaw, "__VERSION__", model.Version)
}

// HunterHTML 是旧版节点列表页面原文。
var HunterHTML = hunterHTMLRaw

// FaviconICO 是浏览器标签页图标（ICO 内嵌 PNG）。
var FaviconICO = faviconICO

// IconPNG 是面板左上角与移动端标题行使用的标志图。
var IconPNG = iconPNG
