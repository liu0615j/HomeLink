// Package platform 收拢与操作系统打交道的薄层：系统代理、提权、
// 孤儿进程清理、保存对话框、原生窗口等，按构建标签分 Windows / 其他。
package platform

import "errors"

// ErrSaveUnsupported 表示当前平台没有系统保存对话框，调用方应回退浏览器下载。
var ErrSaveUnsupported = errors.New("当前平台不支持系统保存对话框，请改用浏览器下载")
