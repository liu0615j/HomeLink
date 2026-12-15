//go:build windows

package platform

import (
	"fmt"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	comdlg32                 = windows.NewLazySystemDLL("comdlg32.dll")
	procGetSaveFileNameW     = comdlg32.NewProc("GetSaveFileNameW")
	procCommDlgExtendedError = comdlg32.NewProc("CommDlgExtendedError")
)

// nativeWindowHandle 是原生窗口句柄（有窗口时作保存对话框父窗口），
// 浏览器回退形态下为 0。由 window_windows.go 设置。
var nativeWindowHandle uintptr

// openFilenameW 是 64 位 OPENFILENAMEW 的手写布局（纯 syscall，无 CGO）。
type openFilenameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

// utf16Z 把含 \x00 分隔的字符串编码为 UTF-16 并补双零结尾（过滤器串用）。
func utf16DoubleZ(s string) []uint16 {
	units := utf16.Encode([]rune(s))
	return append(units, 0, 0)
}

// SaveDialog 弹系统保存对话框。三态返回：选定路径 / 用户取消 / 真失败。
func SaveDialog(defaultName, filterDesc, ext, title string) (path string, cancelled bool, err error) {
	ext = strings.TrimPrefix(ext, ".")
	if filterDesc == "" {
		filterDesc = "文件"
	}
	filter := utf16DoubleZ(fmt.Sprintf("%s (*.%s)\x00*.%s\x00所有文件 (*.*)\x00*.*\x00", filterDesc, ext, ext))

	const bufLen = 1024
	fileBuf := make([]uint16, bufLen)
	nameUnits := utf16.Encode([]rune(defaultName))
	if len(nameUnits) >= bufLen {
		nameUnits = nameUnits[:bufLen-1]
	}
	copy(fileBuf, nameUnits)

	titlePtr, _ := windows.UTF16PtrFromString(title)
	defExtPtr, _ := windows.UTF16PtrFromString(ext)

	const (
		ofnOverwritePrompt = 0x00000002
		ofnNoChangeDir     = 0x00000008
		ofnPathMustExist   = 0x00000800
		ofnExplorer        = 0x00080000
		ofnHideReadOnly    = 0x00000004
	)
	ofn := openFilenameW{
		hwndOwner:    nativeWindowHandle,
		lpstrFilter:  &filter[0],
		nFilterIndex: 1,
		lpstrFile:    &fileBuf[0],
		nMaxFile:     bufLen,
		lpstrTitle:   titlePtr,
		flags:        ofnOverwritePrompt | ofnNoChangeDir | ofnPathMustExist | ofnExplorer | ofnHideReadOnly,
		lpstrDefExt:  defExtPtr,
	}
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))

	r, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		code, _, _ := procCommDlgExtendedError.Call()
		if code == 0 {
			return "", true, nil // 用户取消不算错误
		}
		return "", false, fmt.Errorf("保存对话框失败（扩展错误码 %d）", code)
	}
	// fileBuf 里是零结尾的选定路径。
	end := 0
	for end < len(fileBuf) && fileBuf[end] != 0 {
		end++
	}
	return string(utf16.Decode(fileBuf[:end])), false, nil
}
