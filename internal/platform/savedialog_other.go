//go:build !windows

package platform

// SaveDialog 在非 Windows 上恒返回 ErrSaveUnsupported，调用方回退浏览器下载。
func SaveDialog(defaultName, filterDesc, ext, title string) (path string, cancelled bool, err error) {
	return "", false, ErrSaveUnsupported
}
