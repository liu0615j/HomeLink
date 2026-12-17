//go:build !(android || ios)

package androidengine

import (
	"context"
	"errors"
	"net"

	"homelink/internal/model"
)

// Backend 是移动引擎的桌面桩：API 与安卓/iOS 实现一致，连接操作直接报错。
type Backend struct {
	dataDir   string
	logf      func(string)
	packetDev PacketDevice
}

func New(dataDir string, logf func(string)) *Backend {
	return &Backend{dataDir: dataDir, logf: logf}
}

// NewWithPacketDevice 桌面桩版（iOS 桥接包在桌面编译/测试时用）。
func NewWithPacketDevice(dataDir string, logf func(string), dev PacketDevice) *Backend {
	b := New(dataDir, logf)
	b.packetDev = dev
	return b
}

var errNotAndroid = errors.New("移动引擎仅在 Android/iOS 上可用")

func (b *Backend) StartWarp(ctx context.Context, acct model.WarpAccount, eps []model.Endpoint, manualName, lastGoodName string, progress func(pct int, phase string)) (string, int, string, error) {
	return "", 0, "", errNotAndroid
}

func (b *Backend) StopWarp() {}

func (b *Backend) StartHome(ctx context.Context, cc string, candidates []model.Node, pinned bool, progress func(pct int, phase string)) (model.Node, string, error) {
	return model.Node{}, "", errNotAndroid
}

func (b *Backend) StopHome() {}

// DialContext 桌面桩：局域网代理共享拨号仅移动引擎可用。
func (b *Backend) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errNotAndroid
}

func (b *Backend) FullTestEndpoints(ctx context.Context, acct model.WarpAccount, eps []model.Endpoint, progress func(done, total int, rows []model.EndpointResult)) []model.EndpointResult {
	rows := make([]model.EndpointResult, 0, len(eps)*2)
	for _, e := range eps {
		rows = append(rows, model.EndpointResult{
			Name: model.EndpointName(e, "H3"), Note: "未测（非移动环境）",
		})
		if e.Port == 443 {
			rows = append(rows, model.EndpointResult{
				Name: model.EndpointName(e, "H2"), Note: "未测（非移动环境）",
			})
		}
	}
	if progress != nil {
		progress(len(rows), len(rows), rows)
	}
	return rows
}

func (b *Backend) Active() bool       { return false }
func (b *Backend) VpnWant() bool      { return false }
func (b *Backend) WarpExitIP() string { return "" }
func (b *Backend) HomeExitIP() string { return "" }
func (b *Backend) Traffic() (up, down int64) {
	return 0, 0
}
