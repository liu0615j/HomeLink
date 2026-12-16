//go:build android || ios

package androidengine

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

// sharedStack 是每条链（warpEngine / homeChain）一个的共享 netstack：
// 局域网共享拨号、OpenVPN 传输拨号、trace、DNS、测速共用同一栈，
// 靠本地端口区分连接——固定端口走精确注册（53111/53197/53198/53199），
// 其余连接从端口池（40000–49999）分配唯一本地端口。
// 入站分流（probeInject/homePump）先查精确注册、再查端口池已分配端口。
//
// 懒创建：首次使用才建栈；close 后永久关闭，竞态拨号明确报错、
// 不会把已拆除链的栈复活。close 幂等，关栈会 abort 栈上全部连接。
type sharedStack struct {
	localIP  netip.Addr
	writeOut func(pkt []byte)
	pool     *portPool

	mu     sync.RWMutex
	sess   *stackSession
	closed bool
}

func newSharedStack(localIP netip.Addr, writeOut func(pkt []byte)) *sharedStack {
	return &sharedStack{
		localIP:  localIP,
		writeOut: writeOut,
		pool:     newPortPool(sharedPortMin, sharedPortMax),
	}
}

// session 取共享栈（懒创建）；已关闭返回 errStackClosed。
func (s *sharedStack) session() (*stackSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errStackClosed
	}
	if s.sess == nil {
		sess, err := newStackSession(s.localIP, s.writeOut)
		if err != nil {
			return nil, err
		}
		s.sess = sess
	}
	return s.sess, nil
}

// endpoint 取共享栈的入站注入端点（精确注册固定端口时用）。
func (s *sharedStack) endpoint() (*channel.Endpoint, error) {
	sess, err := s.session()
	if err != nil {
		return nil, err
	}
	return sess.ep, nil
}

func (s *sharedStack) isClosed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}

// close 永久关闭共享栈并断开栈上全部连接；幂等。
func (s *sharedStack) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	sess := s.sess
	s.sess = nil
	s.mu.Unlock()
	s.pool.clear()
	if sess != nil {
		sess.close() // gVisor Stack.Close abort 全部 endpoint
	}
}

// ownsPort 入站分流用：目的端口是否为本栈已分配的池端口。
func (s *sharedStack) ownsPort(port uint16) bool {
	if s.isClosed() {
		return false
	}
	return s.pool.owns(port)
}

// inject 把入站包注入共享栈；栈已关则丢弃（调用方仍视为已消费，
// 不把死连接的回包写回 TUN）。与 close 互斥，不会注入已关的栈。
func (s *sharedStack) inject(pkt []byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.sess == nil {
		return
	}
	injectPacket(s.sess.ep, pkt)
}

// dialTCP 从端口池分配唯一本地端口经共享栈拨 TCP。
// 返回的连接 Close 时归还端口（不关栈）。
func (s *sharedStack) dialTCP(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	sess, err := s.session()
	if err != nil {
		return nil, err
	}
	// 本地端口刚归还可能仍在 TIME_WAIT 撞上 bind，换端口重试几次；
	// 顺序分配下复用间隔为整个池大小，正常极少触发。
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := s.pool.alloc()
		if err != nil {
			return nil, err
		}
		conn, err := sess.dialTCP(ctx, port, remote)
		if err == nil {
			if s.isClosed() {
				_ = conn.Close()
				s.pool.release(port)
				return nil, errStackClosed
			}
			return &dialConn{Conn: conn, cleanup: func() { s.pool.release(port) }}, nil
		}
		s.pool.release(port)
		lastErr = err
		if ctx.Err() != nil || !isPortInUseErr(err) {
			break
		}
	}
	if s.isClosed() {
		return nil, errStackClosed
	}
	return nil, lastErr
}

// dialUDP 从端口池分配唯一本地端口经共享栈拨 UDP（DNS/OpenVPN 传输）。
func (s *sharedStack) dialUDP(remote netip.AddrPort) (net.Conn, error) {
	sess, err := s.session()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := s.pool.alloc()
		if err != nil {
			return nil, err
		}
		conn, err := sess.dialUDP(port, remote)
		if err == nil {
			if s.isClosed() {
				_ = conn.Close()
				s.pool.release(port)
				return nil, errStackClosed
			}
			return &dialConn{Conn: conn, cleanup: func() { s.pool.release(port) }}, nil
		}
		s.pool.release(port)
		lastErr = err
		if !isPortInUseErr(err) {
			break
		}
	}
	if s.isClosed() {
		return nil, errStackClosed
	}
	return nil, lastErr
}

func isPortInUseErr(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "in use") || strings.Contains(msg, "already bound")
}

// dialTimeoutCtx 给无截止时间的拨号加 30s 上限（仅拨号阶段，
// 不影响已建立连接的寿命）；调用方 ctx 已有截止时间则原样用。
func dialTimeoutCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, 30*time.Second)
}
