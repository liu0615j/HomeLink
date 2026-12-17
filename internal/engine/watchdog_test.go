package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"homelink/internal/androidengine"
)

func androidGuardTestApp(t *testing.T) *App {
	t.Helper()
	a := testApp(t)
	allowTestAuth(a)
	a.android = androidengine.New(t.TempDir(), func(string) {})
	a.mu.Lock()
	a.warpOn = true
	a.mu.Unlock()
	return a
}

// 隧道已断（桌面桩 Active 恒 false）时守护应自动重连，成功保持已连接。
func TestAndroidGuardReconnects(t *testing.T) {
	a := androidGuardTestApp(t)
	calls := 0
	a.androidRecoverFn = func(ctx context.Context) error { calls++; return nil }
	a.guardTickLocked()
	if calls != 1 {
		t.Fatalf("应自动重连一次，calls=%d", calls)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.warpOn {
		t.Fatal("重连成功应保持已连接")
	}
	if a.androidRecoverTries != 1 {
		t.Fatalf("tries=%d", a.androidRecoverTries)
	}
}

// 重连连续失败限次：到上限如实断开，开关不再假绿。
func TestAndroidGuardGivesUpAfterMaxTries(t *testing.T) {
	a := androidGuardTestApp(t)
	calls := 0
	a.androidRecoverFn = func(ctx context.Context) error {
		calls++
		return errors.New("端点全超时")
	}
	for i := 0; i < androidRecoverMaxTries; i++ {
		a.mu.Lock()
		a.androidRecoverAt = time.Time{} // 跳过间隔，只测限次
		a.mu.Unlock()
		a.guardTickLocked()
	}
	if calls != androidRecoverMaxTries {
		t.Fatalf("calls=%d", calls)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.warpOn || a.homeOn {
		t.Fatal("限次用尽应如实断开")
	}
	if a.warpError == "" {
		t.Fatal("应写明断开原因")
	}
}

// 两次重连之间有最小间隔，连接进行中不插手。
func TestAndroidGuardSpacingAndStarting(t *testing.T) {
	a := androidGuardTestApp(t)
	calls := 0
	a.androidRecoverFn = func(ctx context.Context) error { calls++; return nil }
	a.mu.Lock()
	a.androidRecoverTries = 1
	a.androidRecoverAt = time.Now()
	a.mu.Unlock()
	a.guardTickLocked()
	if calls != 0 {
		t.Fatal("间隔未到不许重连")
	}
	a.mu.Lock()
	a.androidRecoverAt = time.Time{}
	a.warpStarting = true
	a.mu.Unlock()
	a.guardTickLocked()
	if calls != 0 {
		t.Fatal("连接进行中不许插手")
	}
}

// 重连途中用户手动断开（代号变化），不许把连接复活。
func TestAndroidGuardUserStopWins(t *testing.T) {
	a := androidGuardTestApp(t)
	a.androidRecoverFn = func(ctx context.Context) error {
		a.mu.Lock()
		a.opGen++
		a.warpOn = false
		a.mu.Unlock()
		return nil
	}
	a.guardTickLocked()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.warpOn || a.homeOn {
		t.Fatal("用户已断开，守护不许复活连接")
	}
}
