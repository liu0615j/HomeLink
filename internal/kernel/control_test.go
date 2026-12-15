package kernel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type recordedReq struct {
	method, path, auth, body string
}

func fakeControl(t *testing.T) (*Control, *[]recordedReq) {
	t.Helper()
	var reqs []recordedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqs = append(reqs, recordedReq{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), string(body)})
		switch {
		case strings.HasSuffix(r.URL.Path, "/delay"):
			json.NewEncoder(w).Encode(map[string]int{"delay": 123})
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			json.NewEncoder(w).Encode(map[string]any{"tun": map[string]bool{"enable": true}})
		case r.URL.Path == "/connections":
			json.NewEncoder(w).Encode(map[string]int64{"uploadTotal": 111, "downloadTotal": 222})
		case strings.Contains(r.URL.Path, "不存在"):
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"message":"not found"}`)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return &Control{base: srv.URL, secret: "tok", client: srv.Client()}, &reqs
}

func TestControlAPI(t *testing.T) {
	c, reqs := fakeControl(t)
	ctx := context.Background()

	if err := c.Select(ctx, GroupWarp, "优选·H3 188.114.96.1:443"); err != nil {
		t.Fatal(err)
	}
	delay, err := c.Delay(ctx, "优选·H3 188.114.96.1:443", 4*time.Second)
	if err != nil || delay != 123 {
		t.Fatalf("Delay = %d, %v", delay, err)
	}
	if err := c.PatchTun(ctx, true); err != nil {
		t.Fatal(err)
	}
	on, err := c.TunEnabled(ctx)
	if err != nil || !on {
		t.Fatalf("TunEnabled = %v, %v", on, err)
	}
	if err := c.Reload(ctx, "/data/config.yaml"); err != nil {
		t.Fatal(err)
	}
	if err := c.FlushDNS(ctx); err != nil {
		t.Fatal(err)
	}
	up, down, err := c.Traffic(ctx)
	if err != nil || up != 111 || down != 222 {
		t.Fatalf("Traffic = %d/%d, %v", up, down, err)
	}
	if err := c.Select(ctx, "不存在的组", "x"); err == nil {
		t.Errorf("404 应返回错误")
	}

	// 逐条核对方法/路径/鉴权/请求体。
	checks := []struct{ method, pathPart, bodyPart string }{
		{"PUT", "/proxies/WARP", `"name":"优选·H3 188.114.96.1:443"`},
		{"GET", "/delay?timeout=4000", ""},
		{"PATCH", "/configs", `"tun":{"enable":true}`},
		{"GET", "/configs", ""},
		{"PUT", "/configs", `"force":true`},
		{"POST", "/cache/dns/flush", ""},
		{"GET", "/connections", ""},
	}
	if len(*reqs) < len(checks) {
		t.Fatalf("请求数不足: %+v", *reqs)
	}
	for i, chk := range checks {
		r := (*reqs)[i]
		if r.method != chk.method || !strings.Contains(r.path, chk.pathPart) {
			t.Errorf("第 %d 个请求 = %s %s，期望 %s 含 %s", i, r.method, r.path, chk.method, chk.pathPart)
		}
		if chk.bodyPart != "" && !strings.Contains(r.body, chk.bodyPart) {
			t.Errorf("第 %d 个请求体 = %s，期望含 %s", i, r.body, chk.bodyPart)
		}
		if r.auth != "Bearer tok" {
			t.Errorf("第 %d 个请求鉴权 = %q", i, r.auth)
		}
	}
	// delay 的 url 参数应为 trace 地址（编码后）。
	if !strings.Contains((*reqs)[1].path, "url=https") {
		t.Errorf("delay 请求缺 url 参数: %s", (*reqs)[1].path)
	}
}
