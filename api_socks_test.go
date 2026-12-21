package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newAPIEnv 搭一套够 api* handler 跑起来的最小环境，不开任何监听。
// WSL2 下自动分配的回环端口连不上，所以这类测试一律走 httptest.NewRecorder。
func newAPIEnv(t *testing.T) (*Auth, *webServer, *Manager) {
	t.Helper()
	dir := withSettingsFile(t)
	if _, err := initBasePath(dir); err != nil {
		t.Fatalf("初始化访问路径失败: %v", err)
	}
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatalf("初始化口令失败: %v", err)
	}
	return a, newWebServer(http.NewServeMux()), NewManager(4, dir)
}

// doJSON 直接调 handler 并解析 JSON 响应。
func doJSON(t *testing.T, h http.HandlerFunc, method, target string, body any) map[string]any {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		blob, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("编码请求失败: %v", err)
		}
		rdr = bytes.NewReader(blob)
	}
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(method, target, rdr))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析响应失败: %v，原文 %s", err, w.Body.String())
	}
	return out
}

func TestAPISettingsExposesHostFromURL(t *testing.T) {
	a, srv, m := newAPIEnv(t)
	h := apiSettings(a, srv, m)

	got := doJSON(t, h, http.MethodGet, "http://127.0.0.1:8899/api/settings", nil)
	if got["host_from_url"] != false {
		t.Fatalf("GET 默认值 host_from_url=%v，想要 false", got["host_from_url"])
	}

	got = doJSON(t, h, http.MethodPost, "http://127.0.0.1:8899/api/settings", map[string]any{"host_from_url": true})
	if got["host_from_url"] != true {
		t.Fatalf("POST 之后 host_from_url=%v，想要 true", got["host_from_url"])
	}
	if !hostFromURL() {
		t.Fatal("POST 之后设置没真正生效")
	}
}

func TestAPIExitsUsesRequestHostWhenEnabled(t *testing.T) {
	_, _, m := newAPIEnv(t)
	stubPublicIP(t, "203.0.113.9", "203.0.113.9")
	h := apiExits(m)

	got := doJSON(t, h, http.MethodGet, "http://192.168.1.5:8899/api/exits", nil)
	if got["public_ip"] != "203.0.113.9" {
		t.Fatalf("开关关着时 public_ip=%v，想要 203.0.113.9", got["public_ip"])
	}

	if err := setHostFromURL(true); err != nil {
		t.Fatalf("打开开关失败: %v", err)
	}
	got = doJSON(t, h, http.MethodGet, "http://192.168.1.5:8899/api/exits", nil)
	if got["public_ip"] != "192.168.1.5" {
		t.Fatalf("开关打开后 public_ip=%v，想要 192.168.1.5", got["public_ip"])
	}
}
