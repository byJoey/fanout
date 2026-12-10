package main

import (
	"net/http"
	"testing"
	"time"
)

// stubPublicIP 把母机公网 IP 的来源换成固定值。
// 真去 probePublicIP 会打外网，测试结果就跟机器所在的网络环境绑上了。
func stubPublicIP(t *testing.T, override, probed string) {
	t.Helper()
	prevOverride, prevCache, prevAt, prevProbe := publicIPOverride, publicIPCache, publicIPAt, publicIPProbe
	publicIPOverride = override
	publicIPCache = ""
	publicIPAt = time.Time{}
	publicIPProbe = func() string { return probed }
	t.Cleanup(func() {
		publicIPOverride, publicIPCache, publicIPAt, publicIPProbe = prevOverride, prevCache, prevAt, prevProbe
	})
}

// stubSettings 临时改一份设置，测完还原。
func stubSettings(t *testing.T, mutate func(*WebSettings)) {
	t.Helper()
	prev := webSettingsCur
	t.Cleanup(func() { webSettingsCur = prev })
	mutate(&webSettingsCur)
}

func req(host string) *http.Request { return &http.Request{Host: host} }

func TestRequestHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"1.2.3.4:8899", "1.2.3.4"},
		{"1.2.3.4", "1.2.3.4"},
		{"example.com:8899", "example.com"},
		{"example.com", "example.com"},
		{"[::1]:8899", "::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"  192.168.1.5:8899  ", "192.168.1.5"},
		{"", ""},
	}
	for _, c := range cases {
		if got := requestHost(req(c.in)); got != c.want {
			t.Errorf("requestHost(%q)=%q，想要 %q", c.in, got, c.want)
		}
	}
	if got := requestHost(nil); got != "" {
		t.Errorf("requestHost(nil)=%q，想要空串", got)
	}
}

// 开关关着的时候行为必须跟改动前一模一样：公网 IP 优先，探测不到才退回访问用的主机名。
func TestResolveSocksHostDefaultPrefersPublicIP(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = nil })

	stubPublicIP(t, "", "203.0.113.9")
	if got := resolveSocksHost(req("192.168.1.5:8899")); got != "203.0.113.9" {
		t.Fatalf("有公网 IP 时拿到 %q，想要 203.0.113.9", got)
	}
}

func TestResolveSocksHostDefaultFallsBackToRequestHost(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = nil })
	stubPublicIP(t, "", "")

	cases := []struct{ in, want string }{
		{"192.168.1.5:8899", "192.168.1.5"},
		{"127.0.0.1:8899", "<服务器IP>"},
		{"localhost:8899", "<服务器IP>"},
		{"", "<服务器IP>"},
	}
	for _, c := range cases {
		if got := resolveSocksHost(req(c.in)); got != c.want {
			t.Errorf("探测不到公网 IP 时 resolveSocksHost(%q)=%q，想要 %q", c.in, got, c.want)
		}
	}
}

// #42：内网机器有公网 IP 但公网进不来，必须能让分享链接改用访问面板的那个地址。
func TestResolveSocksHostFromURLWinsOverPublicIP(t *testing.T) {
	on := true
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = &on })
	stubPublicIP(t, "203.0.113.9", "203.0.113.9")

	if got := resolveSocksHost(req("192.168.1.5:8899")); got != "192.168.1.5" {
		t.Fatalf("开关打开后拿到 %q，想要 192.168.1.5（压过 -ip 与自动探测）", got)
	}
}

func TestResolveSocksHostFromURLFallsBackWhenNoHost(t *testing.T) {
	on := true
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = &on })
	stubPublicIP(t, "", "203.0.113.9")

	if got := resolveSocksHost(req("")); got != "203.0.113.9" {
		t.Fatalf("请求没带 Host 时拿到 %q，想要回落到 203.0.113.9", got)
	}
}

func TestHostFromURLDefaultsOff(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = nil })
	if hostFromURL() {
		t.Fatal("没配过的时候必须默认关闭")
	}
	off := false
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = &off })
	if hostFromURL() {
		t.Fatal("显式关掉之后必须是关")
	}
}
