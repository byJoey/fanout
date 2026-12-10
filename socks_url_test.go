package main

import (
	"fmt"
	"net/http"
	"testing"
)

func TestFillSocksURLsUsesGivenHost(t *testing.T) {
	v := ExitsView{Exits: []Exit{
		{Slot: 0, Port: 20001, SocksUser: "fo1", SocksPass: "p1"},
		{Slot: 1, Port: 20002},
	}}
	v.fillSocksURLs("203.0.113.9")

	if got, want := v.Exits[0].SocksURL, "socks5://fo1:p1@203.0.113.9:20001"; got != want {
		t.Fatalf("有凭据的出口链接是 %q，想要 %q", got, want)
	}
	if got, want := v.Exits[1].SocksURL, "socks5://203.0.113.9:20002"; got != want {
		t.Fatalf("免验证出口链接是 %q，想要 %q", got, want)
	}
}

func TestSocksLinkHostFallsBackToRequestHost(t *testing.T) {
	stubPublicIP(t, "", "")
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = nil })

	if got, want := socksLinkHost(req("127.0.0.1:8899")), "127.0.0.1"; got != want {
		t.Fatalf("没有公网 IP 时回退地址是 %q，想要 %q", got, want)
	}
	if got, want := socksLinkHost(req("")), hostPlaceholder; got != want {
		t.Fatalf("什么都没有时是 %q，想要 %q", got, want)
	}
}

func TestSocksLinkHostPrefersPublicIPThenURLSwitch(t *testing.T) {
	stubPublicIP(t, "203.0.113.9", "203.0.113.9")
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = nil })
	if got, want := socksLinkHost(req("192.168.1.5:8899")), "203.0.113.9"; got != want {
		t.Fatalf("默认应当用公网 IP，实际 %q", got)
	}

	on := true
	stubSettings(t, func(s *WebSettings) { s.HostFromURL = &on })
	if got, want := socksLinkHost(req("192.168.1.5:8899")), "192.168.1.5"; got != want {
		t.Fatalf("开关打开后应当用网址，实际 %q，想要 %q", got, want)
	}
}

func TestAPIExitsServesSocksURL(t *testing.T) {
	_, _, m := newAPIEnv(t)
	m.tunnels[0] = &Tunnel{Slot: 0, Port: 20001, Status: "up", Cred: SocksCred{User: "fo1", Pass: "p1"}}
	m.tunnels[1] = &Tunnel{Slot: 1, Port: 20002, Status: "up"}
	stubPublicIP(t, "203.0.113.9", "203.0.113.9")

	got := doJSON(t, apiExits(m), http.MethodGet, "http://192.168.1.5:8899/api/exits", nil)
	exits, ok := got["exits"].([]any)
	if !ok || len(exits) != 2 {
		t.Fatalf("exits 字段不对: %v", got["exits"])
	}
	byPort := map[float64]string{}
	for _, raw := range exits {
		e := raw.(map[string]any)
		byPort[e["port"].(float64)] = fmt.Sprint(e["socks_url"])
	}
	if got, want := byPort[20001], "socks5://fo1:p1@203.0.113.9:20001"; got != want {
		t.Fatalf("出口链接是 %q，想要 %q", got, want)
	}
	if got, want := byPort[20002], "socks5://203.0.113.9:20002"; got != want {
		t.Fatalf("免验证出口链接是 %q，想要 %q", got, want)
	}
}
