package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
)

// gwRoute 造一个记录被拨号地址的 route，断言网关真的把流量交给了对应出口。
func gwRoute(t *testing.T, want map[string]string, got *[]string) func(string, string) (dialFunc, error) {
	t.Helper()
	return func(user, pass string) (dialFunc, error) {
		tag, ok := want[user+":"+pass]
		if !ok {
			return nil, errNoRoute
		}
		return func(network, addr string) (net.Conn, error) {
			*got = append(*got, tag+"|"+network+"|"+addr)
			a, b := net.Pipe()
			t.Cleanup(func() { a.Close(); b.Close() })
			return a, nil
		}, nil
	}
}

// socksClientConnect 发一条 CONNECT 请求并读回 10 字节应答，返回应答码。
func socksClientConnect(t *testing.T, c net.Conn, ip string, port uint16) byte {
	t.Helper()
	req := []byte{socksVer5, cmdConnect, 0x00, atypIPv4}
	req = append(req, net.ParseIP(ip).To4()...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("发 CONNECT 失败: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("读应答失败: %v", err)
	}
	return rep[1]
}

func TestSocksModeDefaultsOff(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.SocksMode = "" })
	if got := socksMode(); got != socksModeOff {
		t.Fatalf("默认单端口模式=%q，想要 %q", got, socksModeOff)
	}
	if got := socksBindAddr(); got != "0.0.0.0" {
		t.Fatalf("关闭时出口监听地址=%q，想要 0.0.0.0", got)
	}
}

func TestValidateSocksMode(t *testing.T) {
	for in, want := range map[string]string{"": socksModeOff, "off": socksModeOff, "both": socksModeBoth, "only": socksModeOnly} {
		got, err := validateSocksMode(in)
		if err != nil || got != want {
			t.Fatalf("validateSocksMode(%q)=(%q,%v)，想要 (%q,nil)", in, got, err, want)
		}
	}
	if _, err := validateSocksMode("yolo"); err == nil {
		t.Fatal("未知的单端口模式应当报错")
	}
}

func TestSocksBindAddrOnlyModeKeepsLocal(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.SocksMode = socksModeOnly })
	if got := socksBindAddr(); got != "127.0.0.1" {
		t.Fatalf("独立模式出口监听地址=%q，想要 127.0.0.1", got)
	}
}

func TestGatewayPortDefaults(t *testing.T) {
	stubSettings(t, func(s *WebSettings) { s.GatewayPort = 0 })
	if got := gatewayPort(); got != defaultGatewayPort {
		t.Fatalf("网关端口默认值=%d，想要 %d", got, defaultGatewayPort)
	}
	stubSettings(t, func(s *WebSettings) { s.GatewayPort = 1234 })
	if got := gatewayPort(); got != 1234 {
		t.Fatalf("网关端口=%d，想要 1234", got)
	}
}

func TestSetSocksModeAndPortPersist(t *testing.T) {
	dir := withSettingsFile(t)
	if err := setSocksMode(socksModeOnly); err != nil {
		t.Fatalf("设置单端口模式失败: %v", err)
	}
	if err := setGatewayPort(10800); err != nil {
		t.Fatalf("设置网关端口失败: %v", err)
	}
	if err := setSocksMode("yolo"); err == nil {
		t.Fatal("非法单端口模式应当报错")
	}
	reloaded, err := loadWebSettings(dir, 8899, false)
	if err != nil {
		t.Fatalf("重新读取设置失败: %v", err)
	}
	if reloaded.socksMode() != socksModeOnly || reloaded.gatewayPort() != 10800 {
		t.Fatalf("落盘后 mode=%q port=%d，想要 only/10800", reloaded.socksMode(), reloaded.gatewayPort())
	}
}

func TestRouteByCredFindsTunnel(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"}, SocksCred{User: "fobbb", Pass: "p2"})
	tu, err := m.RouteByCred("fobbb", "p2")
	if err != nil {
		t.Fatalf("按凭据找出口失败: %v", err)
	}
		if tu.Slot != 2 {
		t.Fatalf("路由到槽位 %d，想要 2", tu.Slot)
	}
}

func TestRouteByCredRejectsWrongOrUnknown(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"})
	if _, err := m.RouteByCred("foaaa", "nope"); err == nil {
		t.Fatal("口令不对应当拒绝")
	}
	if _, err := m.RouteByCred("nobody", "p1"); err == nil {
		t.Fatal("用户名不存在应当拒绝")
	}
}

func TestRouteByCredSkipsNoAuthAndDownExits(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{}, SocksCred{User: "foccc", Pass: "p3"})
	if _, err := m.RouteByCred("", ""); err == nil {
		t.Fatal("空凭据不能当路由键")
	}
	m.tunnels[2].Status = "failed"
	if _, err := m.RouteByCred("foccc", "p3"); err == nil {
		t.Fatal("没起来的出口不该被路由到")
	}
}

func TestSetCredRejectsDuplicateUser(t *testing.T) {
	withSettingsFile(t)
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"}, SocksCred{User: "fobbb", Pass: "p2"})
		if _, err := m.SetCred(2, SocksCred{User: "foaaa", Pass: "zzz"}, false); err == nil {
		t.Fatal("用户名是路由键，撞名应当拒绝")
	}
	if _, err := m.SetCred(2, SocksCred{User: "fobbb", Pass: "zzz"}, false); err != nil {
		t.Fatalf("改自己的口令不该被当成撞名: %v", err)
	}
}

func TestGatewayApplyBindsSwitchesAndStops(t *testing.T) {
	withSettingsFile(t)
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"})
	g := &socksGateway{}
	t.Cleanup(g.stop)

	p1 := freePort(t)
	if err := g.apply(m, socksModeBoth, p1); err != nil {
		t.Fatalf("开网关失败: %v", err)
	}
	port, on := g.current()
	if !on || port != p1 {
		t.Fatalf("网关状态=(%d,%v)，想要 (%d,true)", port, on, p1)
	}

	old := g.ln
	p2 := freePort(t)
	if err := g.apply(m, socksModeOnly, p2); err != nil {
		t.Fatalf("换网关端口失败: %v", err)
	}
	if _, err := old.Accept(); err == nil {
		t.Fatal("换端口后旧监听应当已关闭")
	}
	if port, on = g.current(); !on || port != p2 {
		t.Fatalf("换端口后状态=(%d,%v)，想要 (%d,true)", port, on, p2)
	}

	cur := g.ln
	if err := g.apply(m, socksModeOff, p2); err != nil {
		t.Fatalf("关网关失败: %v", err)
	}
	if _, err := cur.Accept(); err == nil {
		t.Fatal("关掉后监听应当已关闭")
	}
	if _, on = g.current(); on {
		t.Fatal("关掉后状态应当是没开")
	}
}

func TestServeSocksGatewayRoutesByCred(t *testing.T) {
	var got []string
	route := gwRoute(t, map[string]string{"foaaa:p1": "slot0", "fobbb:p2": "slot1"}, &got)

	cli, srv := net.Pipe()
	t.Cleanup(func() { cli.Close() })
	go serveSocksGateway(srv, route)

	if st := socksClientAuth(t, cli, "fobbb", "p2"); st != 0x00 {
		t.Fatalf("认证应答=%#x，想要 0x00", st)
	}
	if rep := socksClientConnect(t, cli, "1.2.3.4", 80); rep != repSuccess {
		t.Fatalf("CONNECT 应答=%#x，想要成功", rep)
	}
	if len(got) != 1 || got[0] != "slot1|tcp|1.2.3.4:80" {
		t.Fatalf("网关拨号记录=%v，想要 slot1|tcp|1.2.3.4:80", got)
	}
}

func TestServeSocksGatewayRejectsUnknownCred(t *testing.T) {
	var got []string
	route := gwRoute(t, map[string]string{"foaaa:p1": "slot0"}, &got)

	cli, srv := net.Pipe()
	t.Cleanup(func() { cli.Close() })
	go serveSocksGateway(srv, route)

	if st := socksClientAuth(t, cli, "foaaa", "wrong"); st == 0x00 {
		t.Fatal("凭据不对的客户端不该通过认证")
	}
	if len(got) != 0 {
		t.Fatalf("不该有拨号记录，实际 %v", got)
	}
}

func TestServeSocksGatewayRejectsNoAuthOffer(t *testing.T) {
	var got []string
	route := gwRoute(t, map[string]string{"foaaa:p1": "slot0"}, &got)

	cli, srv := net.Pipe()
	t.Cleanup(func() { cli.Close() })
	go serveSocksGateway(srv, route)

	if _, err := cli.Write([]byte{socksVer5, 0x01, authNone}); err != nil {
		t.Fatalf("发方法协商失败: %v", err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(cli, sel); err != nil {
		t.Fatalf("读方法选择失败: %v", err)
	}
	if sel[1] != authNoAccept {
		t.Fatalf("网关对无认证客户端回 %#x，想要 %#x", sel[1], authNoAccept)
	}
}

func TestSocksSubEntriesUseGatewayPortInOnlyMode(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"}, SocksCred{})
	for _, tu := range m.tunnels {
		tu.Node = Node{HostName: "h", CountryCode: "JP", Country: "Japan"}
	}

	stubSettings(t, func(s *WebSettings) { s.SocksMode = socksModeBoth; s.GatewayPort = 10800 })
	if entries := socksSubEntries(m, "1.1.1.1"); len(entries) != 2 {
		t.Fatalf("共存模式下订阅条数=%d，想要 2", len(entries))
	}

	stubSettings(t, func(s *WebSettings) { s.SocksMode = socksModeOnly; s.GatewayPort = 10800 })
	entries := socksSubEntries(m, "1.1.1.1")
	if len(entries) != 1 {
		t.Fatalf("独立模式下订阅条数=%d，想要 1（免验证出口走不了网关）", len(entries))
	}
	if entries[0].Port != 10800 || entries[0].User != "foaaa" {
		t.Fatalf("独立模式订阅=%d/%s，想要 10800/foaaa", entries[0].Port, entries[0].User)
	}
}

func TestExitsViewUsesGatewayPortInOnlyMode(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "foaaa", Pass: "p1"})
	stubSettings(t, func(s *WebSettings) { s.SocksMode = socksModeOnly; s.GatewayPort = 10800 })
	v := m.ExitsOf()
	if v.SocksMode != socksModeOnly || v.GatewayPort != 10800 {
		t.Fatalf("出口视图 mode=%q port=%d，想要 only/10800", v.SocksMode, v.GatewayPort)
	}
	v.fillSocksURLs("1.1.1.1")
	if want := "socks5://foaaa:p1@1.1.1.1:10800"; v.Exits[0].SocksURL != want {
		t.Fatalf("独立模式链接=%q，想要 %q", v.Exits[0].SocksURL, want)
	}
}

func TestAPISettingsSetsSocksMode(t *testing.T) {
	a, srv, m := newAPIEnv(t)
	t.Cleanup(gateway.stop)
	h := apiSettings(a, srv, m)

	got := doJSON(t, h, http.MethodGet, "http://127.0.0.1:8899/api/settings", nil)
	if got["socks_mode"] != socksModeOff {
		t.Fatalf("GET socks_mode=%v，想要 off", got["socks_mode"])
	}

	port := freePort(t)
	got = doJSON(t, h, http.MethodPost, "http://127.0.0.1:8899/api/settings",
		map[string]any{"socks_mode": socksModeBoth, "socks_gateway_port": port})
	if got["socks_mode"] != socksModeBoth || got["socks_gateway_port"] != float64(port) {
		t.Fatalf("POST 之后 mode=%v port=%v，想要 both/%d", got["socks_mode"], got["socks_gateway_port"], port)
	}
	if p, on := gateway.current(); !on || p != port {
		t.Fatalf("网关没按设置起来: (%d,%v)", p, on)
	}

		got = doJSON(t, h, http.MethodPost, "http://127.0.0.1:8899/api/settings", map[string]any{"socks_mode": "yolo"})
	if got["error"] == nil {
		t.Fatalf("非法模式应当报错，实际 %v", got)
	}
}

func TestSocksSettingsRollsBackModeWhenGatewayPortBusy(t *testing.T) {
	_, _, m := newAPIEnv(t)
	t.Cleanup(gateway.stop)

	busy := freePort(t)
	listenAt(t, busy)

	only := socksModeOnly
	if err := (SocksSettingsReq{SocksMode: &only, GatewayPort: &busy}).apply(m); err == nil {
		t.Fatal("网关端口被占着，开单端口模式应当报错")
	}
	if socksMode() != socksModeOff {
		t.Fatalf("网关没起来却把模式落成 %q，设置和实际对不上", socksMode())
	}
}
