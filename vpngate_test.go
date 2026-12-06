package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sampleNodeCSV(host string) string {
	cfg := base64.StdEncoding.EncodeToString([]byte("client\nremote 1.2.3.4 443\n"))
	return "*vpn_servers\n" +
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		fmt.Sprintf("%s,1.2.3.4,100,20,10000000,Japan,JP,3,1,1,1,2,op,,%s\n", host, cfg) +
		"*\n"
}

// 直连能用时不该碰反代。
func TestFetchNodesUsesDirectWhenHealthy(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sampleNodeCSV("direct-node"))
	}))
	defer direct.Close()
	var mirrorHit atomic.Bool
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHit.Store(true)
		fmt.Fprint(w, sampleNodeCSV("mirror-node"))
	}))
	defer mirror.Close()

	t.Setenv("FANOUT_VPNGATE_MIRROR", mirror.URL)
	nodes, err := fetchNodesWith(direct.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("直连应该成功: %v", err)
	}
	if nodes[0].HostName != "direct-node" {
		t.Fatalf("拿到的不是直连结果: %s", nodes[0].HostName)
	}
	if mirrorHit.Load() {
		t.Fatal("直连成功时不应该请求反代")
	}
}

// 直连被拦截时回落到反代，并带上访问密钥。
func TestFetchNodesFallsBackToMirror(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer direct.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fanout-Key") != "test-key" {
			http.Error(w, "missing key", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, sampleNodeCSV("mirror-node"))
	}))
	defer mirror.Close()

	t.Setenv("FANOUT_VPNGATE_MIRROR", mirror.URL)
	t.Setenv("FANOUT_VPNGATE_MIRROR_KEY", "test-key")
	nodes, err := fetchNodesWith(direct.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("反代应该兜住: %v", err)
	}
	if nodes[0].HostName != "mirror-node" {
		t.Fatalf("没走反代: %s", nodes[0].HostName)
	}
}

// 直连返回 200 但内容是被劫持的门户页，也要回落。
func TestFetchNodesFallsBackOnGarbageBody(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>请先登录网络</body></html>")
	}))
	defer direct.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sampleNodeCSV("mirror-node"))
	}))
	defer mirror.Close()

	t.Setenv("FANOUT_VPNGATE_MIRROR", mirror.URL)
	nodes, err := fetchNodesWith(direct.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("内容异常时应该回落: %v", err)
	}
	if nodes[0].HostName != "mirror-node" {
		t.Fatalf("没走反代: %s", nodes[0].HostName)
	}
}

// 未配置镜像时，直连失败只返回上游请求的错误。
func TestFetchNodesHasNoDefaultMirror(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer direct.Close()

	t.Setenv("FANOUT_VPNGATE_MIRROR", "")
	if err := os.Unsetenv("FANOUT_VPNGATE_MIRROR"); err != nil {
		t.Fatal(err)
	}
	if _, err := fetchNodesWith(direct.URL, time.Second); err == nil ||
		!strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "反代") {
		t.Fatalf("未配置镜像时应直接返回直连错误: %v", err)
	}
}

// VPN Gate 列表里个别节点的 Message 字段带裸双引号（DNC 节点：
// We recommend connectiong using "vpngate.dnc.ne.jp"），严格模式的
// CSV 解析会让整个列表作废。回归：这类行不应拖垮全部节点。
func TestParseNodeCSVAllowsBareQuotes(t *testing.T) {
	cfg := base64.StdEncoding.EncodeToString([]byte("client\nremote 1.2.3.4 443\n"))
	body := "*vpn_servers\n" +
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		fmt.Sprintf("good-node,1.2.3.4,100,20,10000000,Japan,JP,3,1,1,1,2,op,,%s\n", cfg) +
		fmt.Sprintf("2i6,103.152.178.63,1006926,20,33552929,Japan,JP,137,288650110,5553750,538976172775774,2weeks,DNC,We recommend connectiong using \"vpngate.dnc.ne.jp\",%s\n", cfg) +
		"*\n"
	nodes, err := parseNodeCSV(body)
	if err != nil {
		t.Fatalf("带裸双引号的行不应让解析失败: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("应解析出 2 个节点，实际 %d 个", len(nodes))
	}
}
