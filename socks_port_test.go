package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

// listenAt 在显式端口上开一个监听。WSL2 下 :0 分到的端口连不上，
// 所以测试一律先用 freePort 取号再显式 bind。
func listenAt(t *testing.T, port int) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("监听 %d 失败: %v", port, err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// mgrWithListeners 造一个带真实监听的 Manager，不碰 netns 和 openvpn。
func mgrWithListeners(t *testing.T, n int) *Manager {
	t.Helper()
	m := NewManager(8, t.TempDir())
	for i := 0; i < n; i++ {
		port := freePort(t)
		tu := &Tunnel{Slot: i, Port: port, Status: "up", Cred: SocksCred{User: "u", Pass: "p"}}
		tu.listener, tu.bindAddr = listenAt(t, port), "0.0.0.0"
		t.Cleanup(func() {
			if ln := tu.listener; ln != nil {
				ln.Close()
			}
		})
		m.tunnels[i] = tu
	}
	return m
}

func TestTunnelRelistenSwitchesPortAndClosesOld(t *testing.T) {
	m := mgrWithListeners(t, 1)
	tu := m.tunnels[0]
	old := tu.listener
	next := freePort(t)

	if err := tu.relisten(next); err != nil {
		t.Fatalf("换端口失败: %v", err)
	}
	if tu.Port != next {
		t.Fatalf("换端口后 Port=%d，想要 %d", tu.Port, next)
	}
	if tu.listener == old {
		t.Fatal("换端口后仍然是旧监听")
	}
	// 关闭后的端口在 WSL2 下照样能拨通，所以只能从 Accept 判断监听真的关了
	if _, err := old.Accept(); err == nil {
		t.Fatal("旧监听没有关掉")
	}
}

func TestTunnelRelistenKeepsOldOnBindFailure(t *testing.T) {
	m := mgrWithListeners(t, 1)
	tu := m.tunnels[0]
	old := tu.listener
	taken := freePort(t)
	listenAt(t, taken)

	if err := tu.relisten(taken); err == nil {
		t.Fatal("端口被占用时应当报错")
	}
	if tu.listener != old {
		t.Fatal("绑不上新端口时不该换掉旧监听")
	}
}

func TestTunnelRelistenSamePortIsNoop(t *testing.T) {
	m := mgrWithListeners(t, 1)
	tu := m.tunnels[0]
	old := tu.listener

	if err := tu.relisten(tu.Port); err != nil {
		t.Fatalf("换成同一个端口不该报错: %v", err)
	}
	if tu.listener != old {
		t.Fatal("端口没变时不该重建监听")
	}
}

func TestSetPortRejectsInvalidPort(t *testing.T) {
	m := mgrWithListeners(t, 1)
	for _, p := range []int{0, -1, 70000} {
		if _, err := m.SetPort(0, p); err == nil {
			t.Fatalf("端口 %d 应当被拒绝", p)
		}
	}
}

func TestSetPortRejectsUnknownSlot(t *testing.T) {
	m := mgrWithListeners(t, 1)
	if _, err := m.SetPort(7, freePort(t)); err == nil {
		t.Fatal("槽位不存在应当报错")
	}
}

func TestSetPortRejectsPortTakenByOtherExit(t *testing.T) {
	m := mgrWithListeners(t, 2)
	tu, other := m.tunnels[0], m.tunnels[1]
	before := tu.Port

	_, err := m.SetPort(0, other.Port)
	if err == nil {
		t.Fatal("端口撞上别的出口应当报错")
	}
	if !strings.Contains(err.Error(), "出口") {
		t.Fatalf("错误信息没点明冲突来源: %v", err)
	}
	if tu.Port != before {
		t.Fatalf("报错后端口被改成 %d，应当还是 %d", tu.Port, before)
	}
}

func TestSetPortRejectsWebPort(t *testing.T) {
	m := mgrWithListeners(t, 1)
	stubSettings(t, func(s *WebSettings) { s.Port = 8899 })

	if _, err := m.SetPort(0, 8899); err == nil {
		t.Fatal("端口撞上管理界面应当报错")
	}
}

func TestSetPortPersistsNewPort(t *testing.T) {
	m := mgrWithListeners(t, 1)
	next := freePort(t)

	got, err := m.SetPort(0, next)
	if err != nil {
		t.Fatalf("改端口失败: %v", err)
	}
	if got != next || m.tunnels[0].Port != next {
		t.Fatalf("改端口后 返回=%d 隧道=%d，想要 %d", got, m.tunnels[0].Port, next)
	}

	blob, err := os.ReadFile(statePath(m.workDir))
	if err != nil {
		t.Fatalf("读状态文件失败: %v", err)
	}
		var saved struct {
		Tunnels []persistedTunnel `json:"tunnels"`
	}
	if err := json.Unmarshal(blob, &saved); err != nil {
		t.Fatalf("解析状态文件失败: %v，原文 %s", err, blob)
	}
	if len(saved.Tunnels) != 1 || saved.Tunnels[0].Port != next {
		t.Fatalf("状态文件里的端口是 %+v，想要 %d", saved.Tunnels, next)
	}
}

func TestAPIPortChangesPort(t *testing.T) {
	m := mgrWithListeners(t, 1)
	next := freePort(t)
	h := apiPort(m)

	got := doJSON(t, h, http.MethodPost, fmt.Sprintf("http://127.0.0.1:8899/api/port?slot=0&port=%d", next), nil)
	if int(got["port"].(float64)) != next {
		t.Fatalf("接口返回 port=%v，想要 %d", got["port"], next)
	}
	if m.tunnels[0].Port != next {
		t.Fatalf("隧道端口没跟上: %d", m.tunnels[0].Port)
	}
}

func TestAPIPortRejectsBadParams(t *testing.T) {
	m := mgrWithListeners(t, 1)
	h := apiPort(m)

	for _, target := range []string{
		"http://127.0.0.1:8899/api/port?slot=x&port=30000",
		"http://127.0.0.1:8899/api/port?slot=0&port=abc",
		"http://127.0.0.1:8899/api/port?slot=0",
	} {
		got := doJSON(t, h, http.MethodPost, target, nil)
		if got["error"] == nil {
			t.Fatalf("%s 应当报错，实际 %v", target, got)
		}
	}
}
