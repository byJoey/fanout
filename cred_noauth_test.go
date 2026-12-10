package main

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// #18a 无验证 socks 出口：全局总开关 + 逐出口切换。
//
// 实现位置：
//   mgrWithCreds                —— 造一个只有隧道壳子的 Manager，不碰 netns
//   TestAllowNoAuth*            —— 总开关默认与落盘
//   TestSetCredNoAuth*          —— 逐出口切换与总开关闸门
//   TestEnforceAuth*            —— 关掉总开关时补回凭据
//   TestCredFromPersisted*      —— 跨重启的保留与回填
//   TestSaveStateMarksNoAuth    —— 状态文件里的 socks_noauth 标记
//   TestAPICredNoAuth*          —— /api/cred 的 noauth 参数

// mgrWithCreds 造一个带若干"壳子隧道"的 Manager：只有槽位、端口和凭据，
// 没有 netns 和 openvpn。SetCred/EnforceAuth 只读写这几个字段，够用且不需要 root。
func mgrWithCreds(t *testing.T, creds ...SocksCred) *Manager {
	t.Helper()
	dir := withSettingsFile(t)
	m := NewManager(len(creds)+1, dir)
	for i, c := range creds {
		slot := i + 1
		m.tunnels[slot] = &Tunnel{Slot: slot, Port: 20000 + slot, Status: "up", Cred: c}
	}
	return m
}

func TestAllowNoAuthDefaultsOff(t *testing.T) {
	withSettingsFile(t)
	if allowNoAuth() {
		t.Fatal("无验证出口的总开关默认必须是关的")
	}
}

func TestSetAllowNoAuthPersists(t *testing.T) {
	dir := withSettingsFile(t)
	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	if !allowNoAuth() {
		t.Fatal("打开后内存里的值没变")
	}
	webSettingsCur = WebSettings{}
	if _, err := loadWebSettings(dir, 8899, false); err != nil {
		t.Fatalf("重新读取设置失败: %v", err)
	}
	if !allowNoAuth() {
		t.Fatal("总开关没落盘")
	}
}

func TestSetCredNoAuthRejectedWhenDisabled(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "fouser", Pass: "oldpass123"})
	if _, err := m.SetCred(1, SocksCred{}, true); err == nil {
		t.Fatal("总开关关着时切免验证必须报错")
	}
	if got := m.tunnels[1].credential(); got.User != "fouser" {
		t.Fatalf("报错后凭据不该被改，现在是 %+v", got)
	}
}

func TestSetCredNoAuthClearsCredWhenAllowed(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "fouser", Pass: "oldpass123"})
	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	got, err := m.SetCred(1, SocksCred{}, true)
	if err != nil {
		t.Fatalf("切免验证失败: %v", err)
	}
	if got.User != "" || got.Pass != "" {
		t.Fatalf("切免验证后应当回空凭据，现在是 %+v", got)
	}
	if cur := m.tunnels[1].credential(); cur.User != "" || cur.Pass != "" {
		t.Fatalf("隧道上的凭据没清掉: %+v", cur)
	}
}

func TestSetCredEmptyRandomizesWhenNotNoAuth(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "fouser", Pass: "oldpass123"})
	got, err := m.SetCred(1, SocksCred{}, false)
	if err != nil {
		t.Fatalf("随机重置失败: %v", err)
	}
	if got.User == "" || got.Pass == "" || got.User == "fouser" {
		t.Fatalf("两个字段都留空且没要免验证时应当随机重置，现在是 %+v", got)
	}
}

func TestEnforceAuthRefillsNoAuthExits(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{}, SocksCred{User: "fokeep", Pass: "keeppass123"})
	n := m.EnforceAuth()
	if n != 1 {
		t.Fatalf("EnforceAuth 回 %d，想要 1", n)
	}
	if got := m.tunnels[1].credential(); got.User == "" || got.Pass == "" {
		t.Fatalf("免验证的出口没补上凭据: %+v", got)
	}
	if got := m.tunnels[2].credential(); got.User != "fokeep" {
		t.Fatalf("本来有凭据的出口不该被动: %+v", got)
	}
}

func TestCredFromPersistedKeepsNoAuthWhenAllowed(t *testing.T) {
	withSettingsFile(t)
	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	got, err := credFromPersisted(persistedTunnel{NoAuth: true})
	if err != nil {
		t.Fatalf("恢复凭据失败: %v", err)
	}
	if got.User != "" || got.Pass != "" {
		t.Fatalf("总开关开着时应当保留免验证，现在是 %+v", got)
	}
}

func TestCredFromPersistedRefillsWhenDisabled(t *testing.T) {
	withSettingsFile(t)
	got, err := credFromPersisted(persistedTunnel{NoAuth: true})
	if err != nil {
		t.Fatalf("恢复凭据失败: %v", err)
	}
	if got.User == "" || got.Pass == "" {
		t.Fatalf("总开关关着时必须补回凭据，现在是 %+v", got)
	}
}

func TestCredFromPersistedRefillsLegacyPartialCred(t *testing.T) {
	withSettingsFile(t)
	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	// 旧版本状态文件没有 socks_noauth 字段，缺一半凭据只能当损坏处理
	got, err := credFromPersisted(persistedTunnel{SocksUser: "fouser"})
	if err != nil {
		t.Fatalf("恢复凭据失败: %v", err)
	}
	if got.User == "" || got.Pass == "" {
		t.Fatalf("残缺凭据必须重新生成，现在是 %+v", got)
	}
}

func TestSaveStateMarksNoAuth(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{}, SocksCred{User: "fokeep", Pass: "keeppass123"})
	m.tunnels[1].Node = Node{HostName: "a.example"}
	m.tunnels[2].Node = Node{HostName: "b.example"}
	if err := m.saveState(); err != nil {
		t.Fatalf("保存状态失败: %v", err)
	}
	blob, err := os.ReadFile(statePath(m.workDir))
	if err != nil {
		t.Fatalf("读状态文件失败: %v", err)
	}
	var st persistedState
	if err := json.Unmarshal(blob, &st); err != nil {
		t.Fatalf("解析状态文件失败: %v", err)
	}
	for _, p := range st.Tunnels {
		if p.Slot == 1 && !p.NoAuth {
			t.Fatalf("免验证的出口没写 socks_noauth: %+v", p)
		}
		if p.Slot == 2 && p.NoAuth {
			t.Fatalf("有凭据的出口不该写 socks_noauth: %+v", p)
		}
	}
}

func TestAPICredNoAuthNeedsSwitch(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{User: "fouser", Pass: "oldpass123"})
	got := doJSON(t, apiCred(m), http.MethodPost, "http://127.0.0.1:8899/api/cred?slot=1&noauth=1", nil)
	if got["error"] == nil {
		t.Fatalf("总开关关着时 /api/cred?noauth=1 必须报错，实际回 %v", got)
	}

	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	got = doJSON(t, apiCred(m), http.MethodPost, "http://127.0.0.1:8899/api/cred?slot=1&noauth=1", nil)
	if got["error"] != nil {
		t.Fatalf("打开总开关后仍然报错: %v", got["error"])
	}
	if got["user"] != "" || got["pass"] != "" {
		t.Fatalf("免验证出口应当回空凭据，实际 %v", got)
	}
}

func TestAPISettingsClosingSwitchRefillsCreds(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{})
	a, srv, _ := newAPIEnv(t)
	h := apiSettings(a, srv, m)

	got := doJSON(t, h, http.MethodGet, "http://127.0.0.1:8899/api/settings", nil)
	if got["allow_no_auth"] != false {
		t.Fatalf("GET 默认 allow_no_auth=%v，想要 false", got["allow_no_auth"])
	}

	if _, err := m.SetCred(1, SocksCred{}, false); err != nil {
		t.Fatalf("预置凭据失败: %v", err)
	}
	m.tunnels[1].setCredential(SocksCred{})

	got = doJSON(t, h, http.MethodPost, "http://127.0.0.1:8899/api/settings", map[string]any{"allow_no_auth": false})
	if got["allow_no_auth"] != false {
		t.Fatalf("POST 之后 allow_no_auth=%v，想要 false", got["allow_no_auth"])
	}
	if cur := m.tunnels[1].credential(); cur.User == "" || cur.Pass == "" {
		t.Fatalf("关掉总开关后免验证的出口必须补回凭据，现在是 %+v", cur)
	}
}

func TestExitsViewExposesAllowNoAuth(t *testing.T) {
	m := mgrWithCreds(t, SocksCred{})
	if err := setAllowNoAuth(true); err != nil {
		t.Fatalf("打开总开关失败: %v", err)
	}
	if !m.ExitsOf().AllowNoAuth {
		t.Fatal("出口列表要带上总开关状态，前端才知道能不能切免验证")
	}
}
