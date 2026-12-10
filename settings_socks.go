package main

import "fmt"

// SOCKS5 出口相关的设置开关。字段本身定义在 settings.go 的 WebSettings 里，
// 这里只放读写它们的逻辑。
//
// 实现位置：
//   hostFromURL / setHostFromURL —— #42 用访问面板的主机名当连接地址
//   allowNoAuth / setAllowNoAuth —— #18a 允许无验证出口的总开关
//   socksMode / setSocksMode     —— #41 单端口模式 off|both|only
//   gatewayPort / setGatewayPort —— #41 单端口网关监听的端口
//   socksBindAddr                —— #41 每条出口自己的监听绑哪个地址
//   SocksSettingsReq.apply       —— /api/settings 的 POST 入口
//   socksSettingsJSON            —— /api/settings 的 GET 输出

// 单端口模式的三档。off=不开网关；both=网关和各出口端口并存；
// only=公网只留网关一个口，各出口端口收回本机（面板后端还要用它们）。
const (
	socksModeOff       = "off"
	socksModeBoth      = "both"
	socksModeOnly      = "only"
	defaultGatewayPort = 1080
)

// hostFromURL 返回"网址作为 socks 连接 IP"是否开启。
//
// 默认关：绝大多数机器上自动探测出来的公网 IP 才是客户端真正能连上的地址，
// 拿访问地址当连接地址反而会把 127.0.0.1 这类只在本机成立的值写进分享链接。
func (s WebSettings) hostFromURL() bool {
	return s.HostFromURL != nil && *s.HostFromURL
}

// hostFromURL 是给业务代码用的简写。
func hostFromURL() bool { return getWebSettings().hostFromURL() }

// setHostFromURL 改开关并落盘。
func setHostFromURL(v bool) error {
	webSettingsMu.Lock()
	webSettingsCur.HostFromURL = &v
	webSettingsMu.Unlock()
	return saveWebSettings()
}

// allowNoAuth 返回"允许无验证出口"是否开启。
//
// 默认关：端口对公网敞开，没有口令等于谁扫到谁就能用这条家宽出口。
// 真要开也得用户在面板上明确点一次，再逐条出口单独切。
func (s WebSettings) allowNoAuth() bool {
	return s.AllowNoAuth != nil && *s.AllowNoAuth
}

// allowNoAuth 是给业务代码用的简写。
func allowNoAuth() bool { return getWebSettings().allowNoAuth() }

// setAllowNoAuth 改总开关并落盘。
func setAllowNoAuth(v bool) error {
	webSettingsMu.Lock()
	webSettingsCur.AllowNoAuth = &v
	webSettingsMu.Unlock()
	return saveWebSettings()
}

// validateSocksMode 收口单端口模式的取值，空串按关闭算。
func validateSocksMode(v string) (string, error) {
	switch v {
	case "", socksModeOff:
		return socksModeOff, nil
	case socksModeBoth, socksModeOnly:
		return v, nil
	}
	return "", fmt.Errorf("单端口模式只能是 %s/%s/%s", socksModeOff, socksModeBoth, socksModeOnly)
}

// socksMode 返回当前单端口模式，认不出来的值一律当关闭。
func (s WebSettings) socksMode() string {
	mode, err := validateSocksMode(s.SocksMode)
	if err != nil {
		return socksModeOff
	}
	return mode
}

// socksMode 是给业务代码用的简写。
func socksMode() string { return getWebSettings().socksMode() }

// setSocksMode 改模式并落盘。
func setSocksMode(v string) error {
	mode, err := validateSocksMode(v)
	if err != nil {
		return err
	}
	webSettingsMu.Lock()
	webSettingsCur.SocksMode = mode
	webSettingsMu.Unlock()
	return saveWebSettings()
}

// gatewayPort 返回单端口网关监听的端口，没配过用 1080。
func (s WebSettings) gatewayPort() int {
	if s.GatewayPort == 0 {
		return defaultGatewayPort
	}
	return s.GatewayPort
}

// gatewayPort 是给业务代码用的简写。
func gatewayPort() int { return getWebSettings().gatewayPort() }

// setGatewayPort 改网关端口并落盘。
func setGatewayPort(n int) error {
	if err := validatePort(n); err != nil {
		return err
	}
	webSettingsMu.Lock()
	webSettingsCur.GatewayPort = n
	webSettingsMu.Unlock()
	return saveWebSettings()
}

// socksBindAddr 决定每条出口自己的 SOCKS5 监听绑在哪。
//
// 独立模式下公网入口只留网关一个，各出口收回 127.0.0.1——面板后端的出站写的是
// 127.0.0.1:端口，收回本机不影响它，但外面扫不到了。
func socksBindAddr() string {
	if socksMode() == socksModeOnly {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

// SocksSettingsReq 是 /api/settings 里 SOCKS5 那几个开关的请求片段。
// 嵌进 settingsReq，字段平铺在 JSON 同一层；指针表示"这次没提供就别动"。
type SocksSettingsReq struct {
	HostFromURL *bool   `json:"host_from_url"`
	AllowNoAuth *bool   `json:"allow_no_auth"`
	SocksMode   *string `json:"socks_mode"`
	GatewayPort *int    `json:"socks_gateway_port"`
}

// apply 把请求里提供的开关逐个落盘。
//
// 先把会报错的取值全校验完再动落盘，省掉"改了一半"的中间态；
// 单端口相关的改动落盘后再去开/关网关、顺手把各出口的监听地址对齐。
func (q SocksSettingsReq) apply(m *Manager) error {
	if q.SocksMode != nil {
		if _, err := validateSocksMode(*q.SocksMode); err != nil {
			return err
		}
	}
	if q.GatewayPort != nil {
		if err := validatePort(*q.GatewayPort); err != nil {
			return err
		}
	}

	if q.HostFromURL != nil {
		if err := setHostFromURL(*q.HostFromURL); err != nil {
			return err
		}
	}
	if q.AllowNoAuth != nil {
		if err := setAllowNoAuth(*q.AllowNoAuth); err != nil {
			return err
		}
		// 关总开关时顺手把已经免验证的出口补回凭据，不然开关名不副实
		if !*q.AllowNoAuth && m != nil {
			m.EnforceAuth()
		}
	}

	if q.GatewayPort == nil && q.SocksMode == nil {
		return nil
	}
	prevMode, prevPort := socksMode(), gatewayPort()
	if q.GatewayPort != nil {
		if err := setGatewayPort(*q.GatewayPort); err != nil {
			return err
		}
	}
	if q.SocksMode != nil {
		if err := setSocksMode(*q.SocksMode); err != nil {
			return err
		}
	}
	if err := gateway.apply(m, socksMode(), gatewayPort()); err != nil {
		// 网关没起来就把设置退回去，别让面板写着 only、实际还在各开各的
		if q.SocksMode != nil {
			_ = setSocksMode(prevMode)
		}
		if q.GatewayPort != nil {
			_ = setGatewayPort(prevPort)
		}
		return err
	}
	if m != nil {
		m.RebindExits()
	}
	return nil
}

// socksSettingsJSON 回 GET /api/settings 要并进去的字段。
func socksSettingsJSON() map[string]any {
	cfg := getWebSettings()
	return map[string]any{
		"host_from_url":      cfg.hostFromURL(),
		"allow_no_auth":      cfg.allowNoAuth(),
		"socks_mode":         cfg.socksMode(),
		"socks_gateway_port": cfg.gatewayPort(),
	}
}
