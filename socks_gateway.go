package main

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// 单端口模式（#41）：公网只开一个端口，靠 SOCKS5 的用户名口令把请求分流到各条出口。
//
// 实现位置：
//   dialFunc            —— 一条出口的拨号能力
//   socksGateway        —— 网关监听的开/关/换端口
//   socksGateway.route  —— 凭据 → 出口拨号器
//   serveSocksGateway   —— 一条进网关的连接：认证阶段定路由，之后复用 socksSession

// dialFunc 是一条出口的拨号器。请求阶段只需要这一个能力，网关和单出口端口共用。
type dialFunc = func(network, addr string) (net.Conn, error)

// socksGateway 是单端口模式的入口监听。进程里只有 gateway 这一个实例，
// 设置改动时整体重算，不做增量。
type socksGateway struct {
	mu   sync.Mutex
	ln   net.Listener
	port int
	m    *Manager
}

var gateway = &socksGateway{}

// current 返回网关监听的端口和是否开着。
func (g *socksGateway) current() (int, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.port, g.ln != nil
}

// apply 把网关调到 mode/port 描述的状态。
//
// 换端口同样先绑新的再关旧的：绑不上就原样报错，旧监听继续服务，
// 已经分发出去的客户端配置不会因为一次改错端口而全断。
func (g *socksGateway) apply(m *Manager, mode string, port int) error {
	if mode == socksModeOff {
		g.stop()
		return nil
	}
	if err := validatePort(port); err != nil {
		return err
	}

	g.mu.Lock()
	if g.ln != nil && g.port == port {
		g.m = m
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return fmt.Errorf("单端口模式监听 %d 失败: %w", port, err)
	}

	g.mu.Lock()
	old := g.ln
	g.ln, g.port, g.m = ln, port, m
	g.mu.Unlock()

	if old != nil {
		old.Close()
	}
	go g.acceptLoop(ln)
	return nil
}

// stop 关掉网关监听。已建立的连接跑在各自的 conn 上，不受影响。
func (g *socksGateway) stop() {
	g.mu.Lock()
	old := g.ln
	g.ln = nil
	g.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// acceptLoop 收连接，监听关掉时自然退出。
func (g *socksGateway) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serveSocksGateway(conn, g.route)
	}
}

// route 按凭据现查出口，回这条出口的拨号器。
// 每条连接都重查一次，改凭据、换节点、停出口都立刻生效。
func (g *socksGateway) route(user, pass string) (dialFunc, error) {
	g.mu.Lock()
	m := g.m
	g.mu.Unlock()
	if m == nil {
		return nil, errNoRoute
	}
	t, err := m.RouteByCred(user, pass)
	if err != nil {
		return nil, err
	}
	return dialerInNetns(t.nsName()), nil
}

// serveSocksGateway 处理一条进网关的 SOCKS5 连接。
//
// 用户名口令在这里是路由键而不是密码，所以一律要求认证——免验证的客户端
// 没法表达"我要走哪条出口"。认证之后的请求阶段和单出口端口完全一样。
func serveSocksGateway(client net.Conn, route func(user, pass string) (dialFunc, error)) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	if err := socksOfferUserPass(client); err != nil {
		return
	}
	user, pass, err := socksReadAuth(client)
	if err != nil {
		return
	}
	dial, err := route(string(user), string(pass))
	if err != nil {
		_ = socksAuthReply(client, false)
		return
	}
	if err := socksAuthReply(client, true); err != nil {
		return
	}
	socksSession(client, dial)
}
