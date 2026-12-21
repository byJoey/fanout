package main

// 逐出口改本地 SOCKS5 端口。
//
// relisten  ——  换掉一条隧道的监听端口，先绑新的再关旧的
// SetPort   ——  校验冲突后改端口，落盘并同步到节点链接后端
// apiPort   ——  /api/port?slot=&port=

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// relisten 把这条隧道的 SOCKS5 监听换到新端口。
//
// 先绑上新端口再关旧的：绑不上就原样返回错误，旧监听继续服务，
// 用户已经分发出去的客户端配置不会因为一次改错端口而全断。
// 已建立的连接不受影响，它们跑在各自的 conn 上。
func (t *Tunnel) relisten(port int) error {
	t.mu.Lock()
	if t.Status == "stopped" {
		t.mu.Unlock()
		return fmt.Errorf("槽位 %d 已停止，改端口没有意义", t.Slot)
	}
		addr := socksBindAddr()
	old, same := t.listener, t.Port == port && t.bindAddr == addr
	t.mu.Unlock()
	
	if same && old != nil {
		return nil
	}
	
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", addr, port))
	if err != nil {
		return fmt.Errorf("监听 %d 失败: %w", port, err)
	}
	
	t.mu.Lock()
	t.listener, t.Port, t.bindAddr = ln, port, addr
	t.mu.Unlock()

	if old != nil {
		old.Close()
	}
	go t.acceptLoop(ln, dialerInNetns(t.nsName()))
	return nil
}

// SetPort 改一条出口的本地 SOCKS5 端口。
//
// 端口撞上别的出口或管理界面都直接拒绝；真正被别的进程占用时 bind 会失败，
// 同样原样报错而不是悄悄换一个端口——端口是用户分发出去的配置的一部分。
func (m *Manager) SetPort(slot, port int) (int, error) {
	if err := validatePort(port); err != nil {
		return 0, err
	}
	if cfg := getWebSettings(); port == cfg.Port {
		return 0, fmt.Errorf("端口 %d 是管理界面端口", port)
	}

	m.mu.RLock()
	t := m.tunnels[slot]
	clash := false
	for s, other := range m.tunnels {
		if s != slot && other.Port == port {
			clash = true
			break
		}
	}
	m.mu.RUnlock()

	if t == nil {
		return 0, fmt.Errorf("槽位 %d 没有运行中的隧道", slot)
	}
	if clash {
		return 0, fmt.Errorf("端口 %d 已被别的出口占用", port)
	}
	if err := t.relisten(port); err != nil {
		return 0, err
	}

	m.saveState()
	m.syncCred(t)
	return port, nil
}

// apiPort 改一条出口的本地 SOCKS5 端口。
func apiPort(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		slot, err := strconv.Atoi(strings.TrimSpace(q.Get("slot")))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		port, err := strconv.Atoi(strings.TrimSpace(q.Get("port")))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "port 参数无效"})
			return
		}
		got, err := m.SetPort(slot, port)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"port": got})
	}
}
