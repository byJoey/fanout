package main

import (
	"crypto/subtle"
	"errors"
	"log"
)

// 凭据 → 出口的路由。单端口模式靠它分流，改凭据时也靠它守住用户名唯一。
//
// 实现位置：
//   credMatches   —— 恒定时间比对一对凭据
//   RouteByCred   —— 用户名口令找出口
//   userTaken     —— 用户名是不是已经被别的出口用了
//   RebindExits   —— 把所有出口的监听地址对齐当前模式

var errNoRoute = errors.New("用户名或口令对不上任何出口")

// credMatches 恒定时间比对凭据，避免按字节比对泄漏口令长度与前缀。
func credMatches(cred *SocksCred, user, pass []byte) bool {
	if cred == nil {
		return false
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(cred.User)) == 1
	okPass := subtle.ConstantTimeCompare(pass, []byte(cred.Pass)) == 1
	return okUser && okPass
}

// RouteByCred 按用户名口令找出口。
//
// 只认起来了的出口：没起来的出口 netns 里没有可用链路，放过去只会超时。
// 免验证出口没有路由键，网关进不去，只能走它自己的端口。
func (m *Manager) RouteByCred(user, pass string) (*Tunnel, error) {
	if user == "" || pass == "" {
		return nil, errNoRoute
	}
	for _, t := range m.Tunnels() {
		t.mu.Lock()
		cred, status := t.Cred, t.Status
		t.mu.Unlock()
		if status != "up" || cred.User == "" {
			continue
		}
		if credMatches(&cred, []byte(user), []byte(pass)) {
			return t, nil
		}
	}
	return nil, errNoRoute
}

// userTaken 判断用户名是不是已经被别的出口占了。
// 单端口模式下用户名就是路由键，撞名会让分流变成掷骰子。
func (m *Manager) userTaken(user string, exceptSlot int) bool {
	if user == "" {
		return false
	}
	for _, t := range m.Tunnels() {
		if t.Slot == exceptSlot {
			continue
		}
		if t.credential().User == user {
			return true
		}
	}
	return false
}

// RebindExits 把所有出口的监听地址对齐当前模式，回成功改掉的条数。
// 切到独立模式时各出口收回 127.0.0.1，切回来再放开到 0.0.0.0。
func (m *Manager) RebindExits() int {
	n := 0
	for _, t := range m.Tunnels() {
		if err := t.relisten(t.Port); err != nil {
			log.Printf("槽位 %d 重绑 SOCKS5 监听失败: %v", t.Slot, err)
			continue
		}
		n++
	}
	return n
}
