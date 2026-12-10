package main

// #18a 无验证 socks 出口的闸门与回填。
//
// 实现位置：
//   errNoAuthDisabled —— 总开关关着时的统一报错
//   credFromPersisted —— 状态文件里的凭据怎么还原
//   EnforceAuth       —— 关掉总开关时给免验证的出口补回凭据

import (
	"errors"
	"fmt"
	"log"
)

var errNoAuthDisabled = errors.New(`没开"允许无验证出口"，先去设置里打开`)

// credFromPersisted 决定一条恢复出来的隧道用什么凭据。
//
// 免验证只在总开关还开着时才保留：开关是用户在面板上关掉的，重启后若还按旧标记
// 放开，等于悄悄把一条没口令的出口重新挂上公网。
// 旧版本的状态文件没有 socks_noauth 字段，凭据缺一半只能按损坏处理，重新生成。
func credFromPersisted(p persistedTunnel) (SocksCred, error) {
	if p.NoAuth && allowNoAuth() {
		return SocksCred{}, nil
	}
	if p.SocksUser != "" && p.SocksPass != "" {
		return SocksCred{User: p.SocksUser, Pass: p.SocksPass}, nil
	}
	gen, err := newSocksCred()
	if err != nil {
		return SocksCred{}, fmt.Errorf("生成 SOCKS5 凭据失败: %w", err)
	}
	return gen, nil
}

// EnforceAuth 给所有免验证的出口补回随机凭据，返回补了几条。
// 总开关一关就跑一遍，免得"开关关了、老出口还在裸奔"。
func (m *Manager) EnforceAuth() int {
	n := 0
	for _, t := range m.Tunnels() {
		if cur := t.credential(); cur.User != "" || cur.Pass != "" {
			continue
		}
		gen, err := newSocksCred()
		if err != nil {
			log.Printf("给出口 %d 补 SOCKS5 凭据失败: %v", t.Slot, err)
			continue
		}
		t.setCredential(gen)
		m.syncCred(t)
		n++
	}
	if n > 0 {
		if err := m.saveState(); err != nil {
			log.Printf("保存状态失败: %v", err)
		}
	}
	return n
}
