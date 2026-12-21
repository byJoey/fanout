package main

import (
	"net"
	"net/http"
	"strings"
)

// 分享链接里那个"连接地址"到底填什么，全在这里定。
//
// 实现位置：
//   requestHost       —— 从请求里取主机名（去端口、去 IPv6 方括号）
//   resolveSocksHost  —— 按优先级决定连接地址

// hostPlaceholder 是实在拿不到可用地址时的占位符，让用户自己替掉，
// 而不是给出一个连不上的 127.0.0.1 让他白试一轮。
const hostPlaceholder = "<服务器IP>"

// requestHost 取请求里的主机名：去掉端口，IPv6 去掉方括号。
//
// 不能用 strings.LastIndex(host, ":")：IPv6 的 [::1]:8899 会被切成 [::1。
func requestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

// socksLinkHost 决定分享链接里的连接地址，和面板里的 credHost 保持同一套优先级：
// 开关打开且拿到网址就用网址，否则用母机公网 IP，再不行退回请求地址。
func socksLinkHost(r *http.Request) string {
	host := requestHost(r)
	if host != "" && hostFromURL() {
		return host
	}
	if ip := hostPublicIP(); ip != "" {
		return ip
	}
	if host != "" {
		return host
	}
	return hostPlaceholder
}

// resolveSocksHost 决定分享链接里的连接地址，优先级从高到低：
//
//  1. host_from_url 开着且请求带了 Host —— 用户明确要求"按网址来"
//  2. 母机公网 IPv4（-ip 显式指定 > 缓存 > 探测）
//  3. 访问 fanout 时用的主机名
//  4. 占位符
//
// 第 1 条压过 -ip 是有意的：用户是在自动探测和 -ip 都给不出可用地址时才去开
// 这个开关，排在后面等于开了没用。
func resolveSocksHost(r *http.Request) string {
	host := requestHost(r)
	if host != "" && hostFromURL() {
		return host
	}
	if ip := hostPublicIP(); ip != "" {
		return ip
	}
	if host == "" || host == "127.0.0.1" || host == "localhost" {
		return hostPlaceholder
	}
	return host
}
