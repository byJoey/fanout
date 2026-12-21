package main

import (
	"strings"
	"testing"
)

// 面板是一整串内嵌 HTML，没有构建期检查。改版很容易把控件 id 改掉、后端却还在发
// 对应字段，这里就守住"控件 id + 提交字段名"这条接缝，不碰样式和文案。
//
// 实现位置：
//   TestIndexHTMLHasSocksControls —— #42/#18/#40/#41 的面板控件存在性

func TestIndexHTMLHasSocksControls(t *testing.T) {
	for _, want := range []string{
		// #42 网址作为 socks 连接 ip
		`id="setHostURL"`,
		`#setHostURL`,
		`host_from_url`,
		// #18a 无验证出口：设置里的总开关 + 凭据弹窗里的逐出口开关
		`id="setNoAuth"`,
		`#setNoAuth`,
		`allow_no_auth`,
		`id="crnoauth"`,
		`noauth`,
		// #18b 逐出口改本地端口
		`id="crport"`,
		`#crport`,
		`/api/port?`,
		// #40 一键复制 socks 链接
		`e.socks_url`,
		`data-copy="`,
		// #41 单端口模式
		`id="setSocksMode"`,
		`#setSocksMode`,
		`socks_mode`,
		`id="setGwPort"`,
		`#setGwPort`,
		`socks_gateway_port`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Fatalf("面板缺少 %q", want)
		}
	}
}
