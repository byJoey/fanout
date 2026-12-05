# VPN Gate 反代 Worker

fanout 默认直连 VPN Gate 获取节点列表。官方镜像已下线。需要自建镜像时，可以把这个 Worker 部署到 Cloudflare。

## 自己部署

1. Cloudflare 控制台建一个 Worker，把 `worker.js` 的内容贴进去。
2. 在 Worker 的 Settings - Variables 里加一个 Secret，名字 `ACCESS_KEY`，值随便一串随机字符。
3. 绑一个自己的域名。
4. 给 fanout 设两个环境变量：

```
FANOUT_VPNGATE_MIRROR=https://你的域名/vpngate
FANOUT_VPNGATE_MIRROR_KEY=你刚才设的 ACCESS_KEY
```

设置镜像地址后，fanout 会先直连，失败再请求镜像。两边配置的密钥要一致。
