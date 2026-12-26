# VPS-Radar

机场跑路预警和 VPS 补货、价格监控服务。跑在 Linux 服务器上，用 Python 3 标准库，不装第三方包。

当前发布版本：v3.1.0

## 做什么

- 拉取公开 Telegram 频道预览和社区 RSS（NodeSeek、linux.do、V2EX、LowEndBox 等），按规则打分、去重。
- 对已配置的机场做订阅探活，按 L1–L4 给出跑路相关预警。会看节点数相对 7 日基线的变化、核心地区节点是否清零、是否出现 127.0.0.1 / 0.0.0.0 这类假地址。
- 监控 WHMCS 商品页是否补货。连续确认后才通知，减少误报。
- 从标题和正文提取价格，折算成年付美元，和库里近 90 天的价格对比，标出偏低的价格。
- 通知走 Telegram Bot 或 Bark。开启机器人指令后，可在 Telegram 里用 `/status`、`/probe`、`/search`、`/mute`、`/top`。
- 本机 Web 看板。默认只监听 127.0.0.1，可在页面上增删监控机场、补货链接和屏蔽词。
- 推特（X）不在服务器上直接抓。可用附带的 `x_worker.js` 或 `github-actions-relay.yml`，把内容推到带密钥的 `/api/ingest`。

## 安装

需要 Python 3.9 或更高，以及 systemd。

```bash
mkdir -p /tmp/vps-radar
tar -xzf vps-radar-v3.1.0.tar.gz -C /tmp/vps-radar
cd /tmp/vps-radar
sudo bash install.sh
sudo nano /opt/vps-radar/config.json
sudo systemctl restart vps-radar
```

`install.sh` 会把程序装到 `/opt/vps-radar`，创建系统用户 `vpsradar`，并注册 `vps-radar.service`。

首次安装如果还没有 `config.json`，脚本会从 `config.example.json` 生成一份，并写入随机的网页访问令牌和 ingest 密钥。请把终端里打印的这两项记下来，不要提交到仓库。

然后在 `config.json` 里填写：

- Telegram Bot Token 和 chat_id，或 Bark 的 device key
- 要监控的机场。订阅地址写在 `sub_url`，该文件权限为 600
- 需要的话打开 `enable_bot_commands`

服务限制：`MemoryHigh=120M`、`MemoryMax=180M`、`CPUQuota=20%`、`OOMScoreAdjust=500`。内存紧张时，内核会优先结束这个监控进程。

## 常用命令

```bash
systemctl status vps-radar
journalctl -u vps-radar -f
sudo -u vpsradar python3 /opt/vps-radar/main.py --config /opt/vps-radar/config.json --once
sudo -u vpsradar python3 -m unittest /opt/vps-radar/test_vps_radar.py -v
sudo -u vpsradar python3 -m unittest /opt/vps-radar/test_v3_1_regressions.py -v
```

看板默认地址是 `http://127.0.0.1:8787`。从外面访问时用 SSH 隧道或反向代理，不要把端口直接暴露到公网。

## 注意

- `config.json` 含访问令牌、Bot Token 和订阅地址，不要放进 Git。仓库里只保留 `config.example.json`，其中的令牌是占位符。
- 日志和接口会对订阅链接、Bot Token 做脱敏，但仍不要把 `config.json` 发给别人。
- 公开频道和 RSS 可能失效，失效的源需要自己在配置里关掉或更换。
- 预警是根据公开信息和订阅探测做的判断，不能当成对商家是否跑路的保证。

## 协议

MIT License。见 [LICENSE](LICENSE)。
