# 小雅 token 控制台

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-procd-00B5E2.svg)](https://openwrt.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

轻量级 **OpenWrt / Linux 旁路由网页智控台**（默认端口 `:8796`），常驻内存约 **21 MB**，内置三大模块：

- **🔑 小雅 Token 扫码与有效期中心 (`#tokens`)**：网页离线生成高清 SVG 二维码，支持阿里云盘 / 阿里云 OpenToken / 115 网盘 / 夸克 / UC 扫码授权与手动粘贴兜底；写入前自动备份旧文件到 `$XIAOYA_DIR/backup/`，并实时检测失效状态与有效期（含 JWT 精确到期时间）。
- **🚨 零 AI 应急运维面板 (`#ops`)**：查看系统负载、内存、Swap、温度、磁盘、关键端口状态、系统/容器日志；提供一键安全自救操作（仅重启容器/脚本，绝不删建容器）以及带「输入 `重启` 二次确认 + 双重 `sync` 落盘」的**安全软重启路由器**按钮。
- **🤖 内置 AI 运维台 (`#ai`)**：可挂载 DeepSeek / 通义千问 / 硅基流动 / Gemini / OpenRouter 或任意 OpenAI 兼容接口；默认只读排查，涉及修改命令时必须生成**待审批卡片**等待手动确认，内置高危命令红线拦截。

---

## ✨ 功能亮点

1. **小雅 Token 扫码接入**
   - 阿里云盘主 Token (`mytoken.txt`)、OpenToken (`myopentoken.txt`)、115 网盘 (`115_cookie.txt` + 可选同步 `ali2115.txt` 首行)、夸克 (`quark_cookie.txt`)、UC (`uc_cookie.txt`)。
   - 写入前自动备份至 `$XIAOYA_DIR/backup/`，可一键重启小雅容器使配置生效。
   - 自动检测外部 `open_tv_token_url` 与本地 `xiaoya-aliyuntvtoken_connector`（`:34278`）的连通性，支持一键切换。
2. **安全应急运维**
   - 实时体检：运行时间、CPU 负载、内存/Swap、主板与 NVMe 温度、磁盘余量、默认路由、关键服务端口。
   - 日志查看：支持系统日志、`logread`、OpenClash 日志、Docker 容器日志及智控台审计日志。
   - 安全软重启：先执行两次 `sync` 刷新缓存再调用 `/sbin/reboot`，前后端双重校验防误触。
3. **极轻量低依赖**
   - 后端仅依赖 Python 标准库 + `qrcode`（纯 Python SVG 输出，无需 Pillow）。
   - 支持日间 / 夜间主题切换，手机与电脑浏览器自适应。

---

## 🚀 快速部署

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

> 若在 OpenWrt 上不方便安装 pip，可把 `qrcode` 纯 Python 包放到 `./vendor/` 目录，`server.py` 会自动加入 `sys.path`。

### 2. 直接启动

```bash
export XIAOYA_DIR=/etc/xiaoya   # 修改为你的小雅配置挂载目录
python3 server.py
```

浏览器打开：`http://<你的设备IP>:8796`

- 应急运维：`http://<你的设备IP>:8796/#ops`
- 小雅 Token 扫码：`http://<你的设备IP>:8796/#tokens`
- 内置 AI 运维：`http://<你的设备IP>:8796/#ai`

### 3. OpenWrt `procd` 开机自启

将仓库部署至 `/opt/ops_hub`（或自定义目录），参考 [`init.d/ops_hub`](./init.d/ops_hub) 复制到 `/etc/init.d/ops_hub`：

```sh
cp init.d/ops_hub /etc/init.d/ops_hub
chmod +x /etc/init.d/ops_hub
/etc/init.d/ops_hub enable
/etc/init.d/ops_hub start
```

---

## ⚙️ 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `OPS_HUB_HOST` | `0.0.0.0` | 监听地址 |
| `OPS_HUB_PORT` | `8796` | 监听端口 |
| `OPS_HUB_BASE_DIR` | 脚本所在目录 | 项目根目录 |
| `OPS_HUB_DATA_DIR` | `$OPS_HUB_BASE_DIR/data` | 数据目录（配置、聊天库、审计日志） |
| `XIAOYA_DIR` | `/etc/xiaoya` | 小雅配置目录（`mytoken.txt` 等所在路径） |
| `XIAOYA_OPENTOKEN_FALLBACK_URL` | `https://i-tools.ilay.top/api/oauth/alipan/token` | 外部 OpenToken 刷新地址 |
| `XIAOYA_LOCAL_CONNECTOR_URL` | `http://172.17.0.1:34278/oauth/alipan/token` | 本地容器 OpenToken 刷新地址 |
| `XIAOYA_HOST_CONNECTOR_URL` | `http://127.0.0.1:34278/oauth/alipan/token` | 宿主机探测本地刷新地址 |
| `OPS_HUB_LOG_FILE` | 空（回退 `logread`） | 持久化系统日志文件路径 |
| `OPS_HUB_GATEWAY_IP` | 空 | 期望默认网关 IP（用于健康检查高亮） |
| `OPS_HUB_DISK_PATHS` | `/overlay,/mnt/data` | 健康检查监控的磁盘挂载点（逗号分隔） |
| `OPS_HUB_SKILLS_DIR` | 空 | 可选：AI 运维助手读取的 Markdown 知识库目录 |

---

## 🔒 安全提醒

- 建议**仅在局域网内网使用**，切勿直接将 `8796` 端口暴露至公网。
- 首次使用后可在页面设置访问口令；所有凭证、聊天记录与审计日志均保存在本地 `data/` 目录，已被 `.gitignore` 严格排除，不会提交到仓库。

---

## ⭐ Star History

<a href="https://www.star-history.com/#sillre/xiaoya-ops-hub&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=sillre/xiaoya-ops-hub&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=sillre/xiaoya-ops-hub&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=sillre/xiaoya-ops-hub&type=Date" />
 </picture>
</a>

---

## ⚠️ 免责声明

本项目仅供个人局域网运维学习与合法自用网盘配置管理使用，不内置任何账号、Token 或版权内容。请遵守当地法律法规与相关平台服务协议。

## 📄 License

[MIT License](./LICENSE)
