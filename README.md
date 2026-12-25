# Gemini Web MCP Bridge

一个从 [JuryBu/MCP-SKILL-RULES_packages](https://github.com/JuryBu/MCP-SKILL-RULES_packages) 中 `mcps/superswarm-mcp` 剥离并精简而来的独立工具：**让 Google Gemini 网页端通过官方远程 MCP + OAuth 2.1 安全访问本机电脑的授权工作区与任务文件，并支持多账号隔离浏览器自动派单与巡检。**

## 剥离说明

相比上游完整的 `MCP-SKILL-RULES_packages` / `superswarm-mcp`，本 fork **仅保留桥接 Gemini 网页端访问本机所需的核心逻辑**，已移除以下无关模块：

- 上游仓库其余所有 MCP、Skills、Rules、Templates（`memory-store`、`sandbox`、`web-fetcher`、`broker`、`cloud-relay`、`communication-core`、`mcp-subagent`、`napcat-mcp`、`wechat-docs-mcp` 等）
- OpenAI `dot` 专用子系统：`core/src/events/`（Webhook 门铃 / DoH / 事件预算）、`core/src/lifecycle/doorbell/`、`dot` 24h 预算与重派逻辑
- `communication-core` 外部唤醒通知泵：`core/src/notice/`（仅保留纯本地的 [`core/src/usage.rs`](core/src/usage.rs) 匿名用量记录与槽位脱敏）
- 流式测速采样与离线标定：`core/src/sampling/`、`core/src/runner/speed/`、`runner-node/src/sampling/`、`scripts/calibrate_local_telemetry.py`
- 内置 Web 只读看板：`core/src/gateway/panel/`、`core/src/local/dashboard/`
- 无关文档：`docs/DOT_INSTRUCTIONS_TEMPLATE.md`、`docs/COLLAB_BOUNDARY.md`

---

## 工作原理

采用 **「Tailscale Funnel 公网 HTTPS 入口（网关内置严格路径白名单）+ 官方自定义远程 MCP 连接器（OAuth 2.1）+ 隔离浏览器执行器」** 双通道架构，无需购买域名或自建反代，不逆向抓取 Cookie：

```text
本机 AI 客户端 (Antigravity / Codex / Claude Code / Windsurf / DSH)
        │  stdio — 6 个本地工具
        ▼
superswarm-core (Rust 单二进制)
  ├─ 调度与 redb 持久化账本 / inbox·workspace·outbox 权限隔离
  ├─ 本地回环管理口 (/v1/* — 严禁暴露公网)
  └─ 一体化远程网关 (默认 127.0.0.1:18790；白名单外路径一律 404)
        ├─ /mcp 与 /mcp/{token}          (12 个远程 MCP 工具，允许 Origin: https://gemini.google.com)
        ├─ /oauth/* 与 /.well-known/*    (OAuth 2.1 + PKCE + DCR + 一次性 OTP 审批)
        └─ /runner/v1/*                  (Runner 主动出站 HTTPS 长轮询与附件下载)
        │
        ▼  Tailscale Funnel（免域名、免反代；亦可选 Cloudflare 命名隧道）
   https://<machine>.<tailnet>.ts.net/...
        │
        ├──► 通道 A（工具调用与文件访问）：Gemini 网页端官方「自定义远程 MCP」连接器
        │      OAuth 授权后直接调用 /mcp 的 12 个远程工具读写本机授权目录与交卷箱
        │
        └──► 通道 B（自动派单、传图、巡检）：runner-node (Node.js >= 24 + playwright-core)
               驱动按号隔离的系统 Chrome / Edge Profile (CDP 端口 19230..19249)，
               负责拉单、新开对话、原生 + 上传图片/附件、选模核验、@应用名 挂载、
               两阶段防双投（begin_send）与早关页巡检
```

### 暴露的工具面

- **本地 6 工具**（供本机 AI 客户端调用，[`core/src/local.rs`](core/src/local.rs)）：
  `pool_status`、`swarm_spawn`、`swarm_send`、`swarm_collect`、`swarm_release`、`pool_manage`
- **远端 12 工具**（供 Gemini 网页端 MCP 连接器调用，[`core/src/rpc.rs`](core/src/rpc.rs)）：
  - 只读 5 项：`get_task`、`list_tasks`、`workspace_list`、`workspace_read_chunk`、`workspace_read_image`
  - 写入 7 项：`claim_task`、`complete_task`、`heartbeat_task`、`release_task`、`report_progress`、`workspace_commit_artifact`、`workspace_write_chunk`

> **看图提示**：Gemini 网页端自定义 MCP 桥接会剥离 `workspace_read_image` 返回的图像像素块，给 Gemini 派看图任务请将图片放入 `swarm_spawn.attachments`，由 `runner-node` 通过网页原生 `+` 按钮直传（单单建议 `<= 10` 张）。

---

## 目录结构

```text
.
├── core/                               # Rust 核心（stdio + 远程 MCP/OAuth 2.1 网关 + redb 账本 + run-in-job）
├── runner-node/                        # Gemini 网页端隔离 Chrome 执行器（Node.js >= 24 + playwright-core）
├── docs/
│   ├── ARCHITECTURE_DRAFT.md           # 原始架构设计说明（供参考）
│   ├── DEPLOYMENT_GUIDE.md             # 上游部署与排障参考
│   └── PROTOCOL_CONTRACT_V02.md        # 线缆协议与防双投契约参考
└── scripts/
    ├── cloudflared-config.example.yml  # （备选）Cloudflare 命名隧道路径白名单示例
    ├── generate_client_snippet.py      # 本机 AI 客户端 stdio 配置生成与探活
    └── check_redaction.py              # 隐私脱敏静态扫描门禁
```

---

## 快速开始

### 环境要求

- Windows 10/11 x64（或 Linux x64 编译核心）
- Rust 稳定版工具链（`edition = 2024`，`rust-version = 1.92`；Windows 支持 MSVC 或 `x86_64-pc-windows-gnu` + MinGW-w64）
- Node.js `>= 24.0.0` + 系统 Google Chrome 或 Microsoft Edge（用于 `runner-node`）
- **Tailscale 账号（推荐，免费 Personal 版即可）**：免费版支持 6 用户、不限个人设备、50 个 Tagged 资源及 Funnel（仅限非商业用途，入站端口限 `443`/`8443`/`10000`，动态带宽限速但跑 MCP 完全够用）
- *备选*：托管在 Cloudflare 的域名 + `cloudflared` 命名隧道（或其他 HTTPS 反代）

### 1. 编译 Rust 核心

```powershell
cargo build --release --manifest-path core/Cargo.toml
$DataRoot = "$env:USERPROFILE\.codex-toolkit\superswarm"
New-Item -ItemType Directory -Force -Path "$DataRoot\bin", "$DataRoot\logs", "$DataRoot\secrets", "$DataRoot\state" | Out-Null
Copy-Item "core\target\release\superswarm-core.exe" "$DataRoot\bin\superswarm-core.exe" -Force
```

> 可选：不改动现有二进制名称 `superswarm-core.exe`，以便直接兼容 `runner-node` 的 `run-in-job` 托管与 `scripts/generate_client_snippet.py`。

### 2. 配置仓外 `$SUPERSWARM_DATA_ROOT/config.toml`

> 注意：`early_close_verified`、`logical_ingress_urls`、`allowed_origins` 等顶层键必须写在首个 `[section]` 之前。

```toml
gateway_port = 18790
control_port = 0
logical_ingress_urls = ["https://<machine>.<tailnet>.ts.net"]
allowed_origins = ["https://gemini.google.com"]
allow_capability_urls = false
early_close_verified = true
# 可选：同一 Google 账号接入多台机器时用于区分名称（默认 "gemini-web-mcp-bridge"）
# mcp_server_name = "gemini-web-mcp-bridge-2"
# 可选：显式指定 Gemini 网页端显示的应用名（不填则自动从 mcp_server_name 转为 Title Case，如 "Gemini Web Mcp Bridge 2"）
# mcp_app_name = "Gemini Web Mcp Bridge 2"

[gemini_defaults]
model = "carbon"
mode = "task"

[runner]
runner_id = "runner-main-1"
machine_role = "training"
runner_token = "<通过 pool_manage(action='pair_runner') 获取>"
# 若本机未装 Chrome，可指定系统 Edge 可执行文件路径：
# chrome_path = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
min_avail_ram_mb = 3584
max_browser_pages = 2
keep_warm_slots = 1
idle_browser_close_sec = 300
local_bridge_port = 19890
prefer_ipv4 = true

[[slots]]
slot_id = "gemini-1"
provider = "gemini_web"
cdp_port = 19230
keep_warm = true
```

### 3. 启动网关与 Tailscale Funnel

Rust 核心网关本身已在 `core/src/gateway.rs` 内置严格路径白名单（仅放行 `/mcp`、`/oauth/*`、`/.well-known/*`、`/runner/v1/*`，其余路径如 `/v1/*` 一律返回 `404`），因此可直接用 Tailscale Funnel 转发至 `127.0.0.1:18790`：

```powershell
# 1) 登录 Tailscale（首次需在管理后台启用 Funnel 与 HTTPS 证书）
tailscale login

# 2) 将本机 18790 暴露为永久公网 HTTPS 地址（跨重启保持）
tailscale funnel --bg 18790
tailscale funnel status

# 3) 启动 Rust 核心网关
$env:SUPERSWARM_DATA_ROOT = "$env:USERPROFILE\.codex-toolkit\superswarm"
& "$env:SUPERSWARM_DATA_ROOT\bin\superswarm-core.exe" serve
```

> **提示**：
> - `tailscale funnel status` 输出的 `https://<machine>.<tailnet>.ts.net` 即为应填入 `config.toml` 中 `logical_ingress_urls` 的地址。
> - **系统代理 / TUN 用户注意**：若 Tailscale 客户端提示 `Network map response timeout` 或 `Out of sync`，通常是本地代理接管了控制面流量；在代理规则中将 `tailscaled.exe`、`*.tailscale.io`、`*.ts.net`、`100.64.0.0/10` 设为 `DIRECT` 直连即可。
> - **备选方案（Cloudflare 命名隧道）**：若更偏好自有域名，可参考 [`scripts/cloudflared-config.example.yml`](scripts/cloudflared-config.example.yml) 仅放行白名单路径，其余兜底 `http_status:404`，再运行 `cloudflared tunnel --protocol http2 --config "$env:SUPERSWARM_DATA_ROOT\cloudflared-config.yml" run <TUNNEL_NAME>`。

验证公网隔离（应分别返回 `200` / `200` / `404`）：

```powershell
curl.exe -sS -o NUL -w "local=%{http_code}`n" http://127.0.0.1:18790/.well-known/oauth-protected-resource
curl.exe -4 -sS -o NUL -w "public=%{http_code}`n" https://<machine>.<tailnet>.ts.net/.well-known/oauth-protected-resource
curl.exe -4 -sS -o NUL -w "private_blocked=%{http_code}`n" https://<machine>.<tailnet>.ts.net/v1/health
```

### 4. 接入本机 AI 客户端（`stdio`）

```powershell
python scripts/generate_client_snippet.py --probe
```

将输出的 JSON（Antigravity / Claude Code / Windsurf）或 TOML（Codex）片段写入对应客户端配置并重启客户端即可加载 6 个本地工具。

### 5. 注册 Gemini 槽位、配对执行器并完成一次性授权

1. 在本机 AI 客户端依次调用：
   - `pool_manage(action="add_account", principal_id="gemini-1", provider="gemini_web", queue="gemini_slot_1", scopes=["read","work"], soft_cap=5, hard_cap=15)`
   - `pool_manage(action="pair_runner", runner_id="runner-main-1", machine_role="training", slots=["gemini-1"])`（保存返回的 `runner_token` 到 `config.toml`）
   - `pool_manage(action="issue_oauth_otp", principal_id="gemini-1")`（获取一次性审批密码，默认 30 分钟有效）
2. 在 `runner-node/` 安装依赖并启动一次性登录窗口：
   ```powershell
   cd runner-node
   npm install --no-package-lock
   node ./src/cli.mjs login-slot gemini-1
   ```
3. 在弹出的浏览器窗口登录 Google 并打开 `https://gemini.google.com/apps`，点击添加自定义远程 MCP，填入 `https://<machine>.<tailnet>.ts.net/mcp`（Client ID / Secret 留空走 DCR），走 OAuth 输入上一步 OTP 完成绑定，并**将全部 12 项工具权限设为「始终允许」**（刷新复核）。
4. 启动常驻执行器：
   ```powershell
   node ./src/cli.mjs run
   ```

### 6. 多机使用说明

- **独立访问第二台机器的本地文件**：在机器 2 上拉取仓库并重复上述部署，登录同一 Tailscale 账号启用 Funnel 即可获得第二个 `ts.net` 地址；若两台机器关联到**同一个 Google 账号**，在机器 2 的 `config.toml` 顶层设置 `mcp_server_name = "gemini-web-mcp-bridge-2"`（自动对应网页名 `Gemini Web Mcp Bridge 2`），不会互串确认卡。
- **仅把第二台机器当额外浏览器节点**：无需新注册 MCP 或开 Funnel，在主机调 `pair_runner` 后把机器 2 的 `runner-node` 指向主机现有的 `ts.net` 地址即可。
- **经由一台机器访问另一台机器的文件**：无需新注册 MCP，直接通过 Tailscale 内网（SMB/NFS）挂载目录并在 `swarm_spawn.workspace.root_path` 指向挂载路径。

---

## 测试验证

### Rust 核心测试

```powershell
cd core
cargo check --bins --lib
cargo test --lib
```

### Node 执行器测试

```powershell
cd runner-node
npm test
```

> 说明：本 fork 已移除了流式测速（`probe-speed` / `speed_probes` / `sample_report`）相关模块与测试。真实 Job Object 强杀测试（`门禁 ②`）在缺少 `.NET csc.exe` 或系统 Chrome 时会自动跳过。

---

## 安全与隐私边界

- 所有运行状态、密钥（Windows DPAPI / 系统密钥链）、OAuth 注册、Chrome Profile、`chat_url`、任务工作区与附件均保存在仓外 `$SUPERSWARM_DATA_ROOT`，严禁提交至仓库。
- `runner-node` 永不监听公网端口，仅通过认证 HTTPS 主动出站拉单；出站请求内置隐私断言，拦截 `chat_url`、用户路径与邮箱泄露。
- 涉及外部 `workspace` 访问时，必须在 `swarm_spawn` 显式指定绝对路径、`access`（`ro`/`rw`）与 `allowed_globs` / `read_globs` / `write_globs`。
- 本机提交前可运行脱敏门禁脚本：`python scripts/check_redaction.py`。
