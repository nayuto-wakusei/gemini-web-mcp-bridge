# Gemini Web MCP Bridge — 隔离浏览器执行器（`runner-node`）

基于 Node.js `>= 24`（ESM）与 `playwright-core` 构建的隔离 Chrome 执行器，负责把本机网关的 Gemini 网页端任务安全派发到独立的 Google Chrome Profile（CDP 端口 `19230..19249`）。

> 本精简版已移除流式测速采样模块（`src/sampling/`、`probe-speed`、`speed_probes`、`sample_report`），仅保留任务派发、原生图片/附件上传、`@Superswarm Mcp` 连接器挂载、早关页巡检、两阶段防双投、物理内存熔断与 Job Object 托管。

## 核心能力

- **纯主动出站认证 HTTPS**：不监听公网端口，仅向 `logical_ingress_urls[]` 发起携带 `Authorization: Bearer` 与 `X-Runner-Id` 的长轮询（IPv4 优先）。
- **隐私不离机**：仅上报匿名 `slot_id`；Chrome 独立 `UserDataDir`、登录 Cookie 与会话网址 `chat_url` 均保存在仓外 `$SUPERSWARM_DATA_ROOT`。
- **可控系统 Chrome**：槽位固定 CDP 端口 `19230..19249`（避让 `9222 / 19222 / 19877 / 19878`），本地回环管理桥绑定 `127.0.0.1:19890..19899`。
- **两阶段防双投门控**：点击发送前先原子落盘 `runner-ledger.json`，再经 `begin_send` 获取持久放行；响应未知时严守 Fail-Closed。
- **资源守护**：低于 `min_avail_ram_mb`（默认 `3584 MiB`）自动暂停拉新单；优先使用 `superswarm-core.exe run-in-job` 托管 Chrome 进程树。

## 常用命令

```powershell
# 安装依赖（仅 playwright-core）
npm install --no-package-lock

# 只读自检
npm run self-check

# 实时物理内存采样
npm run probe-memory

# 一次性人工登录并挂载远程 MCP（退出 CLI 不关闭登录窗）
node ./src/cli.mjs login-slot gemini-1

# 启动常驻执行器
node ./src/cli.mjs run

# 查看本地回环管理桥状态
npm run status

# 运行单元、三断点仿真与内存测试
npm test
```

支持的 CLI 子命令：`run | login-slot <slot_id> | probe-usage [slot_id] | status | probe-memory | self-check`。

## 本地回环管理桥端点（`127.0.0.1:19890..19899`）

| 方法与路径 | 说明 |
|---|---|
| `GET /health` | 存活探针 |
| `GET /status` | 实时内存水位、准入状态、槽位状态 |
| `GET /slots` | 匿名槽位列表 |
| `POST /slots/:slotId/login` | 拉起或复用槽位 Chrome 供人工补登 |
| `POST /slots/:slotId/resume` | 人工处理后恢复槽位 |
| `POST /slots/:slotId/probe-usage` | 按需采集 Gemini 官方用量页 |
| `POST /drain` | 触发优雅排空 |
