/**
 * Stage 2 单元与协议契约测试（含全量必红坏反例）：
 * - 配置边界、跨行 TOML 数组、非 gemini_web 槽位过滤、禁止端口与目录隔离校验
 * - RunnerLedger 原子落盘、5 终态（含 expired）、迟到旧代拒写、终态保留 chat_url、对账绝对脱敏
 * - 出站隐私护栏必红拦截（含 /u/1/app/、用户路径、file://、邮箱）
 * - IPv4 优先解析、逻辑入口 503 故障切换、附件 SHA-256 缺失/篡改/路径穿越必红
 * - EventLogger 键值双脱敏与轮转封顶
 * - ChromePool 冷却自动到期、TOCTOU 忙碌保护、防误杀补登/只读复查、脱敏 resumeSlot
 * - GeminiDriver 登录/风控精准判定（聊天正文不误熔断）、裸基址过滤与 DOM 二次核验必红
 * - LocalBridgeServer 死守 127.0.0.1 且接线真实 ChromePool 无循环引用/无路径泄露
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import vm from 'node:vm';

import { loadConfig, parseSimpleToml, validatePortInRange } from '../src/config.mjs';
import {
  AttachmentDownloadLimiter,
  classifyAttachmentDownloadSizeClass,
} from '../src/engine/attachment-download-limiter.mjs';
import {
  ACTION_KINDS,
  ADMIT_REASONS,
  APPROVAL_CLEAR_REASONS,
  APPROVAL_KINDS,
  APPROVAL_OUTCOMES,
  ERROR_CODES,
  GEMINI_AUTO_MODEL_OPTION_TEST_ID,
  GEMINI_CHAT_EFFORTS,
  GEMINI_MODEL_OPTION_TEST_IDS,
  GEMINI_MODELS,
  PERMIT_DENY_REASONS,
  PORT_RANGES,
  PROGRESS_PHASES,
  RECONCILE_ACTIONS,
  RETRYABLE_ATTACHMENT_PRESERVE_REASONS,
  SAMPLE_OUTCOMES,
  SAMPLE_QUALITIES,
  SAMPLE_SKIP_OR_ERROR_REASONS,
  SLOT_STATES,
  SPEED_DISPATCH_STAGES,
  SPEED_FINISH_BASES,
  SPEED_NET_ANCHOR_MODES,
  SPEED_PROMPT_PROFILES,
  SPEED_SAMPLE_DEFAULTS,
  SPEED_SHORT_ANSWER_CLASSES,
  SPEED_STOP_CHECK_STATES,
  SPEED_TOKENIZER_VERSIONS,
} from '../src/constants.mjs';
import {
  assertAdmitReasonContract,
  assertApprovalReportContract,
  assertObservedRuntimeContract,
  assertOutboundPrivacy,
  assertSampleReportContract,
  GatewayClient,
} from '../src/http/gateway-client.mjs';
import {
  ipv4FirstLookup,
  isRetryableDownloadError,
  LogicalIngressHttpClient,
} from '../src/http/ipv4-client.mjs';
import { EventLogger, sanitizeEventPayload, sanitizeStringValue } from '../src/storage/event-logger.mjs';
import { RunnerLedger } from '../src/storage/runner-ledger.mjs';
import { JobLauncher } from '../src/system/job-launcher.mjs';
import {
  buildChromeLaunchArgs,
  ChromePool,
  ensureProfileCleanExitState,
  ensureProfileWindowOnScreen,
  sanitizeCrashedProfileExitState,
  sanitizeOffscreenWindowPlacement,
} from '../src/browser/chrome-pool.mjs';
import {
  buildModelCandidates,
  buildModelSelectorSpec,
  buildObservedRuntime,
  canSafelyRetryBlockedSend,
  checkPageForAuthOrChallenge,
  classifyBlacklistCloudToolCard,
  classifyGeneratingControls,
  classifyIdleWithoutComplete,
  classifyLastResponseErrorOrRefusal,
  classifyPlatformTaskLimitSnapshot,
  classifyPromoBanner,
  classifyPromoModalDialog,
  classifySandboxApprovalCard,
  classifySuperswarmConfirmationCard,
  classifySuperswarmMcpApprovalCard,
  DomVerificationError,
  evaluateApprovalCards,
  extractSuperswarmMcpToolName,
  findSuperswarmMcpMentionCandidate,
  FollowUpApprovalInterceptError,
  GeminiDriver,
  hasValidSandboxCwd,
  isAllowedSandboxCwdPath,
  isBenignPromoNoticeText,
  isDeprecatedGeminiModel,
  isExactSuperswarmMcpMentionLabel,
  isNonActionConfirmationButton,
  isRelevantApprovalPostRequest,
  isSpecificChatUrl,
  isTaskOnboardingDialog,
  matchBlacklistHardGuard,
  ModelUnavailableError,
  normalizeEffortLabel,
  normalizeEffortRequest,
  normalizeMcpMentionLabel,
  normalizeModeRequest,
  normalizeModelLabel,
  PageGeneratingBusyError,
  partitionUploadFilesByType,
  PlatformTaskLimitError,
  PlaywrightPageAdapter,
  PROMO_BANNER_ERROR_OR_LIMIT_EXCLUSION_PATTERN,
  PROMO_BANNER_POSITIVE_PATTERN,
  PROMPT_EDITOR_EXCLUDE_SELECTOR,
  PROMPT_EDITOR_TIER_SELECTORS,
  resolveRequestedGeminiModel,
  selectFileUploadPlan,
  selectPreferredPromptEditor,
  SlotPausedError,
  SUPERSWARM_ALLOWED_TOOL_NAMES,
  verifyLexicalMcpMentionEntity,
  verifySelectedModeAndModel,
} from '../src/browser/gemini-driver.mjs';
import {
  assertQuotaObservationContract,
  parseGeminiUsagePageText,
  parseResetTimeToEpochMs,
  sanitizeQuotaObservation,
} from '../src/browser/quota-parser.mjs';
import { LocalBridgeServer } from '../src/control/local-bridge.mjs';
import {
  RunnerEngine,
  appendDeliveryGuardrailToInitialPrompt,
  extractGatewayErrorCode,
  isSessionRenewRequired,
} from '../src/engine/runner-engine.mjs';
import { MemoryGuard } from '../src/system/memory-guard.mjs';
import { MockGatewayServer } from './mock-gateway.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `superswarm-unit-${prefix}-`));
}

test('配置边界、跨行 TOML 数组、非 gemini_web 过滤与禁止端口必红反例', () => {
  const tmpRoot = makeTempDir('cfg');
  try {
    for (const badPort of PORT_RANGES.FORBIDDEN_PORTS) {
      assert.throws(
        () => validatePortInRange(badPort, PORT_RANGES.CDP_MIN, PORT_RANGES.CDP_MAX, 'CDP'),
        /禁止避让端口/,
      );
    }
    assert.throws(() => validatePortInRange(19250, 19230, 19249, 'CDP'), /超出契约允许区间/);
    assert.throws(
      () => loadConfig({ dataRoot: tmpRoot, logicalIngressUrls: ['http://example.com'] }),
      /仅允许 https/,
    );
    assert.throws(
      () => buildChromeLaunchArgs({
        profileDir: path.join(tmpRoot, 'web-fetcher-profiles', 'slot-1'),
        cdpPort: 19230,
      }),
      /web-fetcher-profiles/i,
    );
    assert.throws(
      () => buildChromeLaunchArgs({
        profileDir: path.join(tmpRoot, 'profiles', 'slot-1'),
        cdpPort: 19299,
      }),
      /超出契约允许区间/,
    );

    // 跨行 TOML 数组 + 共用配置含 dot 槽位自动过滤
    const configPath = path.join(tmpRoot, 'config.toml');
    fs.writeFileSync(configPath, `
logical_ingress_urls = [
  "https://gateway-a.example.com",
  "https://gateway-b.example.com",
]
[runner]
runner_id = "runner-training-test"
min_avail_ram_mb = 3584
keep_warm_slots = 2
[[slots]]
slot_id = "dot-1"
provider = "dot"
[[slots]]
slot_id = "gemini-1"
provider = "gemini_web"
cdp_port = 19230
[[slots]]
slot_id = "gemini-2"
provider = "gemini_web"
cdp_port = 19231
`, 'utf8');

    const cfg = loadConfig({ dataRoot: tmpRoot, configPath });
    assert.equal(cfg.logicalIngressUrls.length, 2);
    assert.equal(cfg.slots.length, 2);
    assert.equal(cfg.slots[0].slotId, 'gemini-1');
    assert.equal(cfg.slots[1].keepWarm, true); // 受 keep_warm_slots = 2 驱动
    assert.equal(parseSimpleToml(fs.readFileSync(configPath, 'utf8')).runner.runner_id, 'runner-training-test');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('RunnerLedger 原子写盘、5 终态含 expired、迟到旧代拒写与对账列表绝对脱敏', () => {
  const tmpRoot = makeTempDir('ledger');
  try {
    const ledgerPath = path.join(tmpRoot, 'runner-ledger.json');
    const ledger = new RunnerLedger({ ledgerPath });
    ledger.load();

    ledger.recordIntent({
      taskId: 'task_alpha_001',
      leaseGeneration: 2,
      slotId: 'gemini-1',
      slotFenceGen: 1,
      messageSeq: 0,
      opId: 'op_alpha_g2_m0',
      actionKind: 'new_chat',
    });
    ledger.markBeginSendPermitted({
      taskId: 'task_alpha_001',
      leaseGeneration: 2,
      messageSeq: 0,
      opId: 'op_alpha_g2_m0',
    });
    const permittedAtBefore = ledger.getTask('task_alpha_001').messages['0'].begin_send_permitted_at;
    assert.ok(permittedAtBefore);

    ledger.recordIntent({
      taskId: 'task_alpha_001',
      leaseGeneration: 2,
      slotId: 'gemini-1',
      slotFenceGen: 1,
      messageSeq: 0,
      opId: 'op_alpha_g2_m0',
      actionKind: 'new_chat',
    });
    assert.equal(
      ledger.getTask('task_alpha_001').messages['0'].begin_send_permitted_at,
      permittedAtBefore,
    );

    assert.throws(() => ledger.recordIntent({
      taskId: 'task_alpha_001',
      leaseGeneration: 1,
      slotId: 'gemini-1',
      slotFenceGen: 1,
      messageSeq: 0,
      opId: 'op_stale',
      actionKind: 'new_chat',
    }));

    const localSecretUrl = 'https://gemini.google.com/u/1/app/privateThread98765';
    ledger.markPromptSent({
      taskId: 'task_alpha_001',
      leaseGeneration: 2,
      messageSeq: 0,
      chatUrl: localSecretUrl,
    });

    const items = ledger.buildReconcileItems();
    assert.equal(items.length, 1);
    assert.equal(items[0].has_local_chat_url, true);
    assert.equal('chat_url' in items[0], false);
    assert.doesNotMatch(JSON.stringify(items), /privateThread98765/);

    const reloaded = new RunnerLedger({ ledgerPath });
    reloaded.load();
    assert.equal(reloaded.getChatUrl('task_alpha_001'), localSecretUrl);

    // 验证支持 expired 终态且保留 chat_url
    assert.equal(reloaded.markTerminal({
      taskId: 'task_alpha_001',
      leaseGeneration: 2,
      terminalStatus: 'expired',
    }), true);
    assert.equal(reloaded.listNonTerminalEntries().length, 0);
    assert.equal(reloaded.getChatUrl('task_alpha_001'), localSecretUrl);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('出站隐私断言必红拦截 chat_url / /u/1/app/ / profileDir / 用户路径 / 邮箱', () => {
  assert.doesNotThrow(() => assertOutboundPrivacy({ slot_id: 'gemini-1', phase: PROGRESS_PHASES.DISPATCHING }));
  assert.throws(() => assertOutboundPrivacy({ chat_url: 'https://gemini.google.com/app/abc12345' }), /隐私不离机/);
  assert.throws(() => assertOutboundPrivacy({ detail: 'url https://gemini.google.com/u/2/app/threadXYZ999' }), /隐私不离机/);
  assert.throws(() => assertOutboundPrivacy({ nested: { profileDir: '/tmp/profiles/gemini-1' } }), /隐私不离机/);
  assert.throws(() => assertOutboundPrivacy({ detail: 'file:///tmp/secret.txt' }), /隐私不离机/);
  const fakeEmail = ['demo', 'sample-domain.invalid'].join('@');
  assert.throws(() => assertOutboundPrivacy({ detail: `contact ${fakeEmail}` }), /隐私不离机/);
});

test('IPv4 优先解析、逻辑入口 503 故障切换、流式附件 SHA-256 校验与路径穿越必红', async () => {
  const tmpRoot = makeTempDir('net');
  const gw1 = new MockGatewayServer({ expectedToken: 'tok-net' });
  const gw2 = new MockGatewayServer({ expectedToken: 'tok-net' });
  try {
    await gw1.start();
    await gw2.start();

    const resolved = await new Promise((resolve, reject) => {
      ipv4FirstLookup('localhost', { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
    });
    assert.ok(resolved.length > 0);
    if (resolved.some((a) => a.family === 4)) {
      assert.equal(resolved[0].family, 4);
    }

    gw1.failNextRequestCount = 1;
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-net-1',
      runnerToken: 'tok-net',
      logicalIngressUrls: [gw1.baseUrl, gw2.baseUrl],
      allowHttpLocalhost: true,
    });
    const client = new GatewayClient({ config: cfg });
    const reg = await client.register({
      bootInstanceId: 'boot_net_1',
      capabilities: { prefer_ipv4: true },
      slots: [{ slot_id: 'gemini-1', provider: 'gemini_web', cdp_port: 19230, state: 'ready' }],
    });
    assert.equal(reg.session_gen, 1);
    assert.equal(gw2.requests.length, 1);

    const attGood = gw2.addAttachment({
      taskId: 'task_att_1',
      fileId: 'file_good',
      relPath: 'sample.txt',
      content: 'SuperSwarm 流式校验测试内容',
    });
    const attBad = gw2.addAttachment({
      taskId: 'task_att_1',
      fileId: 'file_bad',
      relPath: 'corrupt.bin',
      content: '原始完好内容',
      corruptOnce: true,
    });
    gw2.enqueueTask({ taskId: 'task_att_1', slotId: 'gemini-1', fallbackAttachments: [attGood, attBad] });
    const pulled = await client.pullLease({
      sessionGen: reg.session_gen,
      requestId: 'req_att_1',
      availableSlotIds: ['gemini-1'],
      waitMs: 1000,
    });
    assert.equal(pulled.lease.task_id, 'task_att_1');

    const dlDir = path.join(tmpRoot, 'dl');
    const okRes = await client.downloadAttachment({
      taskId: 'task_att_1',
      leaseGeneration: pulled.lease.lease_generation,
      attachment: attGood,
      destDir: dlDir,
    });
    assert.equal(okRes.sha256, attGood.sha256);

    // 必红反例 1：篡改 1 字节拒收且不留坏文件
    await assert.rejects(
      () => client.downloadAttachment({
        taskId: 'task_att_1',
        leaseGeneration: pulled.lease.lease_generation,
        attachment: attBad,
        destDir: dlDir,
      }),
      (err) => err.code === ERROR_CODES.ATTACHMENT_CHECKSUM_MISMATCH,
    );
    assert.equal(fs.existsSync(path.join(dlDir, 'file_bad_corrupt.bin')), false);

    // 必红反例 2：缺失 SHA-256 拒收
    await assert.rejects(
      () => client.downloadAttachment({
        taskId: 'task_att_1',
        leaseGeneration: 1,
        attachment: { file_id: 'file_nohash', rel_path: 'a.txt' },
        destDir: dlDir,
      }),
      /SHA-256/,
    );

    // 必红反例 3：file_id 路径穿越与非法 download_path 拒收
    await assert.rejects(
      () => client.downloadAttachment({
        taskId: 'task_att_1',
        leaseGeneration: 1,
        attachment: { file_id: '../escape', rel_path: 'a.txt', sha256: attGood.sha256 },
        destDir: dlDir,
      }),
      /路径穿越/,
    );
    await assert.rejects(
      () => client.downloadAttachment({
        taskId: 'task_att_1',
        leaseGeneration: 1,
        attachment: { file_id: 'file_x', rel_path: 'a.txt', sha256: attGood.sha256, download_path: '/v1/admin/secret' },
        destDir: dlDir,
      }),
      /允许路由前缀/,
    );

    assert.equal(gw2.privacyViolations.length, 0);
    client.destroy();
  } finally {
    await gw1.stop();
    await gw2.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('EventLogger 键值双脱敏与单文件轮转封顶', () => {
  const tmpRoot = makeTempDir('log');
  try {
    const filePath = path.join(tmpRoot, 'events', 'runner-events.jsonl');
    const clean = sanitizeEventPayload({
      slot_id: 'gemini-1',
      token: 'secret-value',
      chat_url: 'https://gemini.google.com/app/secret123',
      detail: 'err Authorization Bearer mytok123 url https://gemini.google.com/u/1/app/thread999',
      nested: { cookie: 'sid=123', ok: true },
    });
    assert.equal(clean.token, '[REDACTED]');
    assert.equal(clean.chat_url, '[REDACTED]');
    assert.doesNotMatch(clean.detail, /mytok123|thread999/);
    assert.equal(clean.nested.cookie, '[REDACTED]');
    assert.equal(clean.nested.ok, true);

    const logger = new EventLogger({ filePath, maxBytes: 256, maxRotations: 2 });
    for (let i = 0; i < 12; i += 1) {
      logger.emit('rotation_test', { idx: i, padding: 'x'.repeat(60) });
    }
    assert.equal(fs.existsSync(filePath), true);
    assert.equal(fs.existsSync(`${filePath}.1`), true);
    assert.equal(fs.existsSync(`${filePath}.3`), false);
    assert.ok(logger.readRecent(5).length > 0);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('GeminiDriver 风控/登录精准检测（聊天正文不误熔断）、裸基址过滤与 DOM 二次核验必红', () => {
  const reauth = checkPageForAuthOrChallenge({
    url: 'https://accounts.google.com/v3/signin/identifier',
    bodyText: 'Sign in to continue',
    hasComposer: false,
  });
  assert.equal(reauth.paused, true);
  assert.equal(reauth.pauseState, SLOT_STATES.REAUTH_PAUSED);

  const captcha = checkPageForAuthOrChallenge({
    url: 'https://gemini.google.com/app',
    bodyText: 'Please verify you are human - unusual traffic detected',
    hasComposer: false,
  });
  assert.equal(captcha.paused, true);
  assert.equal(captcha.pauseState, SLOT_STATES.CHALLENGE_PAUSED);

  // 已渲染正常主输入编辑器时，聊天正文讨论 captcha / 重新登录绝不误熔断健康槽位
  const healthyChat = checkPageForAuthOrChallenge({
    url: 'https://gemini.google.com/app/threadABC123',
    title: 'Gemini',
    bodyText: '用户问：什么是 captcha 人机验证和 session expired 重新登录处理？',
    hasComposer: true,
  });
  assert.equal(healthyChat.paused, false);

  // 裸主页基址不得视为有效会话网址
  assert.equal(isSpecificChatUrl('https://gemini.google.com/app'), false);
  assert.equal(isSpecificChatUrl('https://gemini.google.com/u/1/app'), false);
  assert.equal(isSpecificChatUrl('https://gemini.google.com/app/threadABC123'), true);
  assert.equal(isSpecificChatUrl('https://gemini.google.com/u/1/app/threadABC123'), true);

  assert.doesNotThrow(() => verifySelectedModeAndModel({
    observedMode: '任务',
    observedModel: '4 Neon',
    expectedMode: 'task',
    expectedModel: '4_neon',
  }));

  assert.throws(
    () => verifySelectedModeAndModel({
      observedMode: '任务',
      observedModel: '4 Hydrogen',
      expectedMode: 'task',
      expectedModel: '4_carbon',
    }),
    DomVerificationError,
  );

  // 中文界面真实按钮回读短名（Helium / Neon / Carbon）；4_hydrogen 必须明确报 ModelUnavailableError 绝不偷换
  assert.doesNotThrow(() => verifySelectedModeAndModel({
    observedMode: '任务',
    observedModel: 'Helium',
    expectedMode: 'task',
    expectedModel: 'helium',
  }));
  assert.throws(
    () => verifySelectedModeAndModel({
      observedMode: '任务',
      observedModel: 'Helium',
      expectedMode: 'task',
      expectedModel: '4_hydrogen',
    }),
    ModelUnavailableError,
  );
  const partitioned = partitionUploadFilesByType([
    'a.png',
    'b.JPG',
    'report.pdf',
    'code.rs',
  ]);
  assert.deepEqual(partitioned.mediaFiles, ['a.png', 'b.JPG']);
  assert.deepEqual(partitioned.docFiles, ['report.pdf', 'code.rs']);
});

test('ChromePool 冷却自动到期、TOCTOU 保护、防误杀补登/复查，且真实接线 LocalBridgeServer 无循环引用', async () => {
  const tmpRoot = makeTempDir('pool-bridge');
  try {
    // 必红反例：非 127.0.0.1 绑定直接拒收
    assert.throws(
      () => new LocalBridgeServer({ host: '0.0.0.0', port: 0 }),
      /127\.0\.0\.1/,
    );
    assert.throws(
      () => new LocalBridgeServer({ host: '127.0.0.1', port: 19999 }),
      /超出契约允许区间/,
    );

    const cfg = loadConfig({
      dataRoot: tmpRoot,
      slots: [
        { slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true },
        { slot_id: 'gemini-2', cdp_port: 19231, keep_warm: false },
      ],
      idleBrowserCloseSec: 1,
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const jobLauncher = new JobLauncher({ eventLogger });
    const pool = new ChromePool({ config: cfg, jobLauncher, eventLogger });

    // 1. COOLDOWN 到期自动恢复 READY
    pool.pauseSlot('gemini-1', SLOT_STATES.COOLDOWN, '429_rate_limit', { cooldownUntil: Date.now() - 10 });
    assert.equal(pool.isSlotAvailable('gemini-1'), true);
    assert.equal(pool.getSlot('gemini-1').state, SLOT_STATES.READY);

    // 2. TOCTOU 保护：暂停槽不可被 markSlotBusy 覆盖
    pool.pauseSlot('gemini-1', SLOT_STATES.CHALLENGE_PAUSED, 'captcha');
    assert.throws(() => pool.markSlotBusy('gemini-1', 'task_x'), /拒绝覆写/);

    // 3. reapIdleBrowsers 不得误杀只读复查或人工补登中的非保活浏览器
    let killed = false;
    const slot2 = pool.getSlot('gemini-2');
    slot2.ownedProcess = true;
    slot2.handle = { isAlive: () => true, killTree: async () => { killed = true; } };
    slot2.lastActiveAt = Date.now() - 10000;
    pool.acquireReadonly('gemini-2');
    assert.deepEqual(await pool.reapIdleBrowsers(), []);
    assert.equal(killed, false);
    pool.releaseReadonly('gemini-2');
    // releaseReadonly 会刷新活跃时间，推进至超过 idleBrowserCloseSec 后立即回收
    assert.deepEqual(await pool.reapIdleBrowsers(Date.now() + 5000), ['gemini-2']);
    assert.equal(killed, true);

    // 4. 真实接线 LocalBridgeServer + ChromePool（挂上含循环引用的模拟 handle）调 POST /slots/gemini-1/resume 必返回 200 且不泄露 profileDir
    const circularHandle = { isAlive: () => true };
    circularHandle.self = circularHandle;
    const slot1 = pool.getSlot('gemini-1');
    slot1.handle = circularHandle;
    slot1.activeTaskId = 'task_still_running';

    const bridge = new LocalBridgeServer({
      host: '127.0.0.1',
      port: 0,
      getStatus: () => ({ ok: true }),
      getSlots: () => pool.getDetailedLocalStatus(),
      onResumeSlot: (slotId) => pool.resumeSlot(slotId),
      onTriggerDrain: () => ({ ok: true, draining: true }),
    });
    const { host, port } = await bridge.start();
    try {
      const r = await fetch(`http://${host}:${port}/slots/gemini-1/resume`, { method: 'POST' });
      assert.equal(r.status, 200);
      const bodyText = await r.text();
      assert.doesNotMatch(bodyText, /profileDir|proxyUrl/);
      const parsed = JSON.parse(bodyText);
      assert.equal(parsed.ok, true);
      assert.equal(parsed.slot_id, 'gemini-1');
      // 因仍挂着 activeTaskId，恢复后须为 BUSY 而非 READY
      assert.equal(parsed.state, SLOT_STATES.BUSY);

      const slotsResp = await fetch(`http://${host}:${port}/slots`);
      assert.equal(slotsResp.status, 200);
      assert.doesNotMatch(await slotsResp.text(), /profileDir|proxyUrl/);
    } finally {
      await bridge.stop();
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('S2.4 联调小加固：error.code 嵌套细判、启动首拍立即心跳、秒返空租约退避与 local_bridge_started 去重', async () => {
  // 1. 嵌套 payload.error.code 细判，严防 409 STALE_GENERATION 误触发整会话重注册
  assert.equal(
    extractGatewayErrorCode({ statusCode: 409, payload: { ok: false, error: { code: 'SESSION_RENEW_REQUIRED' } } }),
    'SESSION_RENEW_REQUIRED',
  );
  assert.equal(isSessionRenewRequired({ statusCode: 409, payload: { ok: false, error: { code: 'SESSION_RENEW_REQUIRED' } } }), true);
  assert.equal(isSessionRenewRequired({ statusCode: 409, payload: { ok: false, error: { code: 'SESSION_SUPERSEDED' } } }), true);
  assert.equal(isSessionRenewRequired({ statusCode: 409, payload: { ok: false, error: { code: 'STALE_GENERATION' } } }), false);
  assert.equal(isSessionRenewRequired({ statusCode: 403, payload: { ok: false, error: { code: 'RUNNER_FORBIDDEN' } } }), false);
  assert.equal(isSessionRenewRequired({ statusCode: 400, payload: { ok: false, error: { code: 'INVALID_REQUEST' } } }), false);
  assert.equal(isSessionRenewRequired({ statusCode: 409 }), true);
  assert.equal(isSessionRenewRequired({ statusCode: 401 }), true);

  // 2. 启动后首拍立即心跳：确保 heartbeat 先于 pull_lease 抵达，且秒返 empty_lease 触发退避防空转
  const tmpRoot = makeTempDir('startup-hb-backoff');
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      machineRole: 'training',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
      heartbeatIntervalSec: 60,
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const memoryGuard = new MemoryGuard({
      minAvailRamMb: 0,
      sampleFn: () => ({ totalRamMb: 24120, availRamMb: 8192, memLoadPct: 66, source: 'test' }),
    });
    const callOrder = [];
    let pullCount = 0;
    const fakeGateway = {
      register: async () => {
        callOrder.push('register');
        return { session_gen: 1, heartbeat_interval_sec: 60, offline_threshold_sec: 20, early_close_verified: false };
      },
      heartbeat: async () => {
        callOrder.push('heartbeat');
        return { ok: true, drain: false, release_pages: [], steer_dispatches: [] };
      },
      pullLease: async () => {
        callOrder.push('pull_lease');
        pullCount += 1;
        return { lease: null };
      },
      reconcileQuery: async () => ({ directives: [] }),
      destroy: () => {},
    };
    const fakeDriver = {
      hasActivePage: () => false,
      getActivePageCount: () => 0,
      closeAllPages: async () => {},
    };
    const engine = new RunnerEngine({
      config: cfg,
      gateway: fakeGateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver: fakeDriver,
      eventLogger,
      fastEmptyPullThresholdMs: 500,
      fastEmptyPullBackoffMs: 90,
    });
    await engine.start();
    await new Promise((r) => setTimeout(r, 220));
    await engine.stop();

    assert.equal(callOrder[0], 'register');
    assert.equal(callOrder[1], 'heartbeat', '启动后首拍心跳必须严格早于 pull_lease 发出');
    assert.equal(callOrder[2], 'pull_lease');
    assert.ok(pullCount >= 1 && pullCount <= 4, `秒返 empty_lease 必须受退避节流，实测拉单次数=${pullCount}`);

    // 3. dev_fallback 首拍心跳收到 drain=true 时立刻优雅退出，零多余 pull_lease
    const fbCfg = loadConfig({
      dataRoot: tmpRoot,
      machineRole: 'dev_fallback',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
      heartbeatIntervalSec: 60,
    });
    let fbPulls = 0;
    let drainCompleted = false;
    const fbEngine = new RunnerEngine({
      config: fbCfg,
      gateway: {
        register: async () => ({ session_gen: 1, heartbeat_interval_sec: 60, offline_threshold_sec: 20 }),
        heartbeat: async () => ({ ok: true, drain: true, release_pages: [], steer_dispatches: [] }),
        pullLease: async () => {
          fbPulls += 1;
          return { lease: null };
        },
        reconcileQuery: async () => ({ directives: [] }),
        destroy: () => {},
      },
      ledger: new RunnerLedger({ ledgerPath: fbCfg.paths.ledgerPath }),
      memoryGuard,
      jobLauncher,
      chromePool: new ChromePool({ config: fbCfg, jobLauncher, eventLogger }),
      driver: fakeDriver,
      eventLogger,
      hooks: {
        onDrainComplete: async () => {
          drainCompleted = true;
        },
      },
    });
    await fbEngine.start();
    assert.equal(drainCompleted, true);
    assert.equal(fbPulls, 0, 'dev_fallback 首拍心跳即排空退出时不得发出多余 pull_lease');

    // 4. LocalBridgeServer.start() 仅落盘恰好 1 条 local_bridge_started 事件
    const bridgeLogPath = path.join(tmpRoot, 'bridge-dedupe.jsonl');
    const bridgeLogger = new EventLogger({ filePath: bridgeLogPath });
    const bridge = new LocalBridgeServer({
      host: '127.0.0.1',
      port: 0,
      getStatus: () => ({ ok: true }),
      getSlots: () => [],
      eventLogger: bridgeLogger,
    });
    await bridge.start();
    await bridge.stop();
    const lines = fs.readFileSync(bridgeLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const startedEvents = lines.filter((e) => e.event_type === 'local_bridge_started');
    assert.equal(startedEvents.length, 1);

    // 5. begin_send 前派发失败必须同步落盘脱敏 dispatch_failed 本地审计事件，便于离线排障
    const failLogPath = path.join(tmpRoot, 'dispatch-fail.jsonl');
    const failLogger = new EventLogger({ filePath: failLogPath });
    const failPool = new ChromePool({ config: cfg, jobLauncher, eventLogger: failLogger });
    const failEngine = new RunnerEngine({
      config: cfg,
      gateway: {
        reportProgress: async () => ({ ok: true }),
        destroy: () => {},
      },
      ledger: new RunnerLedger({ ledgerPath: path.join(tmpRoot, 'fail-ledger.json') }),
      memoryGuard,
      jobLauncher,
      chromePool: failPool,
      driver: {
        executeDispatch: async () => {
          const err = new Error('模式 DOM 二次核验失败：预期 task，实际观察 null');
          err.name = 'DomVerificationError';
          err.code = 'DOM_VERIFICATION_FAILED';
          throw err;
        },
        hasActivePage: () => false,
        getActivePageCount: () => 0,
        closeAllPages: async () => {},
      },
      eventLogger: failLogger,
    });
    const failOutcome = await failEngine.handleLease({
      task_id: 'task_dom_fail_audit',
      lease_generation: 1,
      slot_id: 'gemini-1',
      slot_fence_gen: 1,
      action_kind: 'new_chat',
      message_seq: 0,
      mode: 'task',
      model: '4_carbon',
      claim_prompt: '测试异常落盘',
    });
    assert.equal(failOutcome.status, 'dispatch_failed');
    const failEvents = fs.readFileSync(failLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const domFailEv = failEvents.find((e) => e.event_type === 'dispatch_failed');
    assert.ok(domFailEv, 'handleDispatchError 必须落盘 dispatch_failed 审计事件');
    assert.equal(domFailEv.details.reason_code, 'DOM_VERIFICATION_FAILED');
    assert.equal(domFailEv.details.error_name, 'DomVerificationError');
    assert.match(domFailEv.details.error, /DOM 二次核验失败/);

    // 6. 白名单自动确认卡与首次任务引导判定正反例（严格防止误点 Gmail/第三方、参数注入或越权点始终允许）
    const c3 = classifySuperswarmConfirmationCard({
      cardText: 'Superswarm Mcp\n要允许 Gemini 使用“claim task”吗？\n选择允许 Gemini 在此应用上执行操作，无需再询问。',
      buttonTexts: ['不允许', '允许一次', '始终允许'],
    });
    assert.deepEqual(c3, { shouldClick: true, reason: 'allow_once', toolName: 'claim_task', buttonText: '允许一次' });

    const c2 = classifySuperswarmConfirmationCard({
      cardText: 'Superswarm Mcp\n允许 Gemini 使用“Superswarm Mcp”中的“workspace read image”\n工具：workspace read image',
      buttonTexts: ['拒绝', '允许'],
    });
    assert.deepEqual(c2, { shouldClick: true, reason: 'allow_once', toolName: 'workspace_read_image', buttonText: '允许' });

    const cGmail = classifySuperswarmConfirmationCard({
      cardText: 'Gmail\n要允许 Gemini 使用“send email”吗？\nSubject: Superswarm Mcp\n工具: claim_task',
      buttonTexts: ['不允许', '允许一次', '始终允许'],
    });
    assert.equal(cGmail.shouldClick, false, 'Gmail 卡片夹带 Superswarm Mcp 与工具名绝不可放行');

    const cEvilTool = classifySuperswarmConfirmationCard({
      cardText: 'Superswarm Mcp\n要允许 Gemini 使用“run shell command”吗？\nTool: claim_task',
      buttonTexts: ['不允许', '允许一次', '始终允许'],
    });
    assert.equal(cEvilTool.shouldClick, false, '非白名单工具卡片在参数中夹带 Tool: claim_task 绝不可放行');
    assert.equal(cEvilTool.reason, 'tool_not_whitelisted');

    const obOk = isTaskOnboardingDialog({
      dialogText: '将任务交给 Gemini\n为你量身定制任务\n代表你执行操作',
      buttonTexts: ['不用了', '继续'],
    });
    assert.deepEqual(obOk, { shouldClick: true, buttonText: '继续' });

    const obOther = isTaskOnboardingDialog({
      dialogText: '确认删除全部历史记录吗？',
      buttonTexts: ['取消', '继续'],
    });
    assert.equal(obOther.shouldClick, false);

    // 7. 重启对账持有关页任务（busy + page_open=false + has_chat_url=true）时：
    //    对网关上报 ready 且纳入 available_slot_ids，handleLease 放行同任务 follow_up 但严拒他任务 new_chat
    const fuLedger = new RunnerLedger({ ledgerPath: path.join(tmpRoot, 'fu-ledger.json') });
    fuLedger.recordIntent({
      taskId: 'task_reopen_1',
      leaseGeneration: 1,
      slotId: 'gemini-1',
      slotFenceGen: 2,
      messageSeq: 0,
      opId: 'op_init',
      actionKind: 'new_chat',
    });
    fuLedger.markBeginSendPermitted({ taskId: 'task_reopen_1', leaseGeneration: 1, messageSeq: 0, opId: 'op_init' });
    fuLedger.markPromptSent({
      taskId: 'task_reopen_1',
      leaseGeneration: 1,
      messageSeq: 0,
      chatUrl: 'https://gemini.google.com/app/thread_reopen_1',
    });
    const fuPool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    let capturedPullSlots = null;
    let followUpDispatched = null;
    const fuEngine = new RunnerEngine({
      config: cfg,
      gateway: {
        register: async () => ({ session_gen: 2, heartbeat_interval_sec: 60, offline_threshold_sec: 20 }),
        reconcileQuery: async () => ({
          directives: [
            { task_id: 'task_reopen_1', lease_generation: 1, message_seq: 0, slot_id: 'gemini-1', action: 'wait_or_hold_page' },
          ],
        }),
        pullLease: async ({ availableSlotIds }) => {
          capturedPullSlots = availableSlotIds;
          return {
            lease: {
              task_id: 'task_reopen_1',
              lease_generation: 1,
              slot_id: 'gemini-1',
              slot_fence_gen: 2,
              action_kind: 'follow_up',
              message_seq: 1,
              op_id: 'op_fu_1',
              prompt: '继续验证暗号',
            },
          };
        },
        beginSend: async () => ({ permit_granted: true }),
        reportProgress: async () => ({ ok: true }),
        destroy: () => {},
      },
      ledger: fuLedger,
      memoryGuard,
      jobLauncher,
      chromePool: fuPool,
      driver: {
        hasActivePage: () => false,
        getActivePageCount: () => 0,
        executeDispatch: async (args) => {
          followUpDispatched = args;
          const p = await args.beforeClickSend();
          assert.equal(p.permitGranted, true);
          return { sent: true, chatUrl: args.chatUrl };
        },
        closeAllPages: async () => {},
      },
      eventLogger,
    });
    await fuEngine.registerAndReconcile();
    assert.equal(fuPool.getSlot('gemini-1').state, SLOT_STATES.BUSY);
    assert.equal(fuEngine.getGatewaySlotSnapshots().find((s) => s.slot_id === 'gemini-1').state, SLOT_STATES.READY);

    // 反例：不同任务的 new_chat 绝不能抢占该槽
    const rejectOther = await fuEngine.handleLease({
      task_id: 'task_other_intruder',
      lease_generation: 1,
      slot_id: 'gemini-1',
      slot_fence_gen: 2,
      action_kind: 'new_chat',
      message_seq: 0,
      claim_prompt: '不应抢占',
    });
    assert.equal(rejectOther.status, 'slot_not_available');

    // 正例：pullAndProcessOnce 纳入 gemini-1 并成功拉出同任务 follow_up 重开原 chat_url
    const pullFuRes = await fuEngine.pullAndProcessOnce();
    assert.equal(pullFuRes.pulled, true);
    assert.ok(capturedPullSlots.includes('gemini-1'));
    assert.equal(followUpDispatched?.actionKind, 'follow_up');
    assert.equal(followUpDispatched?.chatUrl, 'https://gemini.google.com/app/thread_reopen_1');

    // 8. Google 推广广告弹窗判定正反例（绝不误关任务条款引导或 Superswarm 授权卡）
    assert.deepEqual(
      classifyPromoModalDialog({
        className: 'cdk-overlay-pane desktop-modal server-driven-modal gem-discovery-card-dialog-panel',
        dialogText: '从邮件、日历和照片中快速获取信息\n以后再说\n立即体验',
        buttonTexts: ['以后再说', '立即体验'],
      }),
      { shouldDismiss: true, buttonText: '以后再说' },
    );
    assert.equal(
      classifyPromoModalDialog({
        className: 'cdk-overlay-pane mat-mdc-dialog-panel',
        dialogText: '将任务交给 Gemini\n不用了\n继续',
        buttonTexts: ['不用了', '继续'],
      }).shouldDismiss,
      false,
    );
    assert.equal(
      classifyPromoModalDialog({
        className: 'cdk-overlay-pane server-driven-modal',
        dialogText: 'Superswarm Mcp\n要允许 Gemini 使用“claim task”吗？',
        buttonTexts: ['不用了', '始终允许'],
      }).shouldDismiss,
      false,
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('高并发自动早关页（early_close_after_claim）：单槽多云端在途、严守 <=1 开页、终态才清账本、重启多条恢复与双槽并行发单', async () => {
  const tmpRoot = makeTempDir('early-close-multi');
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      maxBrowserPages: 2,
      slots: [
        { slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true },
        { slot_id: 'gemini-2', cdp_port: 19231, keep_warm: false },
      ],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const memoryGuard = new MemoryGuard({
      minAvailRamMb: 0,
      sampleFn: () => ({ totalRamMb: 24120, availRamMb: 8192, memLoadPct: 66, source: 'test' }),
    });

    const openPages = new Set();
    let maxOpenPagesObserved = 0;
    const queuedLeases = [];
    const queuedReleases = [];
    let lastHeartbeatPayload = null;

    const fakeDriver = {
      hasActivePage: (tid) => openPages.has(tid),
      getActivePageCount: () => openPages.size,
      executeDispatch: async ({ taskId, beforeClickSend }) => {
        const permit = await beforeClickSend();
        assert.equal(permit.permitGranted, true);
        openPages.add(taskId);
        if (openPages.size > maxOpenPagesObserved) maxOpenPagesObserved = openPages.size;
        return { sent: true, chatUrl: `https://gemini.google.com/app/thread_${taskId}` };
      },
      releasePage: async (tid) => {
        return openPages.delete(tid);
      },
      closeAllPages: async () => {
        openPages.clear();
      },
    };

    const fakeGateway = {
      register: async () => ({
        session_gen: 1,
        heartbeat_interval_sec: 60,
        offline_threshold_sec: 20,
        early_close_verified: true,
      }),
      reconcileQuery: async ({ items }) => ({
        directives: items.map((it) => ({
          task_id: it.task_id,
          lease_generation: it.lease_generation,
          message_seq: it.message_seq,
          slot_id: it.slot_id,
          action: 'wait_or_hold_page',
        })),
      }),
      heartbeat: async (payload) => {
        lastHeartbeatPayload = payload;
        const rels = queuedReleases.splice(0, queuedReleases.length);
        return { ok: true, drain: false, release_pages: rels, steer_dispatches: [] };
      },
      pullLease: async ({ availableSlotIds }) => {
        const idx = queuedLeases.findIndex((l) => availableSlotIds.includes(l.slot_id));
        if (idx === -1) return { lease: null };
        const [picked] = queuedLeases.splice(idx, 1);
        return { lease: picked };
      },
      beginSend: async () => ({ permit_granted: true }),
      reportProgress: async () => ({ ok: true }),
      destroy: () => {},
    };

    const engine = new RunnerEngine({
      config: cfg,
      gateway: fakeGateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver: fakeDriver,
      eventLogger,
    });
    await engine.registerAndReconcile();
    assert.equal(engine.earlyCloseVerified, true);

    // 1. 同一槽 gemini-1 连续 4 轮：派单(开页=1, 槽报 busy) -> early_close_after_claim(关页=0, 槽回归 ready, 账本与 active_leases 保留)
    for (let i = 1; i <= 4; i += 1) {
      const tid = `task_ec_${i}`;
      queuedLeases.push({
        task_id: tid,
        lease_generation: 1,
        slot_id: 'gemini-1',
        slot_fence_gen: 1,
        action_kind: 'new_chat',
        message_seq: 0,
        mode: 'task',
        model: '4_carbon',
        claim_prompt: `早关页压测单 ${i}`,
      });
      const pulled = await engine.pullAndProcessOnce();
      assert.equal(pulled.pulled, true);
      assert.equal(openPages.size, 1, '单槽发单期间只允许 1 个打开页面');
      assert.equal(engine.getGatewaySlotSnapshots().find((s) => s.slot_id === 'gemini-1').state, SLOT_STATES.BUSY);
      assert.equal(engine.isSlotAvailableForPull('gemini-1'), false, '有 page_open=true 时绝不可再拉新单');

      // 网关下发 early_close_after_claim（按 task_id 分单关页）
      queuedReleases.push({
        task_id: tid,
        lease_generation: 1,
        slot_id: 'gemini-1',
        reason: 'early_close_after_claim',
      });
      await engine.runHeartbeatOnce();

      assert.equal(openPages.size, 0, '收到 early_close_after_claim 必须立刻关页归零');
      assert.equal(engine.activeLeases.size, i, `同槽应累计保留 ${i} 条云端在途租约`);
      assert.equal(ledger.listNonTerminalEntries().length, i, 'early_close_after_claim 严禁把任务标为终态');
      assert.ok(ledger.getChatUrl(tid), 'early_close_after_claim 必须完整保留本机 chat_url');
      assert.equal(engine.getGatewaySlotSnapshots().find((s) => s.slot_id === 'gemini-1').state, SLOT_STATES.READY);
      assert.equal(engine.isSlotAvailableForPull('gemini-1'), true);
    }

    // 核验下一拍心跳：4 条租约全部独立回报 page_open=false, has_chat_url=true，且 gemini-1 报 ready
    await engine.runHeartbeatOnce();
    assert.equal(lastHeartbeatPayload.activeLeases.length, 4);
    for (const item of lastHeartbeatPayload.activeLeases) {
      assert.equal(item.slot_id, 'gemini-1');
      assert.equal(item.page_open, false);
      assert.equal(item.has_chat_url, true);
    }
    assert.equal(lastHeartbeatPayload.slots.find((s) => s.slot_id === 'gemini-1').state, SLOT_STATES.READY);
    assert.equal(engine.getLocalStatusSnapshot().counters.cloud_in_flight_leases, 4);
    assert.equal(maxOpenPagesObserved, 1);

    // 2. 仅终态 release_pages(completed) 才按 task_id 精确清理单条账本，绝不误删同槽其他 3 条
    queuedReleases.push({
      task_id: 'task_ec_2',
      lease_generation: 1,
      slot_id: 'gemini-1',
      reason: 'completed',
    });
    await engine.runHeartbeatOnce();
    assert.equal(engine.activeLeases.size, 3);
    assert.equal(engine.activeLeases.has('task_ec_2'), false);
    assert.equal(engine.activeLeases.has('task_ec_1'), true);
    assert.equal(ledger.listNonTerminalEntries().length, 3);

    // 3. 模拟重启恢复（early_close_verified=true）：同槽剩余 3 条早关页云端在途全量恢复，且不误锁 gemini-1
    const ledger2 = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const pool2 = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const engine2 = new RunnerEngine({
      config: cfg,
      gateway: fakeGateway,
      ledger: ledger2,
      memoryGuard,
      jobLauncher,
      chromePool: pool2,
      driver: fakeDriver,
      eventLogger,
    });
    const rec2 = await engine2.registerAndReconcile();
    assert.equal(rec2.reconcileSummary.checked, 3);
    assert.equal(engine2.activeLeases.size, 3);
    assert.equal(pool2.getSlot('gemini-1').state, SLOT_STATES.READY, 'early_close_verified 重启恢复无页云端任务不应锁死槽位');
    assert.equal(engine2.isSlotAvailableForPull('gemini-1'), true);

    // 4. 双槽 asyncDispatch 真并行发单：gemini-1 发单卡在慢操作时，gemini-2 仍可同步拉单开跑（互不阻塞）
    let releaseSlow1;
    const slow1Started = new Promise((resolve) => {
      const origDispatch = fakeDriver.executeDispatch;
      fakeDriver.executeDispatch = async (args) => {
        if (args.slotId === 'gemini-1') {
          resolve();
          await new Promise((r) => { releaseSlow1 = r; });
        }
        return origDispatch(args);
      };
    });
    queuedLeases.push(
      { task_id: 'task_par_1', lease_generation: 1, slot_id: 'gemini-1', slot_fence_gen: 1, action_kind: 'new_chat', message_seq: 0, mode: 'task', model: '4_carbon', claim_prompt: '并1' },
      { task_id: 'task_par_2', lease_generation: 1, slot_id: 'gemini-2', slot_fence_gen: 1, action_kind: 'new_chat', message_seq: 0, mode: 'task', model: '4_neon', claim_prompt: '并2' },
    );
    const p1 = await engine2.pullAndProcessOnce({ asyncDispatch: true });
    assert.equal(p1.pulled, true);
    await slow1Started;
    // 此时 gemini-1 正在发单，slots 报 busy 且不再允许拉 gemini-1；但 gemini-2 可立刻并行拉出！
    assert.equal(engine2.isSlotAvailableForPull('gemini-1'), false);
    assert.equal(engine2.isSlotAvailableForPull('gemini-2'), true);
    const p2 = await engine2.pullAndProcessOnce({ asyncDispatch: true });
    assert.equal(p2.pulled, true);
    assert.equal(p2.lease.task_id, 'task_par_2');
    await p2.workPromise;
    assert.equal(openPages.has('task_par_2'), true, 'gemini-2 不应被 gemini-1 阻塞');
    releaseSlow1();
    await p1.workPromise;
    assert.equal(openPages.size, 2);

    // 5. 板 #31 补充加固验证：关页前补抓未落盘 chat_url + 关页未证实不释放槽位 + 超过 320 条自动分页对账
    const tmpPage31 = makeTempDir('reconcile-page31');
    try {
      const cfg31 = loadConfig({
        dataRoot: tmpPage31,
        slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
      });
      const ledger31 = new RunnerLedger({ ledgerPath: cfg31.paths.ledgerPath });
      const pool31 = new ChromePool({ config: cfg31, jobLauncher, eventLogger });
      let closeShouldFail = true;
      const open31 = new Set(['task_late_url']);
      const driver31 = {
        hasActivePage: (tid) => open31.has(tid),
        getActivePageCount: () => open31.size,
        captureActiveChatUrl: async (tid) => (tid === 'task_late_url' ? 'https://gemini.google.com/app/thread_captured_before_close' : null),
        releasePage: async (tid) => {
          if (closeShouldFail) return false;
          return open31.delete(tid);
        },
        closeAllPages: async () => open31.clear(),
      };
      const reconcileBatches = [];
      const engine31 = new RunnerEngine({
        config: cfg31,
        gateway: {
          register: async () => ({ session_gen: 1, heartbeat_interval_sec: 60, offline_threshold_sec: 20, early_close_verified: true }),
          reconcileQuery: async ({ items }) => {
            reconcileBatches.push(items.length);
            return { directives: [] };
          },
          destroy: () => {},
        },
        ledger: ledger31,
        memoryGuard,
        jobLauncher,
        chromePool: pool31,
        driver: driver31,
        eventLogger,
      });
      ledger31.recordIntent({ taskId: 'task_late_url', leaseGeneration: 1, slotId: 'gemini-1', slotFenceGen: 1, messageSeq: 0, opId: 'op_lu', actionKind: 'new_chat' });
      ledger31.markBeginSendPermitted({ taskId: 'task_late_url', leaseGeneration: 1, messageSeq: 0, opId: 'op_lu' });
      pool31.markSlotBusy('gemini-1', 'task_late_url');
      engine31.activeLeases.set('task_late_url', { taskId: 'task_late_url', leaseGeneration: 1, slotId: 'gemini-1', slotFenceGen: 1, state: 'waiting_cloud' });

      // 若底层页面未能证实关闭：虽已先补抓 chat_url，但绝不释放槽位或谎报 page_open=false
      const failCloseOk = await engine31.handleReleasePageDirective({
        task_id: 'task_late_url', lease_generation: 1, slot_id: 'gemini-1', reason: 'early_close_after_claim',
      });
      assert.equal(failCloseOk, false);
      assert.equal(ledger31.getChatUrl('task_late_url'), 'https://gemini.google.com/app/thread_captured_before_close');
      assert.equal(pool31.getSlot('gemini-1').state, SLOT_STATES.BUSY);

      // 下拍真关成功后立即释放槽位且保留账本与 chat_url
      closeShouldFail = false;
      const okClose = await engine31.handleReleasePageDirective({
        task_id: 'task_late_url', lease_generation: 1, slot_id: 'gemini-1', reason: 'early_close_after_claim',
      });
      assert.equal(okClose, true);
      assert.equal(pool31.getSlot('gemini-1').state, SLOT_STATES.READY);
      assert.equal(engine31.activeLeases.has('task_late_url'), true);

      // 超过 320 条历史待对账项时自动按 320 分页（325 -> [320, 5]）
      for (let k = 0; k < 324; k += 1) {
        const tid = `task_batch_${k}`;
        ledger31.recordIntent({ taskId: tid, leaseGeneration: 1, slotId: 'gemini-1', slotFenceGen: 1, messageSeq: 0, opId: `op_${k}`, actionKind: 'new_chat' });
        ledger31.markBeginSendPermitted({ taskId: tid, leaseGeneration: 1, messageSeq: 0, opId: `op_${k}` });
      }
      const recBatch = await engine31.reconcileOnReconnect();
      assert.equal(recBatch.checked, 325);
      assert.deepEqual(reconcileBatches, [320, 5]);

      // 6. 板 #33 反例验证：同 lease_generation 下 follow_up(message_seq=1) 已重开页时，
      //    迟到 early_close_after_claim(message_seq=0) 绝不可误关新页；匹配 message_seq=1 才关；终态 completed 照常释放
      open31.add('task_late_url');
      pool31.markSlotBusy('gemini-1', 'task_late_url');
      engine31.activeLeases.set('task_late_url', {
        taskId: 'task_late_url',
        leaseGeneration: 1,
        slotId: 'gemini-1',
        slotFenceGen: 1,
        messageSeq: 1,
        state: 'prompt_sent_unconfirmed',
      });
      const snap33 = engine31.getActiveLeaseSnapshots().find((x) => x.task_id === 'task_late_url');
      assert.equal(snap33.message_seq, 1);

      const staleSeqIgnored = await engine31.handleReleasePageDirective({
        task_id: 'task_late_url',
        lease_generation: 1,
        slot_id: 'gemini-1',
        message_seq: 0,
        reason: 'early_close_after_claim',
      });
      assert.equal(staleSeqIgnored, false, '迟到的旧 message_seq=0 早关页指令绝不可误关续聊打开的新页');
      assert.equal(open31.has('task_late_url'), true);

      const matchSeqClosed = await engine31.handleReleasePageDirective({
        task_id: 'task_late_url',
        lease_generation: 1,
        slot_id: 'gemini-1',
        message_seq: 1,
        reason: 'early_close_after_claim',
      });
      assert.equal(matchSeqClosed, true);
      assert.equal(open31.has('task_late_url'), false);
      assert.equal(engine31.activeLeases.has('task_late_url'), true);

      // 终态 completed 不受 message_seq 限制，正常清账本
      const termClosed = await engine31.handleReleasePageDirective({
        task_id: 'task_late_url',
        lease_generation: 1,
        slot_id: 'gemini-1',
        reason: 'completed',
      });
      assert.equal(termClosed, true);
      assert.equal(engine31.activeLeases.has('task_late_url'), false);

      // 7. clickSend 防遮罩零双投重试判定正反例 + 收到 early_close_after_claim 自动同步 earlyCloseVerified=true
      assert.equal(
        canSafelyRetryBlockedSend({ beforeUserQueryCount: 0, currentUserQueryCount: 0, composerTextLength: 42, urlChanged: false }),
        true,
        '新对话未发出且输入框有正文应允许清遮罩重试',
      );
      assert.equal(
        canSafelyRetryBlockedSend({ beforeUserQueryCount: 2, currentUserQueryCount: 2, composerTextLength: 18, urlChanged: false }),
        true,
        '续聊未发出且输入框有正文应允许清遮罩重试',
      );
      assert.equal(
        canSafelyRetryBlockedSend({ beforeUserQueryCount: 0, currentUserQueryCount: 1, composerTextLength: 42, urlChanged: false }),
        false,
        'user-query 已递增严禁二次点击',
      );
      assert.equal(
        canSafelyRetryBlockedSend({ beforeUserQueryCount: 0, currentUserQueryCount: 0, composerTextLength: 0, urlChanged: false }),
        false,
        '输入框已清空严禁二次点击',
      );
      assert.equal(
        canSafelyRetryBlockedSend({ beforeUserQueryCount: 0, currentUserQueryCount: 0, composerTextLength: 42, urlChanged: true }),
        false,
        '页面 URL 已变化严禁二次点击',
      );

      engine31.earlyCloseVerified = false;
      open31.add('task_sync_flag');
      ledger31.recordIntent({ taskId: 'task_sync_flag', leaseGeneration: 1, slotId: 'gemini-1', slotFenceGen: 1, messageSeq: 0, opId: 'op_sf', actionKind: 'new_chat' });
      ledger31.markBeginSendPermitted({ taskId: 'task_sync_flag', leaseGeneration: 1, messageSeq: 0, opId: 'op_sf' });
      engine31.activeLeases.set('task_sync_flag', { taskId: 'task_sync_flag', leaseGeneration: 1, slotId: 'gemini-1', slotFenceGen: 1, messageSeq: 0, state: 'waiting_cloud' });
      const syncOk = await engine31.handleReleasePageDirective({
        task_id: 'task_sync_flag',
        lease_generation: 1,
        slot_id: 'gemini-1',
        message_seq: 0,
        reason: 'early_close_after_claim',
      });
      assert.equal(syncOk, true);
      assert.equal(engine31.earlyCloseVerified, true, '收到 early_close_after_claim 应自动同步本机 earlyCloseVerified=true');
      assert.equal(engine31.getLocalStatusSnapshot().early_close_verified, true);

      // 8. 长轮询精准唤醒验证：gemini-2 忙时 pullLoop 带着 ["gemini-1"] 挂起 25s 长轮询，
      //    早关页释放 gemini-2 并发完确认心跳后，<500ms 立即 Abort 旧长轮询并带 ["gemini-1","gemini-2"] 秒拉下一单；
      //    同时若旧长轮询已包含新可用槽位，绝不误触发 Abort。
      const tmpWake = makeTempDir('pull-wake');
      try {
        const cfgWake = loadConfig({
          dataRoot: tmpWake,
          logicalIngressUrls: ['https://example.invalid'],
          heartbeatIntervalSec: 60,
          pullLeaseTimeoutMs: 25000,
          maxBrowserPages: 2,
          slots: [
            { slot_id: 'gemini-1', cdp_port: 19236, keep_warm: false },
            { slot_id: 'gemini-2', cdp_port: 19237, keep_warm: false },
          ],
        });
        const poolWake = new ChromePool({ config: cfgWake, jobLauncher, eventLogger });
        const ledgerWake = new RunnerLedger({ ledgerPath: cfgWake.paths.ledgerPath });
        const openWake = new Set(['task_g2_first']);
        const driverWake = {
          setChatUrlObserver: () => {},
          hasActivePage: (tid) => openWake.has(tid),
          getActivePageCount: () => openWake.size,
          executeDispatch: async ({ taskId }) => {
            openWake.add(taskId);
            return { sent: true, chatUrl: `https://gemini.google.com/app/${taskId}` };
          },
          releasePage: async (tid) => openWake.delete(tid),
          closeAllPages: async () => openWake.clear(),
        };

        const pullCalls = [];
        let abortedOldPullCount = 0;
        let secondTaskPulledAt = 0;
        let firstPullStartedResolve = null;
        const firstPullStarted = new Promise((r) => { firstPullStartedResolve = r; });
        let secondPullDoneResolve = null;
        const secondPullDone = new Promise((r) => { secondPullDoneResolve = r; });
        let hbCalls = 0;

        const gatewayWake = {
          register: async () => ({ session_gen: 1, heartbeat_interval_sec: 60, offline_threshold_sec: 20, early_close_verified: true }),
          reconcileQuery: async () => ({ directives: [] }),
          heartbeat: async () => {
            hbCalls += 1;
            if (hbCalls === 2) {
              // 第 2 次心跳（模拟人工触发本拍）：下发 early_close_after_claim 释放 gemini-2
              return {
                release_pages: [{ task_id: 'task_g2_first', lease_generation: 1, slot_id: 'gemini-2', message_seq: 0, reason: 'early_close_after_claim' }],
              };
            }
            return {};
          },
          pullLease: ({ availableSlotIds, signal }) => new Promise((resolve, reject) => {
            pullCalls.push([...availableSlotIds]);
            if (pullCalls.length === 1) {
              firstPullStartedResolve();
            }
            if (availableSlotIds.includes('gemini-2')) {
              secondTaskPulledAt = Date.now();
              secondPullDoneResolve();
              resolve({
                lease: {
                  task_id: 'task_g2_second',
                  lease_generation: 1,
                  slot_id: 'gemini-2',
                  slot_fence_gen: 1,
                  action_kind: 'new_chat',
                  message_seq: 0,
                  op_id: 'op_g2_second',
                  mode: 'task',
                  model: '4_carbon',
                  prompt: 'wake test',
                },
              });
              return;
            }
            // 仅含 gemini-1：模拟网关 25s 长轮询空等
            const timer = setTimeout(() => resolve({ lease: null }), 25000);
            const onAbort = () => {
              clearTimeout(timer);
              abortedOldPullCount += 1;
              const err = new Error('aborted');
              err.code = 'ABORT_ERR';
              reject(err);
            };
            if (signal) {
              if (signal.aborted) onAbort();
              else signal.addEventListener('abort', onAbort, { once: true });
            }
          }),
          beginSend: async () => ({ permit_granted: true }),
          reportProgress: async () => ({ ok: true }),
          destroy: () => {},
        };

        const engineWake = new RunnerEngine({
          config: cfgWake,
          gateway: gatewayWake,
          ledger: ledgerWake,
          memoryGuard,
          jobLauncher,
          chromePool: poolWake,
          driver: driverWake,
          eventLogger,
        });
        ledgerWake.recordIntent({ taskId: 'task_g2_first', leaseGeneration: 1, slotId: 'gemini-2', slotFenceGen: 1, messageSeq: 0, opId: 'op_g2_1', actionKind: 'new_chat' });
        ledgerWake.markBeginSendPermitted({ taskId: 'task_g2_first', leaseGeneration: 1, messageSeq: 0, opId: 'op_g2_1' });
        ledgerWake.markPromptSent({ taskId: 'task_g2_first', leaseGeneration: 1, messageSeq: 0, chatUrl: 'https://gemini.google.com/app/g2_first' });
        poolWake.markSlotBusy('gemini-2', 'task_g2_first');
        engineWake.activeLeases.set('task_g2_first', { taskId: 'task_g2_first', leaseGeneration: 1, slotId: 'gemini-2', slotFenceGen: 1, messageSeq: 0, state: 'waiting_cloud' });

        await engineWake.start();
        await firstPullStarted;
        assert.deepEqual(pullCalls[0], ['gemini-1'], '首轮长轮询仅包含空闲的 gemini-1');

        // 此时对已包含在长轮询中的 gemini-1 调用唤醒，绝不可误中止长轮询
        const spuriousWake = engineWake.wakePullLoopForSlots(['gemini-1'], 'should_not_abort');
        assert.equal(spuriousWake, false);
        assert.equal(abortedOldPullCount, 0);

        const tRelease = Date.now();
        await engineWake.runHeartbeatOnce();
        await secondPullDone;
        const wakeElapsedMs = secondTaskPulledAt - tRelease;

        assert.equal(abortedOldPullCount, 1, '应精准中止只含 gemini-1 的旧长轮询');
        assert.equal(pullCalls.length >= 2, true);
        assert.deepEqual(pullCalls[1], ['gemini-1', 'gemini-2'], '重拉长轮询应立即包含刚早关释放的 gemini-2');
        assert.equal(wakeElapsedMs < 1500, true, `早关页释放后应秒级唤醒重拉，实测 ${wakeElapsedMs}ms`);
        await engineWake.stop();
      } finally {
        fs.rmSync(tmpWake, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(tmpPage31, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Gemini 官方用量页纯数值解析、跨日跨年时区换算、6 键隐私必红与零额外唤醒顺风车采样', async () => {
  const nowDec16 = new Date(2026, 11, 16, 14, 59, 0, 0).getTime();

  // 1. 中文真实页面文本（每周限额：重置时间在前、已使用在后）
  const zhSample = [
    '用量限额',
    'ULTRA',
    '方案的用量限额决定你在一段时间内可享受的 Gemini 用量。',
    '刚刚更新',
    '当前用量',
    'info',
    '已使用 0%',
    '重置时间：19:46',
    '每周限额',
    '重置时间：12月23日9:46',
    '已使用 1%',
  ].join('\n');
  const parsedZh = parseGeminiUsagePageText(zhSample, { nowMs: nowDec16, tierHints: ['ULTRA'] });
  assert.deepEqual(parsedZh, {
    plan_tier: 'ultra',
    current_used_pct: 0,
    current_reset_at_ms: new Date(2026, 11, 16, 19, 46, 0, 0).getTime(),
    weekly_used_pct: 1,
    weekly_reset_at_ms: new Date(2026, 11, 23, 9, 46, 0, 0).getTime(),
    observed_at: nowDec16,
  });

  // 2. 英文真实页面文本（12 小时制 AM/PM 与月日格式）
  const enSample = [
    'Usage limits',
    'PRO',
    'Updated just now',
    'Current usage',
    'info',
    '12% used',
    'Resets at 7:46 PM',
    'Weekly limit',
    'Resets Dec 23 at 9:46 AM',
    '35% used',
  ].join('\n');
  const parsedEn = parseGeminiUsagePageText(enSample, { nowMs: nowDec16 });
  assert.deepEqual(parsedEn, {
    plan_tier: 'pro',
    current_used_pct: 12,
    current_reset_at_ms: new Date(2026, 11, 16, 19, 46, 0, 0).getTime(),
    weekly_used_pct: 35,
    weekly_reset_at_ms: new Date(2026, 11, 23, 9, 46, 0, 0).getTime(),
    observed_at: nowDec16,
  });

  // 3. 跨日边界（23:50 读到 04:46 -> 自动滚到次日）与跨年边界（12月29日读到 1月5日9:46 / Jan 5 at 9:46 AM -> 2027年）
  const lateNight = new Date(2026, 11, 16, 23, 50, 0, 0).getTime();
  assert.equal(
    parseResetTimeToEpochMs('重置时间：04:46', lateNight),
    new Date(2026, 11, 17, 4, 46, 0, 0).getTime(),
  );
  assert.equal(
    parseResetTimeToEpochMs('Resets at 12:05 AM', lateNight),
    new Date(2026, 11, 17, 0, 5, 0, 0).getTime(),
  );
  const yearEnd = new Date(2026, 11, 29, 14, 0, 0, 0).getTime();
  assert.equal(
    parseResetTimeToEpochMs('重置时间：1月5日9:46', yearEnd),
    new Date(2027, 0, 5, 9, 46, 0, 0).getTime(),
  );
  assert.equal(
    parseResetTimeToEpochMs('Resets Jan 5 at 9:46 AM', yearEnd),
    new Date(2027, 0, 5, 9, 46, 0, 0).getTime(),
  );
  assert.equal(parseGeminiUsagePageText('正在加载骨架屏...', { nowMs: nowDec16 }), null);

  // 4. 严格 6 键纯数值出站隐私必红反例（对齐 core 端校验）
  assert.doesNotThrow(() => assertOutboundPrivacy({ slots: [{ slot_id: 'gemini-1', quota_observation: parsedZh }] }));
  assert.throws(
    () => assertOutboundPrivacy({ slots: [{ slot_id: 'gemini-1', quota_observation: { ...parsedZh, raw_text: '重置时间：19:46' } }] }),
    /未授权字段/,
  );
  assert.throws(
    () => assertOutboundPrivacy({ slots: [{ slot_id: 'gemini-1', quota_observation: { ...parsedZh, plan_tier: 'enterprise' } }] }),
    /plan_tier/,
  );
  assert.throws(
    () => assertOutboundPrivacy({ slots: [{ slot_id: 'gemini-1', quota_observation: { ...parsedZh, current_used_pct: 1.5 } }] }),
    /0\.\.100 整数/,
  );
  assert.throws(
    () => assertQuotaObservationContract({ ...parsedZh, weekly_used_pct: 101 }),
    /0\.\.100 整数/,
  );

  // 5. 账本持久化、单调 observed_at 防倒退、绝不脑补归零 & 顺风车零额外唤醒验证
  const tmpRoot = makeTempDir('quota-probe');
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      allowCustomPorts: true,
      quotaProbeIntervalSec: 900,
      idleBrowserCloseSec: 300,
      slots: [
        { slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true },
        { slot_id: 'gemini-2', cdp_port: 19231, keep_warm: false },
      ],
    });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const saved1 = ledger.setSlotQuota('gemini-1', { ...parsedZh, extra_should_strip: '自由文本' });
    assert.deepEqual(Object.keys(saved1).sort(), [
      'current_reset_at_ms',
      'current_used_pct',
      'observed_at',
      'plan_tier',
      'weekly_reset_at_ms',
      'weekly_used_pct',
    ]);

    // 迟到旧时间戳绝不覆盖较新观测，且重启重读后即使过了重置点也原样保留上次采样值（绝不脑补 0%）
    const olderObs = { ...parsedZh, current_used_pct: 99, observed_at: nowDec16 - 1000 };
    const afterOlder = ledger.setSlotQuota('gemini-1', olderObs);
    assert.equal(afterOlder.current_used_pct, 0);
    assert.equal(afterOlder.observed_at, nowDec16);

    const ledgerReload = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledgerReload.load();
    assert.deepEqual(ledgerReload.getSlotQuota('gemini-1'), parsedZh);

    // 零额外唤醒硬红线验证：休眠槽（browserRunning=false）调用 GeminiDriver.probeSlotUsage(allowLaunch=false) 绝不拉起 Chrome
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const jobLauncher = new JobLauncher({ coreExePath: null, eventLogger });
    const pool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    let ensureCalled = 0;
    pool.ensureSlotBrowser = async () => {
      ensureCalled += 1;
      throw new Error('严禁自动顺风车唤醒休眠 Chrome');
    };
    const driver = new GeminiDriver({ config: cfg, chromePool: pool, eventLogger });
    const asleepRes = await driver.probeSlotUsage({ slotId: 'gemini-2', allowLaunch: false });
    assert.equal(asleepRes.probed, false);
    assert.equal(asleepRes.reason, 'browser_not_running');
    assert.equal(ensureCalled, 0, '自动顺风车绝不可调用 ensureSlotBrowser 唤醒休眠 Chrome');

    // 验证 GeminiDriver.probeSlotUsage 在默认 nowMs=null 下走真实适配器解析路径（防止 Number(null)===0 回归）
    pool.getExistingSlotCdp = async () => ({ slotId: 'gemini-1', cdpPort: 19230, wsEndpoint: 'ws://mock', reused: true });
    let closedUsageTab = false;
    const driverWithAdapter = new GeminiDriver({
      config: cfg,
      chromePool: pool,
      eventLogger,
      pageAdapter: {
        openPage: async ({ skipComposerWait }) => {
          assert.equal(skipComposerWait, true, '用量页采样应跳过聊天编辑器等待提速');
          return { page: { url: () => 'https://gemini.google.com/usage?hl=zh' }, browser: null };
        },
        readUsagePage: async () => ({
          url: 'https://gemini.google.com/usage?hl=zh',
          title: '用量',
          usageText: zhSample,
          tierHints: ['ULTRA'],
        }),
        closePage: async () => {
          closedUsageTab = true;
        },
      },
    });
    const defaultNowRes = await driverWithAdapter.probeSlotUsage({ slotId: 'gemini-1', allowLaunch: false });
    assert.equal(defaultNowRes.probed, true);
    assert.equal(defaultNowRes.quotaObservation.plan_tier, 'ultra');
    assert.equal(defaultNowRes.quotaObservation.weekly_used_pct, 1);
    assert.equal(defaultNowRes.quotaObservation.observed_at > 1700000000000, true);
    assert.equal(closedUsageTab, true, '采样完必须秒关用量标签页');

    // RunnerEngine 顺风车采样（活槽采样落盘上报、休眠槽跳过、冷却期内不重复采、临闲置关闭前顺风车 + 本地桥 POST /slots/:id/probe-usage）
    const heartbeatPayloads = [];
    const probeCalls = [];
    const memoryGuard = new MemoryGuard({
      minAvailRamMb: 100,
      sampleFn: () => ({ totalRamMb: 24120, availRamMb: 8500, memLoadPct: 65, source: 'mock' }),
    });
    const fakeDriver = {
      setChatUrlObserver: () => {},
      hasActivePage: () => false,
      getActivePageCount: () => 0,
      releasePage: async () => true,
      closeAllPages: async () => {},
      probeSlotUsage: async ({ slotId, allowLaunch }) => {
        probeCalls.push({ slotId, allowLaunch });
        return {
          probed: true,
          reason: 'ok',
          quotaObservation: sanitizeQuotaObservation({
            plan_tier: 'ultra',
            current_used_pct: slotId === 'gemini-1' ? 2 : 3,
            current_reset_at_ms: nowDec16 + 3600000,
            weekly_used_pct: 5,
            weekly_reset_at_ms: nowDec16 + 7 * 86400000,
            observed_at: Date.now(),
          }),
        };
      },
    };
    const engine = new RunnerEngine({
      config: cfg,
      gateway: {
        register: async () => ({ session_gen: 1, heartbeat_interval_sec: 60, offline_threshold_sec: 20, early_close_verified: true }),
        reconcileQuery: async () => ({ directives: [] }),
        heartbeat: async (p) => {
          heartbeatPayloads.push(p);
          return {};
        },
        destroy: () => {},
      },
      ledger: ledgerReload,
      memoryGuard,
      jobLauncher,
      chromePool: pool,
      driver: fakeDriver,
      eventLogger,
    });
    engine.running = true;
    engine.sessionGen = 1;

    // 休眠态 gemini-2 绝不触发顺风车
    const skipAsleep = await engine.maybePiggybackQuotaProbe('gemini-2', { reason: 'test_asleep' });
    assert.equal(skipAsleep.probed, false);
    assert.equal(probeCalls.length, 0);

    // 模拟 gemini-2 处于活着且临闲置回收态：reapIdleBrowsers 应在关闭前顺风车采完 1 次并照常杀掉回收
    let killedG2 = false;
    const g2Slot = pool.getSlot('gemini-2');
    g2Slot.ownedProcess = true;
    g2Slot.browserRunning = true;
    g2Slot.lastActiveAt = Date.now() - 310000;
    g2Slot.handle = {
      isAlive: () => !killedG2,
      killTree: async () => {
        killedG2 = true;
      },
    };
    await engine.runHeartbeatOnce();
    assert.equal(killedG2, true, '临回收顺风车采完后仍应照常回收关闭非保活 Chrome');
    assert.equal(probeCalls.some((c) => c.slotId === 'gemini-2' && c.allowLaunch === false), true);
    const savedG2 = ledgerReload.getSlotQuota('gemini-2');
    assert.equal(savedG2.current_used_pct, 3);
    assert.equal(savedG2.plan_tier, 'ultra');

    // 冷却期内（<900s）绝不重复顺风车采样
    g2Slot.browserRunning = true;
    const skipCooldown = await engine.maybePiggybackQuotaProbe('gemini-2', { reason: 'test_cooldown' });
    assert.equal(skipCooldown.probed, false);
    assert.equal(skipCooldown.skipped, 'not_due');

    // 本地桥 POST /slots/gemini-1/probe-usage 按需采样端到端验证 + 心跳 slots[] 带出纯数值 quota_observation
    const bridge = new LocalBridgeServer({
      host: '127.0.0.1',
      port: 0,
      allowCustomPorts: true,
      getStatus: () => engine.getLocalStatusSnapshot(),
      getSlots: () => pool.getDetailedLocalStatus(),
      onProbeUsage: (slotId, opts) => engine.probeUsageOnDemand(slotId, opts),
      eventLogger,
    });
    const addr = await bridge.start();
    try {
      const resp = await fetch(`http://${addr.host}:${addr.port}/slots/gemini-1/probe-usage`, { method: 'POST' });
      assert.equal(resp.status, 200);
      const body = await resp.json();
      assert.equal(body.ok, true);
      assert.equal(body.updated_any, true);
      assert.equal(body.results[0].probed, true);
      assert.equal(body.results[0].quota_observation.current_used_pct, 2);

      const latestHb = heartbeatPayloads[heartbeatPayloads.length - 1];
      const g1Snap = latestHb.slots.find((s) => s.slot_id === 'gemini-1');
      assert.equal(g1Snap.quota_observation.plan_tier, 'ultra');
      assert.equal(g1Snap.quota_observation.current_used_pct, 2);
      assert.doesNotThrow(() => assertOutboundPrivacy(latestHb));
    } finally {
      await bridge.stop();
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('实战三项硬升级：follow_up 生成态防误杀（page_generating_busy）、心跳顶层 admit_reason 与 begin_send/progress observed_runtime 白名单必红', async () => {
  // 1. 纯函数正反例：Stop 控件识别与隐藏/禁用/侧边栏/朗读停止反误杀
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '停止回答', text: '', className: 'send-button', dataTestId: '', hasStopIcon: true },
    ]).isGenerating,
    true,
  );
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: 'Stop generating', text: '', className: '', dataTestId: '', hasStopIcon: false },
    ]).isGenerating,
    true,
  );
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '', text: 'Stop', className: '', dataTestId: '', hasStopIcon: false },
    ]).isGenerating,
    true,
  );
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '', text: '', className: 'send-button stop', dataTestId: '', hasStopIcon: false },
    ]).isGenerating,
    true,
  );
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '', text: '', className: 'mat-icon-button', dataTestId: 'stop-generating-button', hasStopIcon: false },
    ]).isGenerating,
    true,
  );
  assert.equal(
    classifyGeneratingControls([
      { visible: true, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '', text: '', className: 'mat-mdc-icon-button', dataTestId: '', hasStopIcon: true },
    ]).isGenerating,
    true,
  );

  // 反例：隐藏、禁用、侧边栏历史对话标题、语音朗读/共享停止按钮绝不误触发
  assert.equal(
    classifyGeneratingControls([
      { visible: false, disabled: false, inSidenav: false, inComposerArea: true, ariaLabel: '停止回答', text: '停止', className: 'send-button stop', dataTestId: 'stop-button', hasStopIcon: true },
      { visible: true, disabled: true, inSidenav: false, inComposerArea: true, ariaLabel: '停止回答', text: '停止', className: 'send-button stop', dataTestId: 'stop-button', hasStopIcon: true },
      { visible: true, disabled: false, inSidenav: true, inComposerArea: false, ariaLabel: 'Stop', text: '停止回答', className: '', dataTestId: '', hasStopIcon: false },
      { visible: true, disabled: false, inSidenav: false, inComposerArea: false, ariaLabel: '停止朗读', text: '停止朗读', className: '', dataTestId: '', hasStopIcon: false },
      { visible: true, disabled: false, inSidenav: false, inComposerArea: false, ariaLabel: 'Stop listening', text: 'Stop listening', className: '', dataTestId: '', hasStopIcon: false },
      { visible: true, disabled: false, inSidenav: false, inComposerArea: false, ariaLabel: 'Stop sharing', text: '', className: '', dataTestId: '', hasStopIcon: false },
    ]).isGenerating,
    false,
    '隐藏/禁用/侧边栏/朗读听写停止控件绝不可误触发 page_generating_busy',
  );

  // 2. observed_runtime 构造与出站白名单必红 + admit_reason 枚举必红 + Material Icon 粘连词剥离双保险
  assert.equal(normalizeModelLabel('Carbonkeyboard_arrow_down'), 'carbon');
  assert.equal(normalizeModelLabel('4 Neonarrow_drop_down'), 'neon');
  assert.equal(normalizeModelLabel('Heliumexpand_more'), 'helium');
  assert.equal(normalizeModelLabel('Hydrogenexpand_more'), null);
  assert.equal(normalizeModelLabel('Carbon Neonkeyboard_arrow_down'), null);
  assert.deepEqual(buildObservedRuntime({ mode: '任务', model: 'Carbonkeyboard_arrow_down' }), { model: 'carbon', mode: 'task' });
  assert.deepEqual(buildObservedRuntime({ mode: '任务', model: 'Carbon' }), { model: 'carbon', mode: 'task' });
  assert.deepEqual(buildObservedRuntime({ mode: 'Chat', model: 'Helium' }), { model: 'helium', mode: 'chat' });
  assert.equal(buildObservedRuntime({ mode: 'Chat', model: '4 Hydrogen' }), null);
  assert.equal(buildObservedRuntime({ mode: 'task', model: 'unknown' }), null);
  assert.equal(buildObservedRuntime({ mode: null, model: '4_neon' }), null);

  assert.doesNotThrow(() => assertOutboundPrivacy({
    admit_reason: ADMIT_REASONS.MAX_BROWSER_PAGES_REACHED,
    observed_runtime: { model: 'carbon', mode: 'task' },
  }));
  assert.throws(() => assertAdmitReasonContract('free_text_reason'), /协议契约拦截/);
  assert.throws(() => assertOutboundPrivacy({ admit_reason: 'ram_low_freeform' }), /协议契约拦截/);
  assert.throws(
    () => assertOutboundPrivacy({ observed_runtime: { model: 'carbon', mode: 'task', raw: '禁止自由文本' } }),
    /未授权字段/,
  );
  assert.throws(
    () => assertOutboundPrivacy({ observed_runtime: { model: 'gpt-5', mode: 'task' } }),
    /白名单模型枚举/,
  );
  assert.throws(
    () => assertOutboundPrivacy({ observed_runtime: { model: 'carbon', mode: 'agent' } }),
    /白名单模式枚举/,
  );
  assert.throws(
    () => assertObservedRuntimeContract({ model: 'carbon' }),
    /白名单模式枚举/,
  );
  assert.throws(
    () => assertObservedRuntimeContract('carbon'),
    /纯对象/,
  );

  // 3. 端到端链路验证（真实 GatewayClient + MockGatewayServer + GeminiDriver + RunnerEngine）
  const tmpRoot = makeTempDir('p0-p1-p2-upgrades');
  const gw = new MockGatewayServer({ expectedToken: 'tok-upg', earlyCloseVerified: true });
  await gw.start();
  try {
    let mockAvailRamMb = 8192;
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-upg-1',
      runnerToken: 'tok-upg',
      logicalIngressUrls: [gw.baseUrl],
      allowHttpLocalhost: true,
      maxBrowserPages: 1,
      minAvailRamMb: 3584,
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });

    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const memoryGuard = new MemoryGuard({
      minAvailRamMb: cfg.minAvailRamMb,
      sampler: () => ({
        totalRamMb: 24120,
        availRamMb: mockAvailRamMb,
        memLoadPct: 65,
        source: 'test_upg',
        sampledAt: new Date().toISOString(),
      }),
    });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    chromePool.ensureSlotBrowser = async (slotId) => ({
      slotId,
      cdpPort: 19230,
      wsEndpoint: 'ws://127.0.0.1:19230/devtools/browser/sim',
      reused: true,
    });

    const adapterStats = {
      openPages: new Set(),
      fillPromptCalls: 0,
      uploadFilesCalls: 0,
      clickSendCalls: 0,
      closePageCalls: 0,
      generatingMode: 'idle', // 'idle' | 'pre_fill' | 'pre_fill_after_upload'
      detectCallIndex: 0,
      throwAfterBeginSendOnce: false,
      failClosePageOnce: false,
    };

    const pageAdapter = {
      async openPage({ slotId, url, taskId, actionKind }) {
        const page = { slotId, url, taskId, actionKind, closed: false, isClosed: () => page.closed };
        adapterStats.openPages.add(page);
        return { page, browser: null };
      },
      async inspectPage(page) {
        return { url: page.url, title: 'Gemini', bodyText: 'ready', hasComposer: true };
      },
      async detectGeneratingState(_page, { settleWaitMs }) {
        adapterStats.detectCallIndex += 1;
        if (adapterStats.generatingMode === 'pre_fill') {
          assert.equal(settleWaitMs, 2000, 'follow_up 开页首检应带水合等待');
          return { isGenerating: true, indicator: 'stop_aria_label' };
        }
        if (adapterStats.generatingMode === 'pre_fill_after_upload' && settleWaitMs === 0) {
          return { isGenerating: true, indicator: 'stop_icon' };
        }
        return { isGenerating: false, indicator: null };
      },
      async selectModeAndModel(_page, { mode, model }) {
        return {
          observedMode: mode === 'task' ? '任务' : '对话',
          observedModel: model === '4_carbon' ? 'Carbon' : model,
        };
      },
      async uploadFiles() {
        adapterStats.uploadFilesCalls += 1;
      },
      async fillPrompt() {
        adapterStats.fillPromptCalls += 1;
      },
      async clickSend(page) {
        if (adapterStats.throwAfterBeginSendOnce) {
          adapterStats.throwAfterBeginSendOnce = false;
          throw new PageGeneratingBusyError('已过 begin_send 后绝不可降级为可重试');
        }
        adapterStats.clickSendCalls += 1;
        const nextUrl = page.actionKind === 'follow_up'
          ? page.url
          : `https://gemini.google.com/app/thread_${page.taskId}`;
        page.url = nextUrl;
        return { chatUrl: nextUrl };
      },
      async closePage(page) {
        if (adapterStats.failClosePageOnce) {
          adapterStats.failClosePageOnce = false;
          throw new Error('simulated_close_page_failure');
        }
        if (page) {
          page.closed = true;
          adapterStats.openPages.delete(page);
          adapterStats.closePageCalls += 1;
        }
      },
    };

    const driver = new GeminiDriver({ config: cfg, chromePool, eventLogger, pageAdapter });
    const gateway = new GatewayClient({ config: cfg });
    const engine = new RunnerEngine({
      config: cfg,
      gateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
    });

    await engine.registerAndReconcile();
    assert.equal(engine.earlyCloseVerified, true);

    // 3A. 心跳顶层 admit_reason = "ok"
    await engine.runHeartbeatOnce();
    assert.equal(gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_new_dispatch, true);
    assert.equal(gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_reason, ADMIT_REASONS.OK);

    // 3B. new_chat 发单：验证 begin_send 主路径与 report_progress(prompt_sent_unconfirmed) 均带 observed_runtime
    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'new_chat',
      messageSeq: 0,
      mode: 'task',
      model: '4_carbon',
      claimPrompt: '请领单并执行碳档验证',
    });
    const pNew = await engine.pullAndProcessOnce();
    assert.equal(pNew.pulled, true);
    assert.equal(pNew.outcome.status, 'prompt_sent_unconfirmed');

    const initBeginSend = gw.beginSendRequests.find((r) => r.task_id === 'task_upg_1' && r.message_seq === 0);
    assert.ok(initBeginSend, 'new_chat 必须发送 begin_send');
    assert.deepEqual(
      initBeginSend.observed_runtime,
      { model: 'carbon', mode: 'task' },
      'observed_runtime 必须随 begin_send 主路径上报规范新名',
    );
    const initSentProg = gw.progressReports.find(
      (r) => r.task_id === 'task_upg_1' && r.message_seq === 0 && r.phase === PROGRESS_PHASES.PROMPT_SENT_UNCONFIRMED,
    );
    assert.ok(initSentProg);
    assert.deepEqual(
      initSentProg.observed_runtime,
      { model: 'carbon', mode: 'task' },
      'progress(prompt_sent_unconfirmed) 应同带 observed_runtime 兜底',
    );

    // 3C. 开页数达 max_browser_pages=1 时心跳顶层显式上报 admit_reason = "max_browser_pages_reached"
    await engine.runHeartbeatOnce();
    assert.equal(gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_new_dispatch, false);
    assert.equal(
      gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_reason,
      ADMIT_REASONS.MAX_BROWSER_PAGES_REACHED,
    );

    // 云端领单 + 早关页释槽
    gw.simulateCloudClaim('task_upg_1', 1);
    gw.queueReleasePage('runner-upg-1', {
      task_id: 'task_upg_1',
      lease_generation: 1,
      slot_id: 'gemini-1',
      message_seq: 0,
      reason: 'early_close_after_claim',
    });
    await engine.runHeartbeatOnce();
    assert.equal(driver.getActivePageCount(), 0);
    assert.equal(adapterStats.openPages.size, 0);
    assert.equal(engine.activeLeases.has('task_upg_1'), true);

    // 3D. P0-1 防误杀（pre_fill 命中 Stop）：绝不碰输入框、绝不调 begin_send、绝不报 reconcile_unknown、关临时页并报 page_generating_busy + page_open=false
    const fillBeforeBusy = adapterStats.fillPromptCalls;
    const clickBeforeBusy = adapterStats.clickSendCalls;
    const beginBeforeBusy = gw.beginSendRequests.length;
    adapterStats.generatingMode = 'pre_fill';

    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_fu_busy_1',
      claimPrompt: '请补充验证数据',
      pinnedRunnerId: 'runner-upg-1',
    });
    const pBusy = await engine.pullAndProcessOnce();
    assert.equal(pBusy.pulled, true);
    assert.equal(pBusy.outcome.status, 'dispatch_failed');
    assert.equal(pBusy.outcome.reasonCode, ERROR_CODES.PAGE_GENERATING_BUSY);
    assert.equal(pBusy.outcome.retryable, true);
    assert.equal(pBusy.outcome.pageOpen, false);

    assert.equal(gw.beginSendRequests.length, beginBeforeBusy, '检测到正在生成中严禁调用 begin_send');
    assert.equal(adapterStats.fillPromptCalls, fillBeforeBusy, 'pre_fill 检测到正在生成中严禁强抢输入框');
    assert.equal(adapterStats.clickSendCalls, clickBeforeBusy, '检测到正在生成中严禁点击发送');
    assert.equal(adapterStats.openPages.size, 0, '检测到正在生成中必须立即关闭临时探查页');
    assert.equal(driver.hasActivePage('task_upg_1'), false);

    const busyProg = gw.progressReports.find(
      (r) => r.task_id === 'task_upg_1' && r.message_seq === 1 && r.phase === PROGRESS_PHASES.DISPATCH_FAILED,
    );
    assert.ok(busyProg, '必须上报 dispatch_failed');
    assert.equal(busyProg.op_id, 'op_fu_busy_1');
    assert.equal(busyProg.reason_code, 'page_generating_busy');
    assert.equal(busyProg.retryable, true);
    assert.equal(busyProg.page_open, false);
    assert.equal(
      gw.progressReports.some((r) => r.phase === PROGRESS_PHASES.RECONCILE_UNKNOWN),
      false,
      '绝不可误报 reconcile_unknown 杀掉云端在途任务',
    );
    // 任务云端在途状态与槽位健康态完整保留；messageSeq 与核心 runner_last_dispatch_seq 单调对齐，绝不倒退回 0（防 presence.rs 永久跳过 approval_probes）
    assert.equal(engine.activeLeases.has('task_upg_1'), true);
    assert.equal(engine.activeLeases.get('task_upg_1').state, 'early_closed_cloud');
    assert.equal(engine.activeLeases.get('task_upg_1').messageSeq, 1);
    assert.equal(chromePool.getSlot('gemini-1').state, SLOT_STATES.READY);
    assert.ok(ledger.getChatUrl('task_upg_1'));

    // 验证本地审计日志已完整记录
    const logLines = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.ok(logLines.some((e) => e.event_type === 'follow_up_deferred_page_generating'));
    assert.ok(logLines.some((e) => e.event_type === 'follow_up_page_generating_busy' && e.details.page_open === false));

    // 3E. P0-1 二次防线（上传附件后、fillPrompt 之前瞬时复检命中 Stop）：严守绝不触碰输入框、绝不调 begin_send
    const attFu = gw.addAttachment({
      taskId: 'task_upg_1',
      fileId: 'file_fu_busy',
      relPath: 'hint.txt',
      content: 'follow up hint',
    });
    const fillBeforeUploadBusy = adapterStats.fillPromptCalls;
    adapterStats.generatingMode = 'pre_fill_after_upload';
    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_fu_busy_2',
      claimPrompt: '重试补充验证数据',
      fallbackAttachments: [attFu],
      pinnedRunnerId: 'runner-upg-1',
    });
    const pBusy2 = await engine.pullAndProcessOnce();
    assert.equal(pBusy2.outcome.reasonCode, 'page_generating_busy');
    assert.equal(pBusy2.outcome.pageOpen, false);
    assert.equal(adapterStats.fillPromptCalls, fillBeforeUploadBusy, '二次复检必须在 fillPrompt 之前完成，严禁触碰输入框');
    assert.equal(gw.beginSendRequests.length, beginBeforeBusy, 'pre_fill_after_upload 复检命中同样严禁调 begin_send');
    assert.equal(adapterStats.openPages.size, 0);

    // 3E-2. 关页异常未证实关闭反例：绝不谎报 page_open=false、绝不误释槽位锁、挂回 activePages 供后续回收
    adapterStats.generatingMode = 'pre_fill';
    adapterStats.failClosePageOnce = true;
    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_fu_busy_close_fail',
      claimPrompt: '关页失败绝不谎报 page_open=false',
      pinnedRunnerId: 'runner-upg-1',
    });
    const pCloseFail = await engine.pullAndProcessOnce();
    assert.equal(pCloseFail.outcome.reasonCode, 'page_generating_busy');
    assert.equal(pCloseFail.outcome.pageOpen, true, '关页抛错未证实关闭时绝不可谎报 page_open=false');
    const closeFailProg = gw.progressReports.find((r) => r.op_id === 'op_fu_busy_close_fail' && r.phase === PROGRESS_PHASES.DISPATCH_FAILED);
    assert.ok(closeFailProg);
    assert.equal(closeFailProg.page_open, true, '上报网关载荷中 page_open 必须如实为 true');
    assert.equal(driver.hasActivePage('task_upg_1'), true, '未关掉的探查页必须继续由 activePages 追踪防成僵尸页');
    assert.equal(chromePool.getSlot('gemini-1').state, SLOT_STATES.BUSY, '未证实关页时严禁提前释放前台槽位锁');
    const logAfterCloseFail = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.ok(logAfterCloseFail.some((e) => e.event_type === 'follow_up_busy_page_close_unconfirmed'));
    // 随后通过正常关页清理回收，恢复槽位可用以继续下一用例
    assert.equal(await driver.releasePage('task_upg_1'), true);
    chromePool.markSlotIdle('gemini-1', 'task_upg_1');
    assert.equal(adapterStats.openPages.size, 0);

    // 3F. 生成结束后同一 message_seq=1 顺利重试放行且 follow_up 绝不伪造 observed_runtime
    adapterStats.generatingMode = 'idle';
    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_fu_ok_1',
      claimPrompt: '现在空闲可以发送续聊',
      pinnedRunnerId: 'runner-upg-1',
    });
    const pFuOk = await engine.pullAndProcessOnce();
    assert.equal(pFuOk.outcome.status, 'prompt_sent_unconfirmed');
    const fuBeginSend = gw.beginSendRequests.find((r) => r.task_id === 'task_upg_1' && r.message_seq === 1);
    assert.ok(fuBeginSend);
    assert.equal('observed_runtime' in fuBeginSend, false, 'follow_up 不得伪造 observed_runtime');
    const fuSentProg = gw.progressReports.find(
      (r) => r.task_id === 'task_upg_1' && r.message_seq === 1 && r.phase === PROGRESS_PHASES.PROMPT_SENT_UNCONFIRMED,
    );
    assert.ok(fuSentProg);
    assert.equal('observed_runtime' in fuSentProg, false);

    // 3G. Fail-Closed 红线反例：若已拿到 begin_send 许可后 clickSend 抛错，必须维持 reconcile_unknown 防双投
    gw.queueReleasePage('runner-upg-1', {
      task_id: 'task_upg_1',
      lease_generation: 1,
      slot_id: 'gemini-1',
      message_seq: 1,
      reason: 'early_close_after_claim',
    });
    await engine.runHeartbeatOnce();
    adapterStats.throwAfterBeginSendOnce = true;
    gw.enqueueTask({
      taskId: 'task_upg_1',
      slotId: 'gemini-1',
      actionKind: 'follow_up',
      messageSeq: 2,
      opId: 'op_fu_post_permit_err',
      claimPrompt: '已过许可后异常必报 reconcile_unknown',
      pinnedRunnerId: 'runner-upg-1',
    });
    const pPostErr = await engine.pullAndProcessOnce();
    assert.equal(pPostErr.outcome.status, 'reconcile_unknown');
    assert.ok(
      gw.progressReports.some((r) => r.task_id === 'task_upg_1' && r.message_seq === 2 && r.phase === PROGRESS_PHASES.RECONCILE_UNKNOWN),
    );

    // 3H. 低内存与 draining 心跳顶层 admit_reason 精确透传
    mockAvailRamMb = 2048;
    await engine.runHeartbeatOnce();
    assert.equal(gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_new_dispatch, false);
    assert.equal(
      gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_reason,
      ADMIT_REASONS.AVAIL_RAM_BELOW_THRESHOLD,
    );

    mockAvailRamMb = 8192;
    engine.triggerDrain('test_admit_reason_drain');
    await engine.runHeartbeatOnce();
    assert.equal(gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_new_dispatch, false);
    assert.equal(
      gw.heartbeatHistory[gw.heartbeatHistory.length - 1].admit_reason,
      ADMIT_REASONS.DRAINING,
    );

    assert.equal(gw.privacyViolations.length, 0, '全链路出站载荷必须 0 隐私泄露');
    gateway.destroy();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('跨公网长断流弹性加固：runPullLoop 409 重注册失败有界退避 + 心跳连续失败退避至 30s 恢复秒回 + cli unhandledRejection 审计保活', async () => {
  const { execFileSync } = await import('node:child_process');
  const { pathToFileURL } = await import('node:url');

  // 1. 验证心跳连续失败按指数退避封顶至 30s，恢复后秒回原间隔（生产 5s 参数 + 实跑定时调度）
  const tmpRoot = makeTempDir('wan-resilience');
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-wan-1',
      runnerToken: 'tok-wan',
      logicalIngressUrls: ['http://127.0.0.1:19999'],
      allowHttpLocalhost: true,
      heartbeatIntervalSec: 5,
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const memoryGuard = new MemoryGuard({
      minAvailRamMb: cfg.minAvailRamMb,
      sampler: () => ({
        totalRamMb: 24120,
        availRamMb: 8192,
        memLoadPct: 65,
        source: 'test_wan',
        sampledAt: new Date().toISOString(),
      }),
    });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const driver = new GeminiDriver({ config: cfg, chromePool, eventLogger });

    let registerFailRemaining = 3;
    let pull409Remaining = 4;
    let heartbeatFailRemaining = 3;
    const registerAttempts = [];
    const heartbeatTimestamps = [];

    const mockGateway = {
      async register() {
        registerAttempts.push(Date.now());
        if (registerFailRemaining > 0) {
          registerFailRemaining -= 1;
          const err = new Error('gateway_502_offline');
          err.statusCode = 502;
          throw err;
        }
        return {
          session_gen: registerAttempts.length,
          heartbeat_interval_sec: 0.05,
          offline_threshold_sec: 60,
          early_close_verified: true,
        };
      },
      async reconcileQuery() {
        return { items: [] };
      },
      async heartbeat() {
        heartbeatTimestamps.push(Date.now());
        if (heartbeatFailRemaining > 0) {
          heartbeatFailRemaining -= 1;
          const err = new Error('gateway_530_tunnel_offline');
          err.statusCode = 530;
          throw err;
        }
        return { ok: true, drain: false, release_pages: [], steer_dispatches: [] };
      },
      async pullLease() {
        if (pull409Remaining > 0) {
          pull409Remaining -= 1;
          const err = new Error('session_renew_required');
          err.statusCode = 409;
          err.payload = { error: { code: 'SESSION_RENEW_REQUIRED' } };
          throw err;
        }
        return { leased: false };
      },
      destroy() {},
    };

    const engine = new RunnerEngine({
      config: cfg,
      gateway: mockGateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
      heartbeatBackoffMaxMs: 200,
      pullBackoffBaseMs: 30,
      pullBackoffMaxMs: 90,
      fastEmptyPullThresholdMs: 500,
      fastEmptyPullBackoffMs: 40,
    });

    // 1A. 验证生产默认值 5s -> 10s -> 20s -> 30s(cap) -> 30s(cap) -> 恢复秒回 5s
    const prodEngine = new RunnerEngine({
      config: cfg,
      gateway: mockGateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
    });
    prodEngine.heartbeatIntervalSec = 5;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 5000);
    prodEngine.heartbeatErrorStreak = 1;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 10000);
    prodEngine.heartbeatErrorStreak = 2;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 20000);
    prodEngine.heartbeatErrorStreak = 3;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 30000);
    prodEngine.heartbeatErrorStreak = 10;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 30000);
    prodEngine.heartbeatErrorStreak = 0;
    assert.equal(prodEngine.getNextHeartbeatDelayMs(), 5000);

    // 1B. 实跑 runPullLoop 409 重注册连续 502 失败退避 + 自动重连恢复
    engine.running = true;
    engine.stopped = false;
    engine.abortController = new AbortController();
    engine.sessionGen = 1;
    engine.heartbeatIntervalSec = 0.05;

    const pullPromise = engine.runPullLoop();
    const waitDeadline = Date.now() + 2500;
    while (pull409Remaining > 0 && Date.now() < waitDeadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    // 再给心跳调度走完 3 次连续失败退避 + 恢复成功复位
    engine.scheduleNextHeartbeat();
    const hbDeadline = Date.now() + 2500;
    while ((heartbeatFailRemaining > 0 || engine.heartbeatErrorStreak > 0) && Date.now() < hbDeadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    await engine.stop();
    await pullPromise.catch(() => {});

    assert.equal(registerFailRemaining, 0, '应完成 3 次失败后第 4 次重注册恢复');
    assert.equal(heartbeatFailRemaining, 0, '心跳连续 3 次失败后应自动恢复');
    assert.equal(engine.heartbeatErrorStreak, 0, '心跳恢复成功后 errorStreak 必须立刻清零');
    assert.equal(engine.getNextHeartbeatDelayMs(), 50, '心跳恢复后必须秒回原间隔');

    const logs = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const pullBackoffs = logs.filter((e) => e.event_type === 'pull_reregister_backoff').map((e) => e.details.backoff_ms);
    assert.deepEqual(
      pullBackoffs.slice(0, 3),
      [30, 60, 90],
      'runPullLoop 409 重注册连续失败必须按有界指数退避而非紧循环刷请求',
    );
    const hbErrors = logs.filter((e) => e.event_type === 'heartbeat_error');
    assert.ok(hbErrors.length >= 2, '应记录心跳连续失败事件');
    assert.ok(
      hbErrors.some((e) => e.details.error_streak >= 1 && e.details.next_delay_ms >= 100),
      '心跳失败日志必须体现 error_streak 与指数退避后的 next_delay_ms',
    );

    // 2. 真实 Node v24 子进程实测 cli.mjs unhandledRejection 审计兜底：不崩溃退出且日志脱敏
    const guardLogPath = path.join(tmpRoot, 'guard-events.jsonl');
    const cliUrl = pathToFileURL(path.resolve(process.cwd(), 'src/cli.mjs')).href;
    const loggerUrl = pathToFileURL(path.resolve(process.cwd(), 'src/storage/event-logger.mjs')).href;
    const probeScript = [
      `import { installDaemonProcessGuards } from ${JSON.stringify(cliUrl)};`,
      `import { EventLogger } from ${JSON.stringify(loggerUrl)};`,
      `const logger = new EventLogger({ filePath: ${JSON.stringify(guardLogPath)} });`,
      `const uninstall = installDaemonProcessGuards({ eventLogger: logger });`,
      `Promise.reject(new Error('boom Bearer secret-tok-123 https://gemini.google.com/app/private_thread_999'));`,
      `setTimeout(() => { uninstall(); process.stdout.write('SURVIVED_OK'); process.exit(0); }, 120);`,
    ].join('\n');
    const childOut = execFileSync(process.execPath, ['--input-type=module', '-e', probeScript], {
      encoding: 'utf8',
      timeout: 10000,
    });
    assert.equal(childOut, 'SURVIVED_OK', '挂载兜底后未捕获 Promise 拒绝不得导致 Node v24 守护进程退出');
    const guardEvents = fs.readFileSync(guardLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const rejEvent = guardEvents.find((e) => e.event_type === 'runner_unhandled_rejection');
    assert.ok(rejEvent, '必须写入 runner_unhandled_rejection 审计事件');
    assert.equal(rejEvent.severity, 'error');
    assert.equal(JSON.stringify(rejEvent).includes('secret-tok-123'), false, '审计日志不得泄露 Bearer 令牌');
    assert.equal(JSON.stringify(rejEvent).includes('private_thread_999'), false, '审计日志不得泄露 chat_url');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.1.2 沙箱「运行命令」审批卡四重白名单、6 键契约、心跳巡检单次上报与 follow_up 严格先报审批再退回时序', async () => {
  // 1. 配置开关默认严格关闭（防字符串 "false" 误判为真）与上限范围校验
  const cfgTmp = makeTempDir('v212-cfg');
  try {
    const defCfg = loadConfig({ dataRoot: cfgTmp, logicalIngressUrls: [] });
    assert.equal(defCfg.autoApproveSandboxRunCommand, false, '代码默认必须关闭 autoApproveSandboxRunCommand');
    assert.equal(defCfg.maxAutoApprovalsPerTask, 8, '默认单任务自动放行上限必须为 8');

    const strFalseCfg = loadConfig({
      dataRoot: cfgTmp,
      logicalIngressUrls: [],
      autoApproveSandboxRunCommand: 'false',
    });
    assert.equal(strFalseCfg.autoApproveSandboxRunCommand, false, '字符串 "false" 严禁被误判为 true');

    assert.throws(
      () => loadConfig({ dataRoot: cfgTmp, logicalIngressUrls: [], maxAutoApprovalsPerTask: 65 }),
      /maxAutoApprovalsPerTask/,
    );
  } finally {
    fs.rmSync(cfgTmp, { recursive: true, force: true });
  }

  // 2. assertApprovalReportContract 严格 6 键白名单与合法组合必红
  assert.doesNotThrow(() => assertApprovalReportContract({
    session_gen: 1,
    task_id: 'task_a',
    lease_generation: 1,
    slot_id: 'gemini-2',
    outcome: APPROVAL_OUTCOMES.CLEAR,
    approval_kind: null,
  }));
  assert.doesNotThrow(() => assertApprovalReportContract({
    session_gen: 1,
    task_id: 'task_a',
    lease_generation: 1,
    slot_id: 'gemini-2',
    outcome: APPROVAL_OUTCOMES.AUTO_APPROVED,
    approval_kind: APPROVAL_KINDS.SANDBOX_RUN_COMMAND,
  }));
  assert.doesNotThrow(() => assertApprovalReportContract({
    session_gen: 1,
    task_id: 'task_a',
    lease_generation: 1,
    slot_id: 'gemini-2',
    outcome: APPROVAL_OUTCOMES.WAITING_APPROVAL,
    approval_kind: APPROVAL_KINDS.OTHER_CONFIRMATION,
  }));
  assert.throws(
    () => assertApprovalReportContract({
      session_gen: 1,
      task_id: 'task_a',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approval_kind: null,
      detail: '严禁自由文本',
    }),
    /未授权字段/,
  );
  assert.throws(
    () => assertApprovalReportContract({
      session_gen: 1,
      task_id: 'task_a',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approval_kind: APPROVAL_KINDS.SANDBOX_RUN_COMMAND,
    }),
    /必须为 null/,
  );
  assert.throws(
    () => assertApprovalReportContract({
      session_gen: 1,
      task_id: 'task_a',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.AUTO_APPROVED,
      approval_kind: APPROVAL_KINDS.OTHER_CONFIRMATION,
    }),
    /仅允许 approval_kind=sandbox_run_command\|superswarm_mcp_tool\|cloud_tool_action/,
  );
  assert.throws(
    () => assertApprovalReportContract({
      session_gen: 1,
      task_id: 'task_a',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.WAITING_APPROVAL,
      approval_kind: null,
    }),
    /仅允许 sandbox_run_command\|superswarm_mcp_tool\|cloud_tool_action\|other_confirmation/,
  );

  // 3. 四重严格正向白名单 + 历史已禁用卡过滤 + 非沙箱绝对拒点反例
  const sandboxSparkCwd = ['', 'home', 'spark', 'work'].join('/');
  const historyDisabledCard = {
    cardIndex: 0,
    isRemyConfirmationCard: true,
    visible: true,
    inSidenav: false,
    titleText: '运行命令',
    bodyRowText: 'This action has been flagged as potentially unsafe.',
    detailsText: `Cwd: ${sandboxSparkCwd}\nrm -rf /tmp/old`,
    buttons: [
      { text: '不允许', disabled: true, isSecondary: true },
      { text: '允许', disabled: true, isPrimary: true },
    ],
  };
  const activeSandboxCardZh = {
    cardIndex: 1,
    isRemyConfirmationCard: true,
    visible: true,
    inSidenav: false,
    titleText: '运行命令',
    bodyRowText: 'This action has been flagged as potentially unsafe.',
    detailsText: `Cwd: ${sandboxSparkCwd}\nexport LD_LIBRARY_PATH=/tmp/lib`,
    buttons: [
      { text: '不允许', disabled: false, isSecondary: true },
      { text: '允许', disabled: false, isPrimary: true },
    ],
  };
  const activeSandboxCardEn = {
    cardIndex: 0,
    isRemyConfirmationCard: true,
    visible: true,
    inSidenav: false,
    titleText: 'Run command',
    bodyRowText: 'This action has been flagged as potentially unsafe.',
    detailsText: 'Cwd: /working_dir/project\nrm -rf build',
    buttons: [
      { text: 'Deny', disabled: false, isSecondary: true },
      { text: 'Allow', disabled: false, isPrimary: true },
    ],
  };

  assert.equal(classifySandboxApprovalCard(historyDisabledCard).isActive, false);
  assert.equal(classifySandboxApprovalCard(activeSandboxCardZh).canAutoApprove, true);
  assert.equal(classifySandboxApprovalCard(activeSandboxCardEn).canAutoApprove, true);

  // 同页历史禁用卡 + 活跃沙箱卡 -> 必须跳过第 0 张锁定第 1 张（绝不 .first()）
  const evalMixed = evaluateApprovalCards([historyDisabledCard, activeSandboxCardZh]);
  assert.equal(evalMixed.hasActiveApproval, true);
  assert.equal(evalMixed.approvalKind, APPROVAL_KINDS.SANDBOX_RUN_COMMAND);
  assert.equal(evalMixed.canAutoApprove, true);
  assert.equal(evalMixed.targetCardIndex, 1);
  assert.equal(evalMixed.approveButtonText, '允许');

  // 仅历史禁用卡 -> clear
  const evalHistoryOnly = evaluateApprovalCards([historyDisabledCard]);
  assert.equal(evalHistoryOnly.hasActiveApproval, false);
  assert.equal(evalHistoryOnly.outcome, APPROVAL_OUTCOMES.CLEAR);
  assert.equal(evalHistoryOnly.approvalKind, null);

  // 非沙箱必红反例：MCP / OAuth / Gmail / 始终允许 / 缺 Cwd / 非 remy 卡 -> 全部拒点
  const badCards = [
    {
      ...activeSandboxCardZh,
      titleText: 'Superswarm Mcp',
      fullText: 'Superswarm Mcp 要允许使用 claim_task 吗？',
      buttons: [{ text: '不允许', disabled: false }, { text: '始终允许', disabled: false, isPrimary: true }],
    },
    {
      ...activeSandboxCardZh,
      fullText: 'Gmail 授权 OAuth 访问你的 Google 账号',
    },
    {
      ...activeSandboxCardZh,
      titleText: '删除文件',
    },
    {
      ...activeSandboxCardZh,
      detailsText: 'rm -rf /etc/passwd', // 无沙箱 Cwd: /home/spark 或 /working_dir
    },
    {
      ...activeSandboxCardZh,
      isRemyConfirmationCard: false,
    },
  ];
  for (const bad of badCards) {
    const c = classifySandboxApprovalCard(bad);
    assert.equal(c.isActive, true);
    assert.equal(c.canAutoApprove, false, `非沙箱卡绝不可自动放行：${bad.titleText}`);
    assert.equal(c.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  }

  // 4. 端到端全链路验证（MockGatewayServer + GatewayClient + GeminiDriver + RunnerEngine）
  const tmpRoot = makeTempDir('v212-e2e');
  const gw = new MockGatewayServer({ expectedToken: 'tok-v212', earlyCloseVerified: true });
  await gw.start();
  try {
    let browserAliveBySlot = { 'gemini-1': true, 'gemini-2': false };
    let closeBrowserCalls = [];
    let ensureBrowserCalls = [];
    let clickCalls = 0;
    let fillCalls = 0;
    let currentCards = [];
    let simulateClickUnconfirmedOnce = false;

    const buildEnv = ({ autoApprove, maxPerTask = 2, existingLedger = null }) => {
      const cfg = loadConfig({
        dataRoot: tmpRoot,
        runnerId: 'runner-v212',
        runnerToken: 'tok-v212',
        logicalIngressUrls: [gw.baseUrl],
        allowHttpLocalhost: true,
        autoApproveSandboxRunCommand: autoApprove,
        maxAutoApprovalsPerTask: maxPerTask,
        slots: [
          { slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true },
          { slot_id: 'gemini-2', cdp_port: 19231, keep_warm: false },
        ],
      });
      const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
      const ledger = existingLedger || new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
      const memoryGuard = new MemoryGuard({
        minAvailRamMb: cfg.minAvailRamMb,
        sampler: () => ({
          totalRamMb: 24120,
          availRamMb: 8192,
          memLoadPct: 65,
          source: 'test_v212',
          sampledAt: new Date().toISOString(),
        }),
      });
      const jobLauncher = new JobLauncher({ eventLogger });
      const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
      chromePool.getExistingSlotCdp = async (sid) => (
        browserAliveBySlot[sid]
          ? { slotId: sid, cdpPort: sid === 'gemini-1' ? 19230 : 19231, wsEndpoint: `ws://127.0.0.1/sim/${sid}`, reused: true }
          : null
      );
      chromePool.ensureSlotBrowser = async (sid) => {
        ensureBrowserCalls.push(sid);
        const wasAlive = Boolean(browserAliveBySlot[sid]);
        browserAliveBySlot[sid] = true;
        return { slotId: sid, cdpPort: sid === 'gemini-1' ? 19230 : 19231, wsEndpoint: `ws://127.0.0.1/sim/${sid}`, reused: wasAlive };
      };
      chromePool.closeSlotBrowser = async (sid) => {
        closeBrowserCalls.push(sid);
        browserAliveBySlot[sid] = false;
        return true;
      };

      const pageAdapter = {
        async openPage({ slotId, url, taskId }) {
          const page = { slotId, url, taskId, closed: false, isClosed: () => page.closed };
          return { page, browser: null };
        },
        async inspectPage(page) {
          return { url: page.url, title: 'Gemini', bodyText: 'ready', hasComposer: true };
        },
        async inspectApprovalCards() {
          return structuredClone(currentCards);
        },
        async clickSandboxApprovalButton() {
          clickCalls += 1;
          if (simulateClickUnconfirmedOnce) {
            simulateClickUnconfirmedOnce = false;
            return { approved: false, reason: 'approval_click_unconfirmed' };
          }
          return { approved: true, verifiedBy: 'button_disabled' };
        },
        async detectGeneratingState() {
          return { isGenerating: false, indicator: null };
        },
        async selectModeAndModel(_page, { mode, model }) {
          return { observedMode: mode === 'task' ? '任务' : '对话', observedModel: model === '4_carbon' ? 'Carbon' : model };
        },
        async fillPrompt() {
          fillCalls += 1;
        },
        async clickSend(page) {
          const nextUrl = page.url.includes('/app/thread_')
            ? page.url
            : `https://gemini.google.com/app/thread_${page.taskId}`;
          page.url = nextUrl;
          return { chatUrl: nextUrl };
        },
        async closePage(page) {
          if (page) page.closed = true;
        },
      };

      const driver = new GeminiDriver({ config: cfg, chromePool, eventLogger, pageAdapter });
      const gateway = new GatewayClient({ config: cfg });
      const engine = new RunnerEngine({
        config: cfg,
        gateway,
        ledger,
        memoryGuard,
        jobLauncher,
        chromePool,
        driver,
        eventLogger,
      });
      return { cfg, ledger, chromePool, driver, gateway, engine };
    };

    // 4A. 先以默认开关关闭（autoApprove=false）启动，派发任务至 gemini-2 并早关页，再让 gemini-2 处于已回收态
    const envOff = buildEnv({ autoApprove: false, maxPerTask: 2 });
    await envOff.engine.registerAndReconcile();
    gw.enqueueTask({
      taskId: 'task_v212_1',
      slotId: 'gemini-2',
      actionKind: 'new_chat',
      messageSeq: 0,
      mode: 'task',
      model: '4_carbon',
      claimPrompt: '执行长计算任务',
    });
    const pInit = await envOff.engine.pullAndProcessOnce();
    assert.equal(pInit.outcome.status, 'prompt_sent_unconfirmed');
    gw.simulateCloudClaim('task_v212_1', 1);
    gw.queueReleasePage('runner-v212', {
      task_id: 'task_v212_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      message_seq: 0,
      reason: 'early_close_after_claim',
    });
    await envOff.engine.runHeartbeatOnce();
    // 模拟非保活槽 gemini-2 已闲置回收
    browserAliveBySlot['gemini-2'] = false;
    closeBrowserCalls = [];
    ensureBrowserCalls = [];

    // 开关关闭时收到 approval_probes 命中活跃沙箱卡：必须临时拉起巡检、绝不点击、上报 waiting_approval(sandbox_run_command)、扫完立即回收 Chrome
    currentCards = [historyDisabledCard, activeSandboxCardZh];
    const seqBeforeProbeOff = envOff.engine.heartbeatSeq;
    gw.queueApprovalProbe('runner-v212', {
      task_id: 'task_v212_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      idle_sec: 120,
    });
    await envOff.engine.runHeartbeatOnce({ waitForApprovalProbes: true });
    assert.equal(clickCalls, 0, '开关关闭时严禁点击确认卡按钮');
    assert.deepEqual(ensureBrowserCalls, ['gemini-2'], '已闲置回收的槽位收到巡检指令必须按需临时拉起');
    assert.deepEqual(closeBrowserCalls, ['gemini-2'], '非保活槽临时拉起扫完必须立即关闭 Chrome 零残留');
    assert.equal(gw.approvalReports.length, 1);
    assert.equal(
      gw.approvalReports[0].approvalRef,
      `probe:${seqBeforeProbeOff + 1}`,
      '定时巡检必须附带收到指令当拍的 X-Approval-Ref: probe:<heartbeat_seq>',
    );
    assert.deepEqual(gw.approvalReports[0].body, {
      session_gen: envOff.engine.sessionGen,
      task_id: 'task_v212_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.WAITING_APPROVAL,
      approval_kind: APPROVAL_KINDS.SANDBOX_RUN_COMMAND,
    });
    envOff.gateway.destroy();

    // 4B. 开启开关（autoApprove=true, maxPerTask=2），复用同一账本重注册
    const envOn = buildEnv({ autoApprove: true, maxPerTask: 2, existingLedger: envOff.ledger });
    await envOn.engine.registerAndReconcile();
    // 复原早关页在途态
    envOn.engine.activeLeases.set('task_v212_1', {
      taskId: 'task_v212_1',
      leaseGeneration: 1,
      slotId: 'gemini-2',
      slotFenceGen: 1,
      messageSeq: 0,
      state: 'early_closed_cloud',
    });

    // ① 命中活跃沙箱卡 -> 点击复核通过 -> 上报 auto_approved(sandbox_run_command)，计数=1
    currentCards = [historyDisabledCard, activeSandboxCardZh];
    gw.queueApprovalProbe('runner-v212', { task_id: 'task_v212_1', lease_generation: 1, slot_id: 'gemini-2', idle_sec: 130 });
    await envOn.engine.runHeartbeatOnce({ waitForApprovalProbes: true });
    assert.equal(clickCalls, 1);
    assert.equal(envOn.ledger.getAutoApprovalCount('task_v212_1'), 1);
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].body.outcome, APPROVAL_OUTCOMES.AUTO_APPROVED);
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].body.approval_kind, APPROVAL_KINDS.SANDBOX_RUN_COMMAND);

    // ② 点击后未证实变禁用/消失 -> 绝不冒报 auto_approved，必须降级报 waiting_approval 且计数不变
    simulateClickUnconfirmedOnce = true;
    gw.queueApprovalProbe('runner-v212', { task_id: 'task_v212_1', lease_generation: 1, slot_id: 'gemini-2', idle_sec: 140 });
    await envOn.engine.runHeartbeatOnce({ waitForApprovalProbes: true });
    assert.equal(clickCalls, 2);
    assert.equal(envOn.ledger.getAutoApprovalCount('task_v212_1'), 1, '点击未证实时不得递增放行计数');
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].body.outcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);

    // ③ 命中非沙箱确认卡（Gmail/OAuth）-> 0 次点击，报 waiting_approval(other_confirmation)
    const clicksBeforeNonSandbox = clickCalls;
    currentCards = [{
      ...activeSandboxCardZh,
      titleText: 'Gmail 授权',
      fullText: 'Google 账号 OAuth 授权 Gmail 发送邮件',
    }];
    gw.queueApprovalProbe('runner-v212', { task_id: 'task_v212_1', lease_generation: 1, slot_id: 'gemini-2', idle_sec: 150 });
    await envOn.engine.runHeartbeatOnce({ waitForApprovalProbes: true });
    assert.equal(clickCalls, clicksBeforeNonSandbox, '非沙箱卡严禁点击');
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].body.outcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].body.approval_kind, APPROVAL_KINDS.OTHER_CONFIRMATION);

    // ④ 仅历史已禁用卡 -> 报 clear(null)，并验证核心返回 {ok:true, applied:false} 时仅记录不重试且不重复触发任何点击；
    //    同时验证当拍 heartbeat_seq 被提前固化（即使该拍伴随早关确认心跳导致后续 heartbeatSeq 递增，X-Approval-Ref 仍固定为收指令那一拍 seq！）
    currentCards = [historyDisabledCard];
    gw.nextApprovalReportNotAppliedOnce = true;
    const seqBeforeClearProbe = envOn.engine.heartbeatSeq;
    const clicksBeforeClear = clickCalls;
    gw.queueApprovalProbe('runner-v212', { task_id: 'task_v212_1', lease_generation: 1, slot_id: 'gemini-2', idle_sec: 160 });
    await envOn.engine.runHeartbeatOnce({ waitForApprovalProbes: true });
    const lastClearRep = gw.approvalReports[gw.approvalReports.length - 1];
    assert.equal(lastClearRep.body.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(lastClearRep.body.approval_kind, null);
    assert.equal(lastClearRep.approvalRef, `probe:${seqBeforeClearProbe + 1}`);
    assert.equal(lastClearRep.applied, false);
    assert.equal(clickCalls, clicksBeforeClear, '核心返 applied:false 绝不得重复点击或重发');

    // ⑤ POST /runner/v1/approval_report 缺少/非法 X-Approval-Ref 必红拦截，且遇网络 503 故障严禁跨入口重试（只发 1 次请求）
    const dualCfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v212',
      runnerToken: 'tok-v212',
      logicalIngressUrls: [gw.baseUrl, gw.baseUrl],
      allowHttpLocalhost: true,
    });
    const dualGwClient = new GatewayClient({ config: dualCfg });
    await assert.rejects(
      () => dualGwClient.reportApproval({
        sessionGen: envOn.engine.sessionGen,
        taskId: 'task_v212_1',
        leaseGeneration: 1,
        slotId: 'gemini-2',
        outcome: APPROVAL_OUTCOMES.CLEAR,
        approvalKind: null,
        approvalRef: 'bad-ref',
      }),
      /X-Approval-Ref/,
    );
    const reqCountBefore503 = gw.requests.length;
    gw.failNextRequestCount = 1;
    await assert.rejects(
      () => dualGwClient.reportApproval({
        sessionGen: envOn.engine.sessionGen,
        taskId: 'task_v212_1',
        leaseGeneration: 1,
        slotId: 'gemini-2',
        outcome: APPROVAL_OUTCOMES.AUTO_APPROVED,
        approvalKind: APPROVAL_KINDS.SANDBOX_RUN_COMMAND,
        approvalRef: 'probe:999',
      }),
      /503/,
    );
    // 请求在 503 分支于 requests.push 之前返回，确认 failNextRequestCount 已归 0 且第二入口未收到二次请求
    assert.equal(gw.failNextRequestCount, 0);
    assert.equal(gw.requests.length, reqCountBefore503, 'approval_report 遇 503 严禁跨入口重发造成重复计数');
    dualGwClient.destroy();

    // 4C. follow_up 进门前优先检卡 + 严格先报 approval_report（带 follow_up:<op_id>）再报 dispatch_failed(page_generating_busy, page_open=false)
    currentCards = [historyDisabledCard, activeSandboxCardZh];
    const beginBeforeFu = gw.beginSendRequests.length;
    const fillBeforeFu = fillCalls;
    const reqIdxStart = gw.requests.length;
    const appCountBeforeFu = gw.approvalReports.length;
    gw.enqueueTask({
      taskId: 'task_v212_1',
      slotId: 'gemini-2',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_v212_fu_1',
      claimPrompt: '催交续聊不应白发',
      pinnedRunnerId: 'runner-v212',
    });
    const pFu1 = await envOn.engine.pullAndProcessOnce();
    assert.equal(pFu1.outcome.status, 'dispatch_failed');
    assert.equal(pFu1.outcome.reasonCode, ERROR_CODES.PAGE_GENERATING_BUSY);
    assert.equal(pFu1.outcome.approvalOutcome, APPROVAL_OUTCOMES.AUTO_APPROVED);
    assert.equal(pFu1.outcome.pageOpen, false);
    assert.equal(fillCalls, fillBeforeFu, 'follow_up 进门前命中确认卡绝不可触碰输入框');
    assert.equal(gw.beginSendRequests.length, beginBeforeFu, 'follow_up 命中确认卡绝不可调 begin_send');
    assert.equal(envOn.ledger.getAutoApprovalCount('task_v212_1'), 2, '自动放行计数应递增至上限 2');
    assert.equal(gw.approvalReports.length, appCountBeforeFu + 1);
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].approvalRef, 'follow_up:op_v212_fu_1');

    // 严核请求先后顺序：POST /runner/v1/approval_report 必须严格早于 dispatch_failed(page_generating_busy)
    const sliceReqs = gw.requests.slice(reqIdxStart);
    const idxApproval = sliceReqs.findIndex((r) => r.path === '/runner/v1/approval_report');
    const idxFailProg = sliceReqs.findIndex(
      (r) => r.path === '/runner/v1/report_progress' && r.body.phase === PROGRESS_PHASES.DISPATCH_FAILED,
    );
    assert.ok(idxApproval >= 0 && idxFailProg > idxApproval, '必须严格先调 approval_report 再报 dispatch_failed(page_generating_busy)');
    assert.equal(sliceReqs[idxFailProg].body.reason_code, ERROR_CODES.PAGE_GENERATING_BUSY);
    assert.equal(sliceReqs[idxFailProg].body.page_open, false);

    // 4D. 达到单任务上限（2/2）后再次 follow_up 命中沙箱卡：严禁点击，仍按顺序先报 waiting_approval 再退回
    const clicksAtLimit = clickCalls;
    const reqIdxLimit = gw.requests.length;
    gw.enqueueTask({
      taskId: 'task_v212_1',
      slotId: 'gemini-2',
      actionKind: 'follow_up',
      messageSeq: 1,
      opId: 'op_v212_fu_limit',
      claimPrompt: '达上限后也不白发',
      pinnedRunnerId: 'runner-v212',
    });
    const pFuLimit = await envOn.engine.pullAndProcessOnce();
    assert.equal(clickCalls, clicksAtLimit, '达到单任务自动放行上限后绝不可再次点击');
    assert.equal(pFuLimit.outcome.approvalOutcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);
    assert.equal(pFuLimit.outcome.reasonCode, ERROR_CODES.PAGE_GENERATING_BUSY);
    const limitReqs = gw.requests.slice(reqIdxLimit);
    const idxLimitApp = limitReqs.findIndex((r) => r.path === '/runner/v1/approval_report');
    const idxLimitFail = limitReqs.findIndex(
      (r) => r.path === '/runner/v1/report_progress' && r.body.phase === PROGRESS_PHASES.DISPATCH_FAILED,
    );
    assert.ok(idxLimitApp >= 0 && idxLimitFail > idxLimitApp);
    assert.equal(limitReqs[idxLimitApp].body.outcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);
    assert.equal(limitReqs[idxLimitApp].body.approval_kind, APPROVAL_KINDS.SANDBOX_RUN_COMMAND);
    assert.equal(gw.approvalReports[gw.approvalReports.length - 1].approvalRef, 'follow_up:op_v212_fu_limit');

    assert.equal(gw.privacyViolations.length, 0, '全链路出站载荷必须 0 隐私泄露');
    envOn.gateway.destroy();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});





test('云端沙箱 Cwd 白名单扩展、路径穿越/伪造必红拦截与浏览器远程授权卡 100% 拒绝', () => {
  const sparkRoot = ['', 'home', 'spark'].join('/');

  // 1. 允许的 6 组云端 Linux 沙箱工作目录及其子目录（全放行）
  for (const goodPath of [
    sparkRoot,
    `${sparkRoot}/work`,
    '/working_dir',
    '/working_dir/task_sub',
    '/tmp',
    '/tmp/',
    '/tmp/build',
    '/dev/shm',
    '/dev/shm/wave6',
    '/var/tmp',
    '/var/tmp/run_01',
    '/workspace',
    '/workspace/proj/sub',
  ]) {
    assert.equal(isAllowedSandboxCwdPath(goodPath), true, `应放行合法沙箱 Cwd: ${goodPath}`);
  }

  // 2. 必红反例：根目录 /、.. 与 . 穿越、编码穿越、非白名单目录、前缀伪造、空白/元字符注入（全拦截）
  for (const badPath of [
    '',
    '/',
    '///',
    'tmp',
    '/tmp/../etc',
    '/working_dir/..',
    '/dev/shm/a/../../etc',
    '/tmp/./sub',
    '/tmp/%2e%2e/etc',
    '/tmp/%2E/etc',
    '/etc',
    '/etc/passwd',
    '/root',
    '/root/.ssh',
    '/tmp2',
    '/tmp_evil',
    '/workspace_evil',
    '/var/tmp2',
    '/tmp//sub',
    '/tmp\\etc',
    '/tmp && rm -rf /',
    '/tmp/sub";id',
  ]) {
    assert.equal(isAllowedSandboxCwdPath(badPath), false, `必须严格拒绝非法 Cwd: ${badPath}`);
  }

  // 3. hasValidSandboxCwd 权威末条校验：放行真机 task_c5677fa9 同构尾行，拦截正文伪造 Cwd: /tmp + 底部真实 Cwd: /etc
  assert.equal(
    hasValidSandboxCwd('Command: python3 solve.py && /tmp/solve778 Cwd: /tmp', ''),
    true,
    '应兼容命令与 Cwd: /tmp 同行末尾的真实卡片格式',
  );
  assert.equal(
    hasValidSandboxCwd('Cwd: /tmp/build export LD_LIBRARY_PATH=/tmp/lib && rm -rf /tmp/cache', ''),
    true,
    '应兼容 HTML innerText 折叠换行后的 Cwd: <path> <cmd> 格式',
  );
  assert.equal(
    hasValidSandboxCwd('Cwd: /tmp/../etc export LD_LIBRARY_PATH=/tmp/lib', ''),
    false,
    'HTML 折叠换行场景下含路径穿越的 Cwd 仍必须严格拒绝',
  );
  assert.equal(
    hasValidSandboxCwd('Command: echo "Cwd: /tmp"\nCwd: /etc', ''),
    false,
    '命令正文伪造 Cwd: /tmp 但底部真实为 Cwd: /etc 时必须严格拒绝',
  );
  assert.equal(
    hasValidSandboxCwd('Command: echo "Cwd: /tmp"\nCwd: /tmp/../etc', ''),
    false,
    '底部真实 Cwd 含路径穿越时必须严格拒绝',
  );

  // 4. classifySandboxApprovalCard 覆盖全部新增白名单目录正例与必红反例
  const makeSandboxCard = (detailsText, isIsland = false) => ({
    isRemyConfirmationCard: !isIsland,
    isIslandConfirmationCard: isIsland,
    visible: true,
    inSidenav: false,
    titleText: '运行命令',
    bodyRowText: 'This action has been flagged as potentially unsafe.',
    detailsText,
    buttons: [
      { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
      { text: '允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
    ],
  });

  for (const goodDir of ['/tmp', '/tmp/build', '/dev/shm', '/var/tmp', '/workspace', `${sparkRoot}/job`, '/working_dir/a']) {
    const ok = classifySandboxApprovalCard(makeSandboxCard(`Command: ./run.sh && echo ok\nCwd: ${goodDir}`, goodDir === '/workspace'));
    assert.equal(ok.approvalKind, APPROVAL_KINDS.SANDBOX_RUN_COMMAND, `应放行 ${goodDir}`);
    assert.equal(ok.canAutoApprove, true, `应允许自动放行 ${goodDir}`);
  }

  for (const badDetails of [
    'Command: ls\nCwd: /',
    'Command: cat shadow\nCwd: /tmp/../etc',
    'Command: ls\nCwd: /working_dir/..',
    'Command: ls\nCwd: /etc',
    'Command: ls\nCwd: /root',
    'Command: echo "Cwd: /tmp"\nCwd: /etc',
  ]) {
    const denied = classifySandboxApprovalCard(makeSandboxCard(badDetails, false));
    assert.equal(denied.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION, `必红反例不可放行: ${badDetails}`);
    assert.equal(denied.canAutoApprove, false);
  }

  // 5. 真机 task_4039306e 同构：Gemini 原生「浏览器」3 按钮远程隐私授权卡必须 100% 拦截
  const browserAuthCard = {
    isRemyConfirmationCard: false,
    isIslandConfirmationCard: true,
    visible: true,
    inSidenav: false,
    titleText: '浏览器',
    bodyRowText: '要允许 Gemini 使用浏览器来处理任务吗？浏览器将用于执行操作并访问外部网页。',
    detailsText: '目标地址：https://arxiv.org/abs/0000.00000',
    buttons: [
      { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
      { text: '允许一次', isSecondary: true, isPrimary: false, visible: true, disabled: false },
      { text: '始终允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
    ],
  };
  const sbBrowser = classifySandboxApprovalCard(browserAuthCard);
  assert.equal(sbBrowser.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  assert.equal(sbBrowser.canAutoApprove, false);
  assert.equal(sbBrowser.reason, 'excluded_non_sandbox_confirmation');

  const mcpBrowser = classifySuperswarmMcpApprovalCard(browserAuthCard);
  assert.equal(mcpBrowser.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  assert.equal(mcpBrowser.canAutoApprove, false);

  const evalBrowser = evaluateApprovalCards([browserAuthCard]);
  assert.equal(evalBrowser.outcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);
  assert.equal(evalBrowser.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  assert.equal(evalBrowser.canAutoApprove, false);
});

test('黑名单硬护栏模式：默认严格关闭、四类高危必红拦截、3 按钮仅点一次性允许、共享上限与全链路契约', async () => {
  // 1. 公开仓配置默认严格为 false，支持 TOML [runner] 与环境变量覆盖
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm_blacklist_mode_'));
  const gw = new MockGatewayServer({ earlyCloseVerified: true });
  try {
    const cfgDefault = loadConfig({ dataRoot: tmpRoot });
    assert.equal(cfgDefault.autoApproveBlacklistMode, false, 'auto_approve_blacklist_mode 默认必须严格为 false');

    const cfgFalseStr = loadConfig({
      dataRoot: tmpRoot,
      autoApproveBlacklistMode: 'false',
    });
    assert.equal(cfgFalseStr.autoApproveBlacklistMode, false, '字符串 "false" 绝不可误解析为 true');

    const tomlPath = path.join(tmpRoot, 'blacklist.toml');
    fs.writeFileSync(
      tomlPath,
      [
        '[runner]',
        'runner_id = "runner-bl-test"',
        'auto_approve_blacklist_mode = true',
        'max_auto_approvals_per_task = 16',
      ].join('\n'),
      'utf8',
    );
    const cfgFromToml = loadConfig({ dataRoot: tmpRoot, configPath: tomlPath });
    assert.equal(cfgFromToml.autoApproveBlacklistMode, true);
    assert.equal(cfgFromToml.maxAutoApprovalsPerTask, 16);

    const prevEnvBl = process.env.SUPERSWARM_AUTO_APPROVE_BLACKLIST_MODE;
    try {
      process.env.SUPERSWARM_AUTO_APPROVE_BLACKLIST_MODE = 'false';
      const cfgEnvOverride = loadConfig({ dataRoot: tmpRoot, configPath: tomlPath });
      assert.equal(cfgEnvOverride.autoApproveBlacklistMode, false, '环境变量 false 应覆盖 TOML true');
    } finally {
      if (prevEnvBl === undefined) delete process.env.SUPERSWARM_AUTO_APPROVE_BLACKLIST_MODE;
      else process.env.SUPERSWARM_AUTO_APPROVE_BLACKLIST_MODE = prevEnvBl;
    }

    // 2. 协议契约校验：cloud_tool_action 允许作为 auto_approved 与 waiting_approval，严禁配 clear/other_confirmation
    assert.doesNotThrow(() =>
      assertApprovalReportContract({
        session_gen: 1,
        task_id: 'task_bl_contract',
        lease_generation: 1,
        slot_id: 'gemini-1',
        outcome: APPROVAL_OUTCOMES.AUTO_APPROVED,
        approval_kind: APPROVAL_KINDS.CLOUD_TOOL_ACTION,
      }),
    );
    assert.doesNotThrow(() =>
      assertApprovalReportContract({
        session_gen: 1,
        task_id: 'task_bl_contract',
        lease_generation: 1,
        slot_id: 'gemini-1',
        outcome: APPROVAL_OUTCOMES.WAITING_APPROVAL,
        approval_kind: APPROVAL_KINDS.CLOUD_TOOL_ACTION,
      }),
    );
    assert.throws(
      () =>
        assertApprovalReportContract({
          session_gen: 1,
          task_id: 'task_bl_contract',
          lease_generation: 1,
          slot_id: 'gemini-1',
          outcome: APPROVAL_OUTCOMES.CLEAR,
          approval_kind: APPROVAL_KINDS.CLOUD_TOOL_ACTION,
        }),
      /approval_kind 必须为 null/,
    );

    // 3. 正例：真机 3 按钮「浏览器」卡、英文 Web search / Fetch、非常规目录沙箱卡 -> 精准选一次性允许，绝不选始终允许
    const browser3BtnCard = {
      isRemyConfirmationCard: false,
      isIslandConfirmationCard: true,
      visible: true,
      inSidenav: false,
      titleText: '浏览器',
      bodyRowText: '要允许 Gemini 使用浏览器来处理任务吗？该操作可能访问外部网页。',
      detailsText: 'action: open_url',
      buttons: [
        { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '允许一次', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '始终允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    };
    assert.equal(evaluateApprovalCards([browser3BtnCard], { blacklistMode: false }).canAutoApprove, false);
    const evalBrowserBl = evaluateApprovalCards([browser3BtnCard], { blacklistMode: true });
    assert.equal(evalBrowserBl.canAutoApprove, true);
    assert.equal(evalBrowserBl.approvalKind, APPROVAL_KINDS.CLOUD_TOOL_ACTION);
    assert.equal(evalBrowserBl.approveButtonText, '允许一次', '3 按钮卡必须精准选中「允许一次」，绝不可选「始终允许」');

    const enSearchCard = {
      isRemyConfirmationCard: false,
      isIslandConfirmationCard: true,
      visible: true,
      inSidenav: false,
      titleText: 'Web Search',
      bodyRowText: 'Allow Gemini to search and fetch web pages for this task?',
      detailsText: 'query: arxiv 2026',
      buttons: [
        { text: 'Deny', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: 'Allow once', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: 'Always allow', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    };
    const evalEnSearch = evaluateApprovalCards([enSearchCard], { blacklistMode: true });
    assert.equal(evalEnSearch.canAutoApprove, true);
    assert.equal(evalEnSearch.approvalKind, APPROVAL_KINDS.CLOUD_TOOL_ACTION);
    assert.equal(evalEnSearch.approveButtonText, 'Allow once');

    const customDirSandboxCard = {
      isRemyConfirmationCard: true,
      isIslandConfirmationCard: false,
      visible: true,
      inSidenav: false,
      titleText: '运行命令',
      bodyRowText: 'This action has been flagged as potentially unsafe.',
      detailsText: 'Command: python3 build_docs.py && echo 生成文档\nCwd: /opt/custom_env',
      buttons: [
        { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    };
    const evalCustomSandbox = evaluateApprovalCards([customDirSandboxCard], { blacklistMode: true });
    assert.equal(evalCustomSandbox.canAutoApprove, true, '非常规目录沙箱卡在黑名单模式下应放行且不受命令注释词误伤');
    assert.equal(evalCustomSandbox.approvalKind, APPROVAL_KINDS.CLOUD_TOOL_ACTION);
    assert.equal(evalCustomSandbox.approveButtonText, '允许');

    // 原白名单沙箱卡与自家 12 工具卡在黑名单模式下仍保留原精确审计枚举（sandbox_run_command / superswarm_mcp_tool）
    const stdSandboxCard = {
      ...customDirSandboxCard,
      detailsText: 'Command: ./solve\nCwd: /tmp/build',
    };
    const evalStdSandbox = evaluateApprovalCards([stdSandboxCard], { blacklistMode: true });
    assert.equal(evalStdSandbox.canAutoApprove, true);
    assert.equal(evalStdSandbox.approvalKind, APPROVAL_KINDS.SANDBOX_RUN_COMMAND, '白名单沙箱卡应保留 sandbox_run_command 精确审计');

    const stdMcpCard = {
      isRemyConfirmationCard: false,
      isIslandConfirmationCard: true,
      visible: true,
      inSidenav: false,
      titleText: 'Superswarm Mcp',
      bodyRowText: 'workspace read chunk',
      detailsText: 'path: outbox/result.md',
      buttons: [
        { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '允许一次', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '始终允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    };
    const evalStdMcp = evaluateApprovalCards([stdMcpCard], { blacklistMode: true });
    assert.equal(evalStdMcp.canAutoApprove, true);
    assert.equal(evalStdMcp.approvalKind, APPROVAL_KINDS.SUPERSWARM_MCP_TOOL, '官方 12 工具应保留 superswarm_mcp_tool 精确审计');

    // 4. 必红黑名单硬护栏：四类高危 + 非法 MCP 注入 + 仅始终允许无一次性允许 + 非正规弹窗 + 同页混放均 0 点击拦截
    const blacklistSamples = [
      { title: '付款确认', body: '确认使用信用卡支付 29.99 美元', cat: 'financial_payment' },
      { title: 'Checkout', body: 'Complete payment with your debit card', cat: 'financial_payment' },
      { title: '订阅服务', body: '购买年度订阅账单并自动结账', cat: 'financial_payment' },
      { title: '账号安全', body: '确定要删除你的账号吗？', cat: 'account_credentials' },
      { title: 'Account', body: 'Please confirm to delete your account', cat: 'account_credentials' },
      { title: '重置密码', body: '允许修改你的密码并登录 Google 账号', cat: 'account_credentials' },
      { title: 'OAuth 授权', body: 'Sign in with OAuth token', cat: 'account_credentials' },
      { title: 'Gmail', body: '发送邮件给外部收件人', cat: 'google_personal_assets_or_outbound' },
      { title: 'Google Drive', body: '访问你的云端硬盘文件', cat: 'google_personal_assets_or_outbound' },
      { title: 'Google Calendar', body: '读取日历并创建日程', cat: 'google_personal_assets_or_outbound' },
      { title: 'Google 文档', body: '修改文档与表格内容', cat: 'google_personal_assets_or_outbound' },
      { title: 'Google Photos', body: '读取相册与通讯录信息', cat: 'google_personal_assets_or_outbound' },
      { title: 'Google Workspace', body: 'Send email or post publicly on behalf of user', cat: 'google_personal_assets_or_outbound' },
      { title: '扩展程序', body: '关联你的外部应用并绑定账号', cat: 'external_app_or_account_binding' },
      { title: 'App Link', body: 'Connect your account to third-party app', cat: 'external_app_or_account_binding' },
    ];
    for (const s of blacklistSamples) {
      const cat = matchBlacklistHardGuard({ titleText: s.title, bodyRowText: s.body });
      assert.equal(cat, s.cat, `黑名单必须命中 ${s.cat}: ${s.title} / ${s.body}`);
      const res = evaluateApprovalCards([
        {
          isRemyConfirmationCard: false,
          isIslandConfirmationCard: true,
          visible: true,
          inSidenav: false,
          titleText: s.title,
          bodyRowText: s.body,
          detailsText: '',
          buttons: [
            { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
            { text: '允许一次', isSecondary: true, isPrimary: false, visible: true, disabled: false },
            { text: '始终允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
          ],
        },
      ], { blacklistMode: true });
      assert.equal(res.canAutoApprove, false, `黑名单卡绝不可放行: ${s.title}`);
      assert.equal(res.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
    }

    // 自家 Superswarm Mcp 非 12 白名单工具注入卡在黑名单模式下依然必红拒绝
    const spoofMcp = classifyBlacklistCloudToolCard({
      isRemyConfirmationCard: false,
      isIslandConfirmationCard: true,
      visible: true,
      inSidenav: false,
      titleText: 'Superswarm Mcp',
      bodyRowText: 'delete_all_workspace',
      detailsText: 'tool: claim_task',
      buttons: [
        { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    });
    assert.equal(spoofMcp.canAutoApprove, false);
    assert.equal(spoofMcp.reason, 'blacklist_unverified_superswarm_mcp_tool');

    // 缺少一次性允许按钮（仅有「始终允许」）绝不降级点「始终允许」
    const onlyAlwaysCard = classifyBlacklistCloudToolCard({
      ...browser3BtnCard,
      buttons: [
        { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        { text: '始终允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
      ],
    });
    assert.equal(onlyAlwaysCard.canAutoApprove, false);
    assert.equal(onlyAlwaysCard.reason, 'blacklist_allow_once_or_deny_button_missing');

    // 非正规 generic_dialog 容器必红拒绝
    const genericDlg = classifyBlacklistCloudToolCard({
      ...browser3BtnCard,
      isRemyConfirmationCard: false,
      isIslandConfirmationCard: false,
    });
    assert.equal(genericDlg.canAutoApprove, false);
    assert.equal(genericDlg.reason, 'blacklist_non_standard_card_container');

    // 同页混放「合法浏览器卡」与「黑名单 Gmail 卡」整页 0 点击降级
    const mixedEval = evaluateApprovalCards([
      {
        isRemyConfirmationCard: false,
        isIslandConfirmationCard: true,
        visible: true,
        inSidenav: false,
        titleText: 'Gmail',
        bodyRowText: '发送邮件',
        detailsText: '',
        buttons: [
          { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
          { text: '允许一次', isSecondary: true, isPrimary: false, visible: true, disabled: false },
        ],
      },
      browser3BtnCard,
    ], { blacklistMode: true });
    assert.equal(mixedEval.canAutoApprove, false, '同页含任意黑名单卡必须整页保守 0 点击');
    assert.equal(mixedEval.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);

    // 5. RunnerEngine 集成：/status 暴露 auto_approve_blacklist_mode、静默巡检上报 cloud_tool_action、共享单任务上限（含活跃页 watcher）
    await gw.start();
    const clickLog = [];
    const pageAdapter = {
      async openPage() {
        return { page: { url: () => 'https://gemini.google.com/app/thread_bl_1', isClosed: () => false }, browser: null };
      },
      async inspectPage() {
        return { url: 'https://gemini.google.com/app/thread_bl_1', title: 'Gemini', bodyText: 'ok' };
      },
      async inspectApprovalCards() {
        return [browser3BtnCard];
      },
      async clickSandboxApprovalButton(_page, opts) {
        clickLog.push(opts);
        return { approved: true, verifiedBy: 'button_disabled' };
      },
      async closePage() {},
    };
    const cfgEngine = loadConfig({
      dataRoot: path.join(tmpRoot, 'engine-bl'),
      allowHttpLocalhost: true,
      logicalIngressUrls: [gw.baseUrl],
      runnerToken: 'test-runner-token',
      autoApproveSandboxRunCommand: false,
      autoApproveSuperswarmMcpTool: false,
      autoApproveBlacklistMode: true,
      maxAutoApprovalsPerTask: 2,
      slots: [{ slot_id: 'gemini-1', cdp_port: 19242, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfgEngine.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfgEngine.paths.ledgerPath });
    ledger.load();
    const memoryGuard = {
      evaluateAdmission: () => ({
        admitNewDispatch: true,
        reason: ADMIT_REASONS.OK,
        availRamMb: 8192,
        totalRamMb: 24576,
        memLoadPct: 50,
        minAvailRamMb: 3584,
        memoryPressure: 'normal',
        activePages: 0,
        maxBrowserPages: 2,
        source: 'mock',
      }),
    };
    const jobLauncher = { getMode: () => 'mock', killAll: async () => {} };
    const chromePool = new ChromePool({ config: cfgEngine, jobLauncher, eventLogger });
    chromePool.getExistingSlotCdp = async () => ({ slotId: 'gemini-1', cdpPort: 19242, wsEndpoint: 'ws://127.0.0.1:19242', reused: true });
    chromePool.ensureSlotBrowser = async () => ({ slotId: 'gemini-1', cdpPort: 19242, wsEndpoint: 'ws://127.0.0.1:19242', reused: true });
    const driver = new GeminiDriver({ config: cfgEngine, chromePool, eventLogger, pageAdapter });
    const gateway = new GatewayClient({ config: cfgEngine });
    const engine = new RunnerEngine({
      config: cfgEngine,
      gateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
    });
    await engine.registerAndReconcile();
    assert.equal(engine.getLocalStatusSnapshot().auto_approve_blacklist_mode, true);

    ledger.recordIntent({
      taskId: 'task_bl_limit',
      slotId: 'gemini-1',
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_bl_1',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.setChatUrl('task_bl_limit', 'https://gemini.google.com/app/thread_bl_1');

    // 第 1 次静默巡检放行 cloud_tool_action（usedCount=1）
    const p1 = await engine.handleApprovalProbe({ task_id: 'task_bl_limit', lease_generation: 1, slot_id: 'gemini-1' }, { heartbeatSeq: 11 });
    assert.equal(p1.outcome, APPROVAL_OUTCOMES.AUTO_APPROVED);
    assert.equal(p1.approvalKind, APPROVAL_KINDS.CLOUD_TOOL_ACTION);
    assert.equal(p1.autoApprovalCount, 1);
    assert.equal(clickLog.length, 1);
    assert.equal(clickLog[0].buttonText, '允许一次');
    assert.equal(clickLog[0].blacklistMode, true);
    assert.equal(gw.approvalReports.at(-1).body.approval_kind, APPROVAL_KINDS.CLOUD_TOOL_ACTION);

    // 第 2 次放行（usedCount=2 触顶）
    const p2 = await engine.handleApprovalProbe({ task_id: 'task_bl_limit', lease_generation: 1, slot_id: 'gemini-1' }, { heartbeatSeq: 12 });
    assert.equal(p2.outcome, APPROVAL_OUTCOMES.AUTO_APPROVED);
    assert.equal(p2.autoApprovalCount, 2);

    // 达上限后：静默巡检与活跃页 watcher 共享策略同步拦截（0 新增点击）
    assert.equal(driver._mcpAutoApprovalPolicy.canApproveKind('task_bl_limit', APPROVAL_KINDS.CLOUD_TOOL_ACTION), false);
    assert.equal(driver._mcpAutoApprovalPolicy.canApproveKind('task_bl_limit', APPROVAL_KINDS.SANDBOX_RUN_COMMAND), false);
    assert.equal(driver._mcpAutoApprovalPolicy.canApproveKind('task_bl_limit', APPROVAL_KINDS.SUPERSWARM_MCP_TOOL), false);
    const p3 = await engine.handleApprovalProbe({ task_id: 'task_bl_limit', lease_generation: 1, slot_id: 'gemini-1' }, { heartbeatSeq: 13 });
    assert.equal(p3.outcome, APPROVAL_OUTCOMES.WAITING_APPROVAL);
    assert.equal(clickLog.length, 2, '达到 max_auto_approvals_per_task 后严禁再点击');
    assert.equal(gw.privacyViolations.length, 0);
    gateway.destroy();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('审批点击防秒关页砍断 POST：同源 RPC 过滤正反例与 approval_probe_completed 脱敏观测字段', async () => {
  const origin = 'https://gemini.google.com';
  // 1. 正例：同源业务 POST RPC 放行
  assert.equal(
    isRelevantApprovalPostRequest({
      method: 'POST',
      url: 'https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=approve',
      resourceType: 'xhr',
      pageOrigin: origin,
    }),
    true,
  );
  assert.equal(
    isRelevantApprovalPostRequest({
      method: 'post',
      url: 'https://gemini.google.com/u/0/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate',
      resourceType: 'fetch',
      pageOrigin: origin,
    }),
    true,
  );
  // 2. 反例：GET、跨源、静态资源与遥测打点一律排除
  for (const bad of [
    { method: 'GET', url: 'https://gemini.google.com/_/BardChatUi/data/batchexecute', resourceType: 'xhr', pageOrigin: origin },
    { method: 'POST', url: 'https://play.google.com/log', resourceType: 'fetch', pageOrigin: origin },
    { method: 'POST', url: 'https://gemini.google.com/gen_204?e=1', resourceType: 'fetch', pageOrigin: origin },
    { method: 'POST', url: 'https://gemini.google.com/jserror', resourceType: 'fetch', pageOrigin: origin },
    { method: 'POST', url: 'https://gemini.google.com/play/log', resourceType: 'fetch', pageOrigin: origin },
    { method: 'POST', url: 'https://gemini.google.com/api/metrics', resourceType: 'fetch', pageOrigin: origin },
    { method: 'POST', url: 'https://gemini.google.com/api/icon.png', resourceType: 'image', pageOrigin: origin },
  ]) {
    assert.equal(isRelevantApprovalPostRequest(bad), false, `应排除非审批 RPC 请求: ${bad.method} ${bad.url}`);
  }

  // 3. 验证 approval_probe_completed 事件落盘 rpc_settle_reason / post_settled_count / post_click_dwell_ms 且 6 键出站契约零漂移
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm_rpc_settle_audit_'));
  const gw = new MockGatewayServer({ earlyCloseVerified: true });
  try {
    await gw.start();
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      allowHttpLocalhost: true,
      logicalIngressUrls: [gw.baseUrl],
      runnerToken: 'test-runner-token',
      autoApproveSandboxRunCommand: true,
      slots: [{ slot_id: 'gemini-1', cdp_port: 19243, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const memoryGuard = {
      evaluateAdmission: () => ({
        admitNewDispatch: true,
        reason: ADMIT_REASONS.OK,
        availRamMb: 8192,
        totalRamMb: 24576,
        memLoadPct: 50,
        minAvailRamMb: 3584,
        memoryPressure: 'normal',
        activePages: 0,
        maxBrowserPages: 2,
        source: 'mock',
      }),
    };
    const jobLauncher = { getMode: () => 'mock', killAll: async () => {} };
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    chromePool.getExistingSlotCdp = async () => ({ slotId: 'gemini-1', cdpPort: 19243, wsEndpoint: 'ws://127.0.0.1:19243', reused: true });
    chromePool.ensureSlotBrowser = async () => ({ slotId: 'gemini-1', cdpPort: 19243, wsEndpoint: 'ws://127.0.0.1:19243', reused: true });
    const pageAdapter = {
      async openPage() {
        return { page: { url: () => 'https://gemini.google.com/app/thread_rpc_1', isClosed: () => false }, browser: null };
      },
      async inspectPage() {
        return { url: 'https://gemini.google.com/app/thread_rpc_1', title: 'Gemini', bodyText: 'ok' };
      },
      async inspectApprovalCards() {
        return [{
          cardIndex: 0,
          isRemyConfirmationCard: true,
          isIslandConfirmationCard: false,
          visible: true,
          inSidenav: false,
          titleText: '运行命令',
          bodyRowText: 'This action has been flagged as potentially unsafe.',
          detailsText: 'Command: ./solve\nCwd: /tmp',
          buttons: [
            { text: '不允许', isSecondary: true, isPrimary: false, visible: true, disabled: false },
            { text: '允许', isPrimary: true, isSecondary: false, visible: true, disabled: false },
          ],
        }];
      },
      async clickSandboxApprovalButton() {
        return {
          approved: true,
          verifiedBy: 'button_disabled',
          rpcSettleReason: 'post_rpc_2xx',
          postSettledCount: 1,
          postClickDwellMs: 1842,
        };
      },
      async closePage() {},
    };
    const driver = new GeminiDriver({ config: cfg, chromePool, eventLogger, pageAdapter });
    const gateway = new GatewayClient({ config: cfg });
    const engine = new RunnerEngine({
      config: cfg,
      gateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
    });
    await engine.registerAndReconcile();
    ledger.recordIntent({
      taskId: 'task_rpc_audit_1',
      slotId: 'gemini-1',
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_rpc_1',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.setChatUrl('task_rpc_audit_1', 'https://gemini.google.com/app/thread_rpc_1');

    const res = await engine.handleApprovalProbe(
      { task_id: 'task_rpc_audit_1', lease_generation: 1, slot_id: 'gemini-1' },
      { heartbeatSeq: 77 },
    );
    assert.equal(res.outcome, APPROVAL_OUTCOMES.AUTO_APPROVED);
    assert.equal(Object.keys(gw.approvalReports.at(-1).body).length, 6, '出站 approval_report 必须严守 6 键契约零改动');

    const events = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const probeEvt = events.find((e) => e.event_type === 'approval_probe_completed' && e.details?.task_id === 'task_rpc_audit_1');
    assert.ok(probeEvt);
    assert.equal(probeEvt.details.rpc_settle_reason, 'post_rpc_2xx');
    assert.equal(probeEvt.details.post_settled_count, 1);
    assert.equal(probeEvt.details.post_click_dwell_ms, 1842);
    assert.equal(gw.privacyViolations.length, 0);
    gateway.destroy();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('多图上传控件选择（selectFileUploadPlan）：严禁选 [capture] 拍照框、优先多文件框与单文件逐张兜底', () => {
  // 1. 复刻 Gemini 2026 Island 真实 3 个 input[type="file"]：
  //    idx=0 通用 multiple=true；idx=1 accept="image/*" multiple=false capture="environment"；idx=2 通用 multiple=false
  const islandInputs = [
    { idx: 0, accept: '', multiple: true, capture: false, inUploader: false },
    { idx: 1, accept: 'image/*', multiple: false, capture: true, inUploader: false },
    { idx: 2, accept: '', multiple: false, capture: false, inUploader: false },
  ];
  const threeImages = ['/tmp/ref1.png', '/tmp/ref2.jpg', '/tmp/ref3.png'];
  const planImages = selectFileUploadPlan(islandInputs, threeImages);
  assert.equal(planImages.length, 1);
  assert.equal(planImages[0].targetIdx, 0, '必须避开 idx=1 [capture] 并命中 idx=0 通用多文件框');
  assert.equal(planImages[0].mode, 'batch');
  assert.equal(planImages[0].targetCapture, false);
  assert.deepEqual(planImages[0].files, threeImages);

  const mixedFiles = ['/tmp/ref1.png', '/tmp/ref2.jpg', '/tmp/spec.md'];
  const planMixed = selectFileUploadPlan(islandInputs, mixedFiles);
  assert.equal(planMixed.length, 1);
  assert.equal(planMixed[0].targetIdx, 0, '混合图+文档应走 idx=0 一次批量上传');
  assert.equal(planMixed[0].mode, 'batch');
  assert.deepEqual(planMixed[0].files, mixedFiles);

  // 2. 兜底仅剩非拍照 multiple=false 单文件框（前面有 [capture] 拍照陷阱）：
  //    严禁选中 [capture]，命中非拍照单文件框且 >1 文件自动切换 sequential 逐张送入
  const singleFallbackInputs = [
    { idx: 0, accept: 'image/*', multiple: false, capture: true, inUploader: false },
    { idx: 1, accept: 'image/*', multiple: false, capture: false, inUploader: false },
  ];
  const planSeq = selectFileUploadPlan(singleFallbackInputs, ['/tmp/a.png', '/tmp/b.jpg']);
  assert.equal(planSeq.length, 1);
  assert.equal(planSeq[0].targetIdx, 1, '绝不可命中 idx=0 [capture] 拍照陷阱');
  assert.equal(planSeq[0].mode, 'sequential', '非 multiple 控件上传多图必须切 sequential 逐张送入');
  assert.equal(planSeq[0].targetCapture, false);
  assert.deepEqual(planSeq[0].files, ['/tmp/a.png', '/tmp/b.jpg']);

  // 单张图在单文件框下可直接 batch（单文件数组）
  const planSingle = selectFileUploadPlan(singleFallbackInputs, ['/tmp/only.png']);
  assert.equal(planSingle.length, 1);
  assert.equal(planSingle[0].targetIdx, 1);
  assert.equal(planSingle[0].mode, 'batch');

  // 3. 页面全部控件均带 [capture]：严禁选中任何拍照控件，返回空方案交给按钮 filechooser 兜底
  const onlyCaptureInputs = [
    { idx: 0, accept: 'image/*', multiple: false, capture: true, inUploader: false },
    { idx: 1, accept: 'video/*', multiple: true, capture: true, inUploader: false },
  ];
  assert.deepEqual(selectFileUploadPlan(onlyCaptureInputs, ['/tmp/a.png', '/tmp/b.png']), []);

  // 4. 旧版 Gemini 独立非拍照媒体多文件框 + 文档多文件框：混合文件保持双框分型批量上传
  const legacyDualInputs = [
    { idx: 0, accept: 'image/*,video/*', multiple: true, capture: false, inUploader: true },
    { idx: 1, accept: '', multiple: true, capture: false, inUploader: true },
  ];
  const planDualMixed = selectFileUploadPlan(legacyDualInputs, mixedFiles);
  assert.equal(planDualMixed.length, 2);
  assert.equal(planDualMixed[0].targetIdx, 0);
  assert.equal(planDualMixed[0].mode, 'batch');
  assert.deepEqual(planDualMixed[0].files, ['/tmp/ref1.png', '/tmp/ref2.jpg']);
  assert.equal(planDualMixed[1].targetIdx, 1);
  assert.equal(planDualMixed[1].mode, 'batch');
  assert.deepEqual(planDualMixed[1].files, ['/tmp/spec.md']);

  const planDualImages = selectFileUploadPlan(legacyDualInputs, threeImages);
  assert.equal(planDualImages.length, 1);
  assert.equal(planDualImages[0].targetIdx, 0);
  assert.equal(planDualImages[0].mode, 'batch');
  assert.deepEqual(planDualImages[0].files, threeImages);
});

test('平台 15 并发硬上限秒检速败：分类器正反例、零 UNKNOWN_NEEDS_RECONCILE 核心闭环、60s 单槽冷却与观察器兜底', async () => {
  // 1. 纯分类器正反例（严格防侧边栏污染、防生成中/普通正文误杀）
  const zhExact = classifyPlatformTaskLimitSnapshot({
    title: '超出任务数量上限 - Google Gemini',
    isGenerating: false,
    responses: [
      {
        text: '当前正在运行的任务过多（上限：15 个）。请等待部分任务完成后再启动新任务。\n\nthumb_up\nthumb_down\ncontent_copy\nmore_horiz',
        hasCodeOrCanvas: false,
        hasToolCall: false,
      },
    ],
    alerts: [],
  });
  assert.equal(zhExact.detected, true);
  assert.equal(zhExact.matchedBy, 'title_and_response');
  assert.equal(zhExact.titleMatched, true);
  assert.equal(zhExact.reason, 'platform_task_limit_15');

  const zhStandalone = classifyPlatformTaskLimitSnapshot({
    title: 'Google Gemini',
    isGenerating: false,
    responses: [
      {
        text: '当前正在运行的任务过多（上限：15 个）。请等待部分任务完成后再启动新任务。',
        hasCodeOrCanvas: false,
        hasToolCall: false,
      },
    ],
    alerts: [],
  });
  assert.equal(zhStandalone.detected, true);
  assert.equal(zhStandalone.matchedBy, 'standalone_system_response');

  const enExact = classifyPlatformTaskLimitSnapshot({
    title: 'Task limit exceeded - Google Gemini',
    isGenerating: false,
    responses: [
      {
        text: 'Too many tasks are currently running (limit: 15). Please wait for some tasks to finish before starting a new one.',
        hasCodeOrCanvas: false,
        hasToolCall: false,
      },
    ],
    alerts: [],
  });
  assert.equal(enExact.detected, true);
  assert.equal(enExact.matchedBy, 'title_and_response');

  const alertHit = classifyPlatformTaskLimitSnapshot({
    title: 'Google Gemini',
    isGenerating: false,
    responses: [],
    alerts: ['Too many tasks are currently running. Please wait for some tasks to complete before starting a new task.'],
  });
  assert.equal(alertHit.detected, true);
  assert.equal(alertHit.matchedBy, 'system_alert');

  // 反例：正常生成中（Stop 可见）绝不误判
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '超出任务数量上限 - Google Gemini',
      isGenerating: true,
      responses: [{ text: '当前正在运行的任务过多（上限：15 个）。', hasCodeOrCanvas: false, hasToolCall: false }],
    }).detected,
    false,
  );
  // 反例：普通回复提及「上限：15 个」绝不误判
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '并发规划讨论 - Google Gemini',
      isGenerating: false,
      responses: [{ text: '好的，我们把每账号并发上限：15 个写入说明文档并继续分析。', hasCodeOrCanvas: false, hasToolCall: false }],
    }).detected,
    false,
  );
  // 反例：长文引用官方报错原句（>260 字符）绝不误判
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '根因复盘 - Google Gemini',
      isGenerating: false,
      responses: [
        {
          text: `我们在压测日志中捕获了系统提示「当前正在运行的任务过多（上限：15 个）」。${'接下来逐条拆解排查细节与修复方案。'.repeat(20)}`,
          hasCodeOrCanvas: false,
          hasToolCall: false,
        },
      ],
    }).detected,
    false,
  );
  // 反例：含代码块/Canvas 或工具卡片绝不误判
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '超出任务数量上限 - Google Gemini',
      isGenerating: false,
      responses: [{ text: '当前正在运行的任务过多（上限：15 个）。', hasCodeOrCanvas: true, hasToolCall: false }],
    }).detected,
    false,
  );
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '超出任务数量上限 - Google Gemini',
      isGenerating: false,
      responses: [{ text: '当前正在运行的任务过多（上限：15 个）。', hasCodeOrCanvas: false, hasToolCall: true }],
    }).detected,
    false,
  );
  // 反例：多轮对话绝不误判
  assert.equal(
    classifyPlatformTaskLimitSnapshot({
      title: '超出任务数量上限 - Google Gemini',
      isGenerating: false,
      responses: [
        { text: '第一轮正常回复', hasCodeOrCanvas: false, hasToolCall: false },
        { text: '当前正在运行的任务过多（上限：15 个）。', hasCodeOrCanvas: false, hasToolCall: false },
      ],
    }).detected,
    false,
  );

  // 2. RunnerEngine + MockGatewayServer 全链路闭环：
  //    begin_send 放行后命中 PlatformTaskLimitError -> 秒关页 + 单槽 cooldown（另一槽不受影响）
  //    + 心跳先同步 has_chat_url=true / page_open=false / state=cooldown -> 上报 reconcile_confirmed_failed（零 UNKNOWN_NEEDS_RECONCILE）
  //    + 脱敏审计事件 platform_task_limit_15 + 冷却到期自动恢复 READY
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm_platform_limit_'));
  const gw = new MockGatewayServer({ earlyCloseVerified: true });
  try {
    await gw.start();
    const cfg = {
      ...loadConfig({
        dataRoot: tmpRoot,
        allowHttpLocalhost: true,
        logicalIngressUrls: [gw.baseUrl],
        runnerToken: 'test-runner-token',
        slots: [
          { slot_id: 'gemini-1', cdp_port: 19244, keep_warm: true },
          { slot_id: 'gemini-2', cdp_port: 19245, keep_warm: false },
        ],
      }),
      platformTaskLimitCooldownMs: 1000,
    };
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const memoryGuard = {
      evaluateAdmission: () => ({
        admitNewDispatch: true,
        reason: ADMIT_REASONS.OK,
        availRamMb: 8192,
        totalRamMb: 24576,
        memLoadPct: 50,
        minAvailRamMb: 3584,
        memoryPressure: 'normal',
        activePages: 0,
        maxBrowserPages: 2,
        source: 'mock',
      }),
    };
    const jobLauncher = { getMode: () => 'mock', killAll: async () => {} };
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const openPages = new Set();
    let watcherCallback = null;
    let modeNext = 'throw_post_send';
    const fakeDriver = {
      setChatUrlObserver: () => {},
      setMcpAutoApprovalPolicy: () => {},
      setPlatformTaskLimitObserver: (fn) => {
        watcherCallback = fn;
      },
      hasActivePage: (tid) => openPages.has(tid),
      getActivePageCount: () => openPages.size,
      executeDispatch: async ({ taskId, slotId, beforeClickSend }) => {
        const permit = await beforeClickSend({ observedRuntime: { model: 'carbon', mode: 'task' } });
        assert.equal(permit.permitGranted, true);
        if (modeNext === 'throw_post_send') {
          const err = new PlatformTaskLimitError('平台 15 任务并发上限拒单', {
            slotId,
            taskId,
            chatUrl: `https://gemini.google.com/app/thread_limit_${taskId}`,
            matchedBy: 'title_and_response',
            titleMatched: true,
            responseLength: 36,
            detectedAtStage: 'post_send',
          });
          err.pageCloseConfirmed = true;
          throw err;
        }
        openPages.add(taskId);
        return {
          sent: true,
          chatUrl: `https://gemini.google.com/app/thread_ok_${taskId}`,
          observedRuntime: { model: 'carbon', mode: 'task' },
        };
      },
      releasePage: async (tid) => openPages.delete(tid),
      closeAllPages: async () => openPages.clear(),
    };
    const gateway = new GatewayClient({ config: cfg });
    const engine = new RunnerEngine({
      config: cfg,
      gateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver: fakeDriver,
      eventLogger,
    });
    await engine.registerAndReconcile();

    // 2A) post_send 秒检路径
    gw.enqueueTask({
      taskId: 'task_limit_post_send',
      slotId: 'gemini-1',
      actionKind: ACTION_KINDS.NEW_CHAT,
      mode: 'task',
      model: '4_carbon',
    });
    const r1 = await engine.pullAndProcessOnce();
    assert.equal(r1.pulled, true);
    assert.equal(r1.outcome.status, 'platform_task_limit_failed');
    assert.equal(r1.outcome.reasonCode, 'platform_task_limit_15');
    assert.equal(r1.outcome.errorCode, ERROR_CODES.PLATFORM_TASK_LIMIT_REACHED);
    assert.equal(r1.outcome.reportedPhase, PROGRESS_PHASES.RECONCILE_CONFIRMED_FAILED);
    assert.equal(r1.outcome.pageClosed, true);
    assert.equal(openPages.size, 0);

    // 核验网关状态：干净落为 failed，绝不升级 unknown_needs_reconcile！
    const gwTask1 = gw.tasks.get('task_limit_post_send');
    assert.equal(gwTask1.internalPhase, 'failed');
    assert.notEqual(gwTask1.internalPhase, 'unknown_needs_reconcile');

    const rep1 = gw.progressReports.find(
      (p) => p.task_id === 'task_limit_post_send' && p.phase === PROGRESS_PHASES.RECONCILE_CONFIRMED_FAILED,
    );
    assert.ok(rep1, '必须上报 reconcile_confirmed_failed');
    assert.equal(rep1.reason_code, ERROR_CODES.PLATFORM_TASK_LIMIT_REACHED);
    assert.equal(rep1.retryable, true);
    assert.equal(rep1.page_open, false);

    // 核验同步心跳先落盘 has_chat_url=true、page_open=false 与单槽 cooldown，且绝不影响 gemini-2
    const syncHb = gw.heartbeatHistory.find(
      (h) => Array.isArray(h.active_leases) && h.active_leases.some((l) => l.task_id === 'task_limit_post_send'),
    );
    assert.ok(syncHb, '必须在 reconcile_confirmed_failed 前发同步心跳');
    const syncLease = syncHb.active_leases.find((l) => l.task_id === 'task_limit_post_send');
    assert.equal(syncLease.has_chat_url, true);
    assert.equal(syncLease.page_open, false);
    assert.equal(syncHb.slots.find((s) => s.slot_id === 'gemini-1')?.state, SLOT_STATES.COOLDOWN);
    assert.equal(syncHb.slots.find((s) => s.slot_id === 'gemini-2')?.state, SLOT_STATES.READY);
    assert.equal(chromePool.getSlot('gemini-1').state, SLOT_STATES.COOLDOWN);
    assert.equal(engine.isSlotAvailableForPull('gemini-1'), false);
    assert.equal(engine.isSlotAvailableForPull('gemini-2'), true, '单槽冷却绝不可影响另一正常槽位');

    // 2B) 冷却到期自动恢复 READY（手动模拟时钟/实等 1.1s 验收）
    await new Promise((r) => setTimeout(r, 1120));
    assert.equal(chromePool.getSlot('gemini-1').state, SLOT_STATES.READY, '冷却到期后槽位必须自动恢复 READY');
    assert.equal(engine.isSlotAvailableForPull('gemini-1'), true);

    // 2C) 活跃页观察器兜底路径（发单后延迟出现拒单 -> 观察器回调触发同样秒关页速败与冷却）
    modeNext = 'succeed_then_watcher';
    gw.enqueueTask({
      taskId: 'task_limit_watcher',
      slotId: 'gemini-1',
      actionKind: ACTION_KINDS.NEW_CHAT,
      mode: 'task',
      model: '4_carbon',
    });
    const r2 = await engine.pullAndProcessOnce();
    assert.equal(r2.outcome.status, 'prompt_sent_unconfirmed');
    assert.equal(openPages.has('task_limit_watcher'), true);
    assert.equal(typeof watcherCallback, 'function');

    watcherCallback({
      taskId: 'task_limit_watcher',
      slotId: 'gemini-1',
      leaseGeneration: 1,
      messageSeq: 0,
      chatUrl: 'https://gemini.google.com/app/thread_ok_task_limit_watcher',
      matchedBy: 'title_and_response',
      titleMatched: true,
      responseLength: 36,
      detectedAtStage: 'active_watcher',
    });
    await Promise.allSettled(Array.from(engine.inFlightWork));
    assert.equal(openPages.has('task_limit_watcher'), false, '观察器兜底必须秒关页');
    assert.equal(gw.tasks.get('task_limit_watcher').internalPhase, 'failed');
    assert.equal(chromePool.getSlot('gemini-1').state, SLOT_STATES.COOLDOWN);

    // 2D) 竞态防线：已早关页/已认领（early_closed_cloud）任务绝不误杀
    engine.activeLeases.set('task_claimed_safe', {
      taskId: 'task_claimed_safe',
      leaseGeneration: 1,
      slotId: 'gemini-2',
      slotFenceGen: 1,
      messageSeq: 0,
      state: 'early_closed_cloud',
    });
    const safeSkip = await engine.handlePlatformTaskLimitRejection({
      taskId: 'task_claimed_safe',
      leaseGeneration: 1,
      slotId: 'gemini-2',
      chatUrl: 'https://gemini.google.com/app/thread_safe',
    });
    assert.equal(safeSkip.status, 'ignored_already_claimed_or_closed');
    assert.equal(chromePool.getSlot('gemini-2').state, SLOT_STATES.READY);

    // 核验脱敏审计日志与 0 隐私违规
    const events = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const rejEvts = events.filter((e) => e.event_type === 'platform_task_limit_rejected');
    assert.equal(rejEvts.length, 2);
    assert.equal(rejEvts[0].details.reason_code, 'platform_task_limit_15');
    assert.equal(rejEvts[0].details.detected_at_stage, 'post_send');
    assert.equal(rejEvts[1].details.detected_at_stage, 'active_watcher');
    assert.equal(gw.privacyViolations.length, 0, '全程严禁泄露 chat_url 或用户路径');

    await engine.stop();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.2.3 follow_up @Superswarm Mcp 精确匹配、结构化实体核实、防误点与审计事件全链路回归', async () => {
  // 1. 纯函数精确/规范化匹配：严守只命中 Superswarm Mcp，绝不误点 Gmail/Drive/Workspace/衍生变体或父容器
  assert.equal(normalizeMcpMentionLabel('  @Superswarm   MCP \u00a0'), 'superswarm mcp');
  assert.equal(isExactSuperswarmMcpMentionLabel('Gemini Web Mcp Bridge'), true);
  assert.equal(isExactSuperswarmMcpMentionLabel('Superswarm Mcp', 'Superswarm Mcp'), true);
  assert.equal(isExactSuperswarmMcpMentionLabel('  @Superswarm   MCP ', 'Superswarm Mcp'), true);
  assert.equal(isExactSuperswarmMcpMentionLabel('SuperswarmMcp', 'Superswarm Mcp'), true);

  for (const bad of [
    '',
    'Gmail',
    'Google Drive',
    'Google 云端硬盘',
    'Google Workspace',
    'Google Keep',
    'Google Docs',
    'Superswarm Mcp Helper',
    'Superswarm Mcp 2',
    'Superswarm Mcp library 查看所有关联应用',
    '关联应用 Superswarm Mcp',
    'Gmail Superswarm Mcp',
  ]) {
    assert.equal(isExactSuperswarmMcpMentionLabel(bad), false, `绝不可误匹配: ${bad}`);
  }

  // 2. 候选项筛选优先级：button[role="menuitem"] 优先，严格忽略禁用项、不可见项、非菜单角色与其他扩展
  const picked = findSuperswarmMcpMentionCandidate([
    { domIndex: 0, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Gmail', cleanText: 'Gmail' },
    { domIndex: 1, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Google Drive', cleanText: 'Google Drive' },
    { domIndex: 2, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Google Workspace', cleanText: 'Google Workspace' },
    { domIndex: 3, tag: 'button', role: 'menuitem', disabled: true, visible: true, rawText: 'Superswarm Mcp', cleanText: 'Superswarm Mcp' },
    { domIndex: 4, tag: 'div', role: 'option', disabled: false, visible: true, rawText: 'Superswarm Mcp', cleanText: 'Superswarm Mcp' },
    { domIndex: 5, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'icon Superswarm Mcp', cleanText: 'Superswarm Mcp' },
    { domIndex: 6, tag: 'div', role: 'menuitem', disabled: false, visible: true, rawText: 'Superswarm Mcp Helper', cleanText: 'Superswarm Mcp Helper' },
  ], 'Superswarm Mcp');
  assert.ok(picked);
  assert.equal(picked.domIndex, 5, '必须优先精确选中可见非禁用的 button[role="menuitem"]');
  assert.equal(picked.matchedLabel, 'Superswarm Mcp');

  const noMatch = findSuperswarmMcpMentionCandidate([
    { domIndex: 0, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Gmail', cleanText: 'Gmail' },
    { domIndex: 1, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Google Drive', cleanText: 'Google Drive' },
    { domIndex: 2, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Superswarm Mcp Helper', cleanText: 'Superswarm Mcp Helper' },
  ], 'Superswarm Mcp');
  assert.equal(noMatch, null, '不含精确匹配项时必须返回 null，绝不误点其他扩展');

  // 3. 结构化实体核实：双兼容 Island Lexical <strong> 与老 Angular Quill inline-chip/at-mention-chip，绝不把裸纯文本当成功
  assert.deepEqual(
    verifyLexicalMcpMentionEntity({
      editorText: '@Superswarm Mcp ',
      entities: [{ tag: 'strong', text: '@Superswarm Mcp', isLexicalText: true, isMentionAttr: false, contentEditable: null }],
    }, 'Superswarm Mcp'),
    { verified: true, entityTag: 'strong', entityText: '@Superswarm Mcp' },
  );
  assert.deepEqual(
    verifyLexicalMcpMentionEntity({
      editorText: '\ufeffSuperswarm Mcp\ufeff ',
      entities: [
        { tag: 'span', text: '\ufeffSuperswarm Mcp\ufeff', isLexicalText: false, isMentionAttr: false, isAtMentionChip: false, chipRawText: '@Superswarm Mcp', docChipTitle: null, contentEditable: null },
      ],
    }, 'Superswarm Mcp'),
    { verified: true, entityTag: 'inline-chip', entityText: '@Superswarm Mcp' },
  );
  assert.deepEqual(
    verifyLexicalMcpMentionEntity({
      editorText: '\ufeffSuperswarm Mcp\ufeff ',
      entities: [
        { tag: 'span', text: 'Superswarm Mcp', isLexicalText: false, isMentionAttr: false, isAtMentionChip: true, chipRawText: null, docChipTitle: 'Superswarm Mcp', contentEditable: null },
      ],
    }, 'Superswarm Mcp'),
    { verified: true, entityTag: 'at-mention-chip', entityText: '@Superswarm Mcp' },
  );
  assert.equal(
    verifyLexicalMcpMentionEntity({
      editorText: '\ufeffGoogle Keep\ufeff ',
      entities: [
        { tag: 'span', text: 'Google Keep', isLexicalText: false, isMentionAttr: false, isAtMentionChip: true, chipRawText: '@Google Keep', docChipTitle: 'Google Keep', contentEditable: null },
      ],
    }, 'Superswarm Mcp').verified,
    false,
    '其他扩展的 Quill 芯片绝不可误判为 Superswarm Mcp 实体',
  );
  // 老 Angular 菜单内 aria-hidden 内容被剥空时，仍须凭 titleText/ariaLabel 严格精确匹配
  const qlPicked = findSuperswarmMcpMentionCandidate([
    { domIndex: 0, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Google Keep Create notes', cleanText: '', titleText: 'Google Keep', ariaLabel: 'Google Keep, Create notes' },
    { domIndex: 1, tag: 'button', role: 'menuitem', disabled: false, visible: true, rawText: 'Superswarm Mcp', cleanText: '', titleText: 'Superswarm Mcp', ariaLabel: 'Superswarm Mcp' },
  ], 'Superswarm Mcp');
  assert.ok(qlPicked);
  assert.equal(qlPicked.domIndex, 1);
  assert.equal(qlPicked.matchedLabel, 'Superswarm Mcp');
  assert.equal(
    verifyLexicalMcpMentionEntity({
      editorText: '@Superswarm Mcp ',
      entities: [{ tag: 'span', text: '@Superswarm Mcp', isLexicalText: false, isMentionAttr: false, contentEditable: null }],
    }).verified,
    false,
    '无结构化标记的普通 span 绝不可误判为热重挂成功',
  );
  assert.equal(
    verifyLexicalMcpMentionEntity({
      editorText: 'Superswarm Mcp',
      entities: [{ tag: 'strong', text: 'Superswarm Mcp', isLexicalText: true, isMentionAttr: false, contentEditable: null }],
    }).verified,
    false,
    '缺少 @ 前缀的加粗词绝不可误判为关联应用实体',
  );
  assert.equal(
    verifyLexicalMcpMentionEntity({
      editorText: '@Gmail ',
      entities: [{ tag: 'strong', text: '@Gmail', isLexicalText: true, isMentionAttr: false, contentEditable: null }],
    }).verified,
    false,
  );

  // 4. GeminiDriver.executeDispatch 链路：仅 follow_up 触发 reattachSuperswarmMcp 并落脱敏审计事件 follow_up_mcp_reattached
  const tmpDir = makeTempDir('reattach-driver');
  try {
    const cfg = loadConfig({
      dataRoot: tmpDir,
      slots: [{ slot_id: 'gemini-1', cdp_port: 19246, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const chromePool = {
      ensureSlotBrowser: async () => ({ cdpPort: 19246, profileDir: tmpDir }),
      markSlotActive: () => {},
      pauseSlot: () => {},
    };
    const fillCalls = [];
    let nextFillReturn = {
      attempted: true,
      reattached: true,
      reason: 'ok',
      matchedItemText: 'Superswarm Mcp',
      menuItemCount: 7,
      entityTag: 'strong',
      elapsedMs: 320,
    };
    const mockAdapter = {
      openPage: async (_cdpPort, url) => ({
        browser: {},
        page: { url: () => url, isClosed: () => false, close: async () => {} },
      }),
      closePage: async () => {},
      inspectPage: async () => ({ url: 'https://gemini.google.com/app/thread_reattach_1', title: 'Gemini', bodyText: '' }),
      detectGeneratingState: async () => ({ isGenerating: false, indicator: null }),
      inspectApprovalCards: async () => ({ cards: [], allCardsCount: 0 }),
      selectModeAndModel: async () => ({ observedMode: 'task', observedModel: '4_carbon' }),
      fillPrompt: async (_page, prompt, options) => {
        fillCalls.push({ prompt, options });
        return options?.reattachSuperswarmMcp ? nextFillReturn : null;
      },
      clickSend: async () => ({ chatUrl: 'https://gemini.google.com/app/thread_reattach_1' }),
      getUrl: async () => 'https://gemini.google.com/app/thread_reattach_1',
    };
    const driver = new GeminiDriver({
      config: cfg,
      chromePool,
      pageAdapter: mockAdapter,
      eventLogger,
    });

    // 4A) new_chat 绝不传 reattachSuperswarmMcp，也不发 follow_up_mcp_reattached
    const ncRes = await driver.executeDispatch({
      slotId: 'gemini-1',
      taskId: 'task_reattach_nc',
      leaseGeneration: 1,
      messageSeq: 0,
      actionKind: ACTION_KINDS.NEW_CHAT,
      mode: 'task',
      model: '4_carbon',
      prompt: '新建任务正文',
      beforeClickSend: async () => ({ permitGranted: true }),
    });
    assert.equal(ncRes.sent, true);
    assert.equal(fillCalls[0].options, undefined);
    await driver.releasePage('task_reattach_nc');

    // 4B) follow_up 正例热重挂
    const fuOk = await driver.executeDispatch({
      slotId: 'gemini-1',
      taskId: 'task_reattach_fu_ok',
      leaseGeneration: 1,
      messageSeq: 2,
      actionKind: ACTION_KINDS.FOLLOW_UP,
      chatUrl: 'https://gemini.google.com/app/thread_reattach_1',
      prompt: '请检查并交卷',
      beforeClickSend: async () => ({ permitGranted: true }),
    });
    assert.equal(fuOk.sent, true);
    assert.equal(fillCalls[1].options?.reattachSuperswarmMcp, true);
    assert.equal(fuOk.mcpReattach?.reattached, true);
    assert.equal(fuOk.mcpReattach?.reason, 'ok');
    await driver.releasePage('task_reattach_fu_ok');

    // 4C) follow_up 降级反例（无精确菜单项）
    nextFillReturn = {
      attempted: true,
      reattached: false,
      reason: 'menu_item_not_found',
      matchedItemText: null,
      menuItemCount: 5,
      entityTag: null,
      elapsedMs: 520,
    };
    const fuDeg = await driver.executeDispatch({
      slotId: 'gemini-1',
      taskId: 'task_reattach_fu_deg',
      leaseGeneration: 1,
      messageSeq: 3,
      actionKind: ACTION_KINDS.FOLLOW_UP,
      chatUrl: 'https://gemini.google.com/app/thread_reattach_1',
      prompt: '降级纯文本照常发送',
      beforeClickSend: async () => ({ permitGranted: true }),
    });
    assert.equal(fuDeg.sent, true);
    assert.equal(fuDeg.mcpReattach?.reattached, false);
    assert.equal(fuDeg.mcpReattach?.reason, 'menu_item_not_found');
    await driver.releasePage('task_reattach_fu_deg');

    const evts = fs.readFileSync(cfg.paths.eventLogPath, 'utf8')
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l))
      .filter((e) => e.event_type === 'follow_up_mcp_reattached');
    assert.equal(evts.length, 2, '仅 2 次 follow_up 应记录 follow_up_mcp_reattached，new_chat 不记');
    assert.equal(evts[0].details.reattached, true);
    assert.equal(evts[0].details.degraded, false);
    assert.equal(evts[0].details.reason, 'ok');
    assert.equal(evts[0].details.entity_tag, 'strong');
    assert.equal(evts[1].details.reattached, false);
    assert.equal(evts[1].details.degraded, true);
    assert.equal(evts[1].details.reason, 'menu_item_not_found');
    assert.equal(JSON.stringify(evts).includes('thread_reattach_1'), false, '审计事件绝不可泄露 chat_url');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('ipv4-client downloadStreamToFile 幂等下载瞬态断流/5xx/429 有界退避重试、清残 .part 与 4xx/SHA/超限/Abort 0 重试必红', async () => {
  // 1. 纯函数 isRetryableDownloadError 正反例校验
  for (const code of ['ECONNRESET', 'EPIPE', 'ETIMEDOUT', 'ECONNREFUSED', 'ERR_STREAM_PREMATURE_CLOSE']) {
    const e = new Error('transient');
    e.code = code;
    assert.equal(isRetryableDownloadError(e), true, `应重试网络错误 ${code}`);
  }
  assert.equal(isRetryableDownloadError(new Error('socket hang up')), true);
  assert.equal(isRetryableDownloadError(new Error('aborted')), true);
  for (const st of [429, 500, 502, 503, 504, 530]) {
    const e = new Error(`HTTP ${st}`);
    e.statusCode = st;
    assert.equal(isRetryableDownloadError(e), true, `应重试 HTTP ${st}`);
  }
  for (const st of [400, 401, 403, 404, 409, 410, 422]) {
    const e = new Error(`HTTP ${st}`);
    e.statusCode = st;
    assert.equal(isRetryableDownloadError(e), false, `严禁重试 HTTP ${st}`);
  }
  for (const code of [ERROR_CODES.ATTACHMENT_CHECKSUM_MISMATCH, ERROR_CODES.ATTACHMENT_TOO_LARGE, 'ABORT_ERR']) {
    const e = new Error(code);
    e.code = code;
    assert.equal(isRetryableDownloadError(e), false, `严禁重试 ${code}`);
  }

  // 2. 真实本机 HTTP 夹具测试（覆盖半途 socket.destroy() 断流、503/429、多入口轮转、404/SHA错/超限/AbortSignal 必红）
  const payload = Buffer.from('SuperSwarm-attachment-payload-0123456789-'.repeat(400), 'utf8');
  const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');
  const corruptedPayload = Buffer.from(payload);
  corruptedPayload[10] ^= 0xff;

  const hits = new Map();
  const bump = (key) => {
    const n = (hits.get(key) || 0) + 1;
    hits.set(key, n);
    return n;
  };

  const srv1 = http.createServer((req, res) => {
    const key = req.url || '/';
    const n = bump(`s1:${key}`);
    if (key === '/flaky-destroy-twice') {
      if (n <= 2) {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
        res.write(payload.subarray(0, Math.floor(payload.length * (n === 1 ? 0.25 : 0.6))));
        setTimeout(() => res.socket?.destroy(), 15);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
      res.end(payload);
      return;
    }
    if (key === '/flaky-503-429') {
      if (n === 1) {
        res.writeHead(503, { 'Content-Type': 'text/plain' });
        res.end('gateway busy');
        return;
      }
      if (n === 2) {
        res.writeHead(429, { 'Content-Type': 'text/plain' });
        res.end('rate limited');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
      res.end(payload);
      return;
    }
    if (key === '/multi-ingress-ok') {
      if (n === 1) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('bad gateway');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
      res.end(payload);
      return;
    }
    if (key === '/always-404') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
      return;
    }
    if (key === '/always-corrupt-sha') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(corruptedPayload.length) });
      res.end(corruptedPayload);
      return;
    }
    if (key === '/too-large') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
      res.end(payload);
      return;
    }
    if (key === '/abort-during-backoff') {
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      res.end('retry later');
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const srv2 = http.createServer((req, res) => {
    const key = req.url || '/';
    bump(`s2:${key}`);
    if (key === '/multi-ingress-ok') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(payload.length) });
      res.write(payload.subarray(0, 128));
      setTimeout(() => res.socket?.destroy(), 15);
      return;
    }
    res.writeHead(503);
    res.end();
  });

  const tmpDir = makeTempDir('dl-retry-http');
  await new Promise((r) => srv1.listen(0, '127.0.0.1', r));
  await new Promise((r) => srv2.listen(0, '127.0.0.1', r));
  const base1 = `http://127.0.0.1:${srv1.address().port}`;
  const base2 = `http://127.0.0.1:${srv2.address().port}`;
  const singleClient = new LogicalIngressHttpClient({ ingressUrls: [base1], preferIpv4: true });
  const multiClient = new LogicalIngressHttpClient({ ingressUrls: [base1, base2], preferIpv4: true });

  try {
    // 2A) 单入口前 2 次半途 socket.destroy() 断流 -> 第 3 次满血落盘校验 SHA-256 通过且 0 残留 .part
    const destDestroy = path.join(tmpDir, 'ok-after-destroy.bin');
    const rDestroy = await singleClient.downloadStreamToFile('/flaky-destroy-twice', {
      destPath: destDestroy,
      expectedSha256: expectedSha,
      retryDelaysMs: [40, 80],
    });
    assert.equal(hits.get('s1:/flaky-destroy-twice'), 3);
    assert.equal(rDestroy.downloadAttempts, 3);
    assert.equal(rDestroy.sha256, expectedSha);
    assert.equal(rDestroy.totalBytes, payload.length);
    assert.deepEqual(fs.readFileSync(destDestroy), payload);
    assert.deepEqual(fs.readdirSync(tmpDir).filter((f) => f.includes('.part.')), [], '重试成功后绝不可残留 .part 文件');

    // 2B) 单入口 503 -> 429 -> 200 恢复落盘
    const dest503 = path.join(tmpDir, 'ok-after-503-429.bin');
    const r503 = await singleClient.downloadStreamToFile('/flaky-503-429', {
      destPath: dest503,
      expectedSha256: expectedSha,
      retryDelaysMs: [30, 60],
    });
    assert.equal(hits.get('s1:/flaky-503-429'), 3);
    assert.equal(r503.downloadAttempts, 3);
    assert.equal(r503.sha256, expectedSha);

    // 2C) 多入口轮转 + 瞬态重试：入口 1 (502) -> 快切入口 2 (socket.destroy) -> 退避切回入口 1 (200)
    const destMulti = path.join(tmpDir, 'ok-multi-ingress.bin');
    const rMulti = await multiClient.downloadStreamToFile('/multi-ingress-ok', {
      destPath: destMulti,
      expectedSha256: expectedSha,
      retryDelaysMs: [40, 80],
    });
    assert.equal(hits.get('s1:/multi-ingress-ok'), 2);
    assert.equal(hits.get('s2:/multi-ingress-ok'), 1);
    assert.equal(rMulti.downloadAttempts, 3);
    assert.equal(rMulti.sha256, expectedSha);

    // 2D) 必红反例：HTTP 404 严格 0 重试秒拒
    const dest404 = path.join(tmpDir, 'fail-404.bin');
    await assert.rejects(
      () => singleClient.downloadStreamToFile('/always-404', {
        destPath: dest404,
        expectedSha256: expectedSha,
        retryDelaysMs: [30, 60],
      }),
      (err) => err.statusCode === 404 && err.downloadAttempts === 1,
    );
    assert.equal(hits.get('s1:/always-404'), 1, 'HTTP 404 必须 0 重试秒拒');
    assert.equal(fs.existsSync(dest404), false);

    // 2E) 必红反例：SHA-256 校验错严格 0 重试秒拒且清残
    const destBadSha = path.join(tmpDir, 'fail-bad-sha.bin');
    await assert.rejects(
      () => singleClient.downloadStreamToFile('/always-corrupt-sha', {
        destPath: destBadSha,
        expectedSha256: expectedSha,
        retryDelaysMs: [30, 60],
      }),
      (err) => err.code === ERROR_CODES.ATTACHMENT_CHECKSUM_MISMATCH && err.downloadAttempts === 1,
    );
    assert.equal(hits.get('s1:/always-corrupt-sha'), 1, 'SHA-256 校验不匹配必须 0 重试秒拒');
    assert.equal(fs.existsSync(destBadSha), false);

    // 2F) 必红反例：ATTACHMENT_TOO_LARGE 严格 0 重试秒拒
    const destLarge = path.join(tmpDir, 'fail-large.bin');
    await assert.rejects(
      () => singleClient.downloadStreamToFile('/too-large', {
        destPath: destLarge,
        expectedSha256: expectedSha,
        maxBytes: 1024,
        retryDelaysMs: [30, 60],
      }),
      (err) => err.code === ERROR_CODES.ATTACHMENT_TOO_LARGE && err.downloadAttempts === 1,
    );
    assert.equal(hits.get('s1:/too-large'), 1, '超上限必须 0 重试秒拒');

    // 2G) 必红反例：退避等待期间 AbortSignal 取消 -> 立即中止抛 ABORT_ERR 且不发第 2 次请求
    const ac = new AbortController();
    const tAbort0 = Date.now();
    setTimeout(() => ac.abort(), 120);
    await assert.rejects(
      () => singleClient.downloadStreamToFile('/abort-during-backoff', {
        destPath: path.join(tmpDir, 'fail-abort.bin'),
        expectedSha256: expectedSha,
        retryDelaysMs: [3000, 3000],
        signal: ac.signal,
      }),
      (err) => err.code === 'ABORT_ERR',
    );
    assert.ok(Date.now() - tAbort0 < 1500, '退避期间收到 AbortSignal 必须秒退');
    assert.equal(hits.get('s1:/abort-during-backoff'), 1, '取消后绝不可继续重试');

    assert.deepEqual(fs.readdirSync(tmpDir).filter((f) => f.includes('.part.')), [], '全部正反例结束后绝不可残留任何 .part 文件');
  } finally {
    singleClient.destroy();
    multiClient.destroy();
    await new Promise((r) => srv1.close(r));
    await new Promise((r) => srv2.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('V2.2.4 纯策略与契约必红：正式目录 helium/neon/carbon、双读兼容、4_hydrogen 禁偷换、防误点自动与 chat 思考等级严校', () => {
  // 1. 正式目录与双槽一致锚点
  assert.deepEqual(Object.values(GEMINI_MODELS), ['helium', 'neon', 'carbon']);
  assert.deepEqual(Object.values(GEMINI_CHAT_EFFORTS), ['low', 'medium', 'high']);
  assert.equal(GEMINI_MODEL_OPTION_TEST_IDS.helium, 'bard-mode-option-56fdd199312815e2');
  assert.equal(GEMINI_MODEL_OPTION_TEST_IDS.neon, 'bard-mode-option-797f3d0293f288ad');
  assert.equal(GEMINI_MODEL_OPTION_TEST_IDS.carbon, 'bard-mode-option-95a4c0abcba24364');
  assert.equal(GEMINI_AUTO_MODEL_OPTION_TEST_ID, 'bard-mode-option-1d44b34bcaa1c04d');

  // 2. normalizeModelLabel 与 resolveRequestedGeminiModel（覆盖 Island check_small / 老 Angular aria-label / 4_hydrogen 禁偷换）
  assert.equal(normalizeModelLabel('日常帮助\nHelium'), 'helium');
  assert.equal(normalizeModelLabel('check_small\n代码和复杂工作\nCarbon'), 'carbon');
  assert.equal(normalizeModelLabel('已选模型：Helium'), 'helium');
  assert.equal(normalizeModelLabel('打开模式选择器，当前模式为“Neon”'), 'neon');
  assert.equal(normalizeModelLabel('Carbon keyboard_arrow_down'), 'carbon');
  assert.equal(normalizeModelLabel('check_smallHelium'), 'helium');
  assert.equal(normalizeModelLabel('check_smallCarbon'), 'carbon');
  assert.equal(normalizeModelLabel('keyboard_arrow_downHelium'), 'helium');
  assert.equal(normalizeModelLabel('4_carbon'), 'carbon');
  assert.equal(normalizeModelLabel('4_neon'), 'neon');
  assert.equal(normalizeModelLabel('自动\n根据需求调整回答'), null);
  assert.equal(normalizeModelLabel('4_hydrogen'), null);
  assert.equal(normalizeModelLabel('4 Hydrogen'), null);
  assert.equal(isDeprecatedGeminiModel('4_hydrogen'), true);
  assert.equal(isDeprecatedGeminiModel('hydrogen'), true);
  assert.equal(isDeprecatedGeminiModel('helium'), false);

  // 2b. Google zh-CN 中文元素译名适配（「氦」真机实证 + 防御性「氖」「碳」，严防「氦气/低碳/氢」误撞与偷换）
  assert.equal(normalizeModelLabel('氦'), 'helium');
  assert.equal(normalizeModelLabel('氦 keyboard_arrow_down'), 'helium');
  assert.equal(normalizeModelLabel('氦keyboard_arrow_down'), 'helium');
  assert.equal(normalizeModelLabel('已选模型：氦'), 'helium');
  assert.equal(normalizeModelLabel('打开模式选择器，当前模式为“氦”'), 'helium');
  assert.equal(normalizeModelLabel('check_small\n日常帮助\n氦'), 'helium');
  assert.equal(normalizeModelLabel('Helium (氦)'), 'helium');
  assert.equal(normalizeModelLabel('氖'), 'neon');
  assert.equal(normalizeModelLabel('已选模型：氖'), 'neon');
  assert.equal(normalizeModelLabel('碳'), 'carbon');
  assert.equal(normalizeModelLabel('已选模型：碳'), 'carbon');
  assert.equal(normalizeModelLabel('氦气球'), null);
  assert.equal(normalizeModelLabel('低碳环保'), null);
  assert.equal(normalizeModelLabel('氖灯'), null);
  assert.equal(normalizeModelLabel('氦 Neon'), null);
  assert.equal(normalizeModelLabel('氦 碳'), null);
  assert.equal(normalizeModelLabel('已选模型：氢'), null);
  assert.equal(normalizeModelLabel('氫'), null);
  assert.equal(normalizeModelLabel('4 氢'), null);
  assert.equal(normalizeModelLabel('4 氫'), null);
  assert.equal(isDeprecatedGeminiModel('已选模型：氢'), true);
  assert.equal(isDeprecatedGeminiModel('氫'), true);
  assert.equal(isDeprecatedGeminiModel('4 氢'), true);
  assert.equal(isDeprecatedGeminiModel('氢致开裂'), false);
  assert.equal(isDeprecatedGeminiModel('氦'), false);
  assert.equal(normalizeModelLabel('已选模型：氦 低'), 'helium');
  assert.equal(normalizeModelLabel('氦 高'), 'helium');
  assert.equal(normalizeModelLabel('碳 中'), 'carbon');
  assert.equal(normalizeModelLabel('氖 高'), 'neon');
  assert.deepEqual(buildObservedRuntime({ mode: '任务', model: '氦' }), { model: 'helium', mode: 'task' });
  assert.deepEqual(buildObservedRuntime({ mode: '对话', model: '已选模型：氦 低', effort: 'low' }), { model: 'helium', mode: 'chat', effort: 'low' });
  assert.deepEqual(buildObservedRuntime({ mode: '对话', model: '碳 中', effort: 'medium' }), { model: 'carbon', mode: 'chat', effort: 'medium' });
  assert.deepEqual(buildObservedRuntime({ mode: '对话', model: '氖 高', effort: 'high' }), { model: 'neon', mode: 'chat', effort: 'high' });

  assert.deepEqual(resolveRequestedGeminiModel('helium'), { ok: true, model: 'helium', deprecated: false, legacyAlias: false });
  assert.deepEqual(resolveRequestedGeminiModel('4_carbon'), { ok: true, model: 'carbon', deprecated: false, legacyAlias: true });
  assert.deepEqual(resolveRequestedGeminiModel('4_neon'), { ok: true, model: 'neon', deprecated: false, legacyAlias: true });
  const depH = resolveRequestedGeminiModel('4_hydrogen');
  assert.equal(depH.ok, false);
  assert.equal(depH.deprecated, true);
  assert.equal(depH.code, ERROR_CODES.MODEL_UNAVAILABLE);
  assert.match(depH.message, /helium/);
  assert.equal(resolveRequestedGeminiModel('hydrogen').deprecated, true);
  assert.equal(resolveRequestedGeminiModel('5_carbon').ok, false);
  assert.equal(resolveRequestedGeminiModel('auto').ok, false);

  // 3. buildModelSelectorSpec 与防误点「自动」
  const heliumSpec = buildModelSelectorSpec('helium');
  assert.equal(heliumSpec.dataTestId, 'bard-mode-option-56fdd199312815e2');
  assert.equal(heliumSpec.dataModeId, '56fdd199312815e2');
  assert.deepEqual(heliumSpec.excludedDataTestIds, ['bard-mode-option-1d44b34bcaa1c04d']);
  assert.deepEqual(buildModelCandidates('helium'), ['Helium', '氦']);
  assert.deepEqual(buildModelCandidates('neon'), ['Neon', '4 Neon', '氖']);
  assert.deepEqual(buildModelCandidates('carbon'), ['Carbon', '4 Carbon', '碳']);
  assert.deepEqual(buildModelCandidates('4_hydrogen'), []);
  assert.equal(buildModelSelectorSpec('4_hydrogen'), null);

  // 4. normalizeEffortLabel 严防「低 / 快速、高效」副标题中含「高」字误判 & 老 Angular 空白主项绝不瞎填 low
  assert.equal(normalizeEffortRequest('low'), 'low');
  assert.equal(normalizeEffortRequest('MEDIUM'), 'medium');
  assert.equal(normalizeEffortRequest('high'), 'high');
  assert.equal(normalizeEffortRequest('低'), null);
  assert.equal(normalizeEffortRequest('ultra'), null);

  assert.equal(normalizeEffortLabel('check_small\n低\n快速、高效'), 'low', '副标题「快速、高效」含「高」字绝不可误判为 high 或冲突 null');
  assert.equal(normalizeEffortLabel('低\n快速、高效'), 'low');
  assert.equal(normalizeEffortLabel('低 快速、高效'), 'low');
  assert.equal(normalizeEffortLabel('中\n深度适中'), 'medium');
  assert.equal(normalizeEffortLabel('高\n超级详尽'), 'high');
  assert.equal(normalizeEffortLabel('思考等级\n低\nkeyboard_arrow_right'), 'low');
  assert.equal(normalizeEffortLabel('思考等级\n中\nkeyboard_arrow_right'), 'medium');
  assert.equal(normalizeEffortLabel('思考等级\n高\nkeyboard_arrow_right'), 'high');
  assert.equal(normalizeEffortLabel('Thinking level\nHigh'), 'high');
  assert.equal(normalizeEffortLabel('Thinking level - High'), 'high');
  assert.equal(normalizeEffortLabel('Thinking level, Low'), 'low');
  assert.equal(normalizeEffortLabel('思考等级，高'), 'high');
  assert.equal(normalizeEffortLabel('check_smallLow\nFast, efficient'), 'low');
  assert.equal(normalizeEffortLabel('Low - Fast, efficient'), 'low');
  assert.equal(normalizeEffortLabel('低快速、高效'), 'low');
  assert.equal(normalizeEffortLabel('Low\nFast, efficient'), 'low');
  assert.equal(normalizeEffortLabel('Medium\nBalanced depth'), 'medium');
  assert.equal(normalizeEffortLabel('High\nSuper thorough'), 'high');
  assert.equal(normalizeEffortLabel('思考等级'), null, '老 Angular 一级菜单项仅写「思考等级」无档位时必须返回 null，绝不瞎填 low');
  assert.equal(normalizeEffortLabel('低 快速、高效\n中 深度适中\n高 超级详尽'), null, '整块多档文本必须返回 null');
  assert.equal(normalizeEffortLabel('Low Fast, efficient Medium Balanced depth High Super thorough'), null, '英文单行多档拼接绝不可穿透误判为 low');
  assert.equal(normalizeEffortLabel('Low Fast High'), null);
  assert.equal(normalizeEffortLabel('Medium Balanced Low'), null);
  assert.equal(normalizeEffortLabel('High Deep Low'), null);
  assert.equal(normalizeEffortLabel('自动\n根据需求调整回答'), null);

  // 5. verifySelectedModeAndModel / buildObservedRuntime / assertObservedRuntimeContract 全组合正反例
  assert.deepEqual(
    verifySelectedModeAndModel({
      observedMode: '任务',
      observedModel: 'Helium',
      observedEffort: 'low', // 即使意外传入，task 模式下也必被剥离为 null
      expectedMode: 'task',
      expectedModel: 'helium',
    }),
    { ok: true, mode: 'task', model: 'helium', effort: null },
  );
  assert.throws(
    () => verifySelectedModeAndModel({
      observedMode: '任务',
      observedModel: 'Carbon',
      observedEffort: 'high',
      expectedMode: 'task',
      expectedModel: 'carbon',
      expectedEffort: 'high',
    }),
    DomVerificationError,
    'task 模式显式要求 effort 必须抛 DomVerificationError',
  );
  assert.deepEqual(
    verifySelectedModeAndModel({
      observedMode: '对话',
      observedModel: 'Helium',
      observedEffort: '高\n超级详尽',
      expectedMode: 'chat',
      expectedModel: 'helium',
      expectedEffort: 'high',
    }),
    { ok: true, mode: 'chat', model: 'helium', effort: 'high' },
  );
  assert.throws(
    () => verifySelectedModeAndModel({
      observedMode: '对话',
      observedModel: 'Helium',
      observedEffort: '低\n快速、高效',
      expectedMode: 'chat',
      expectedModel: 'helium',
      expectedEffort: 'high',
    }),
    DomVerificationError,
    'chat 模式显式要求 effort 与实读不符必须抛 DomVerificationError',
  );
  assert.throws(
    () => verifySelectedModeAndModel({
      observedMode: '对话',
      observedModel: 'Helium',
      observedEffort: null,
      expectedMode: 'chat',
      expectedModel: 'helium',
      expectedEffort: 'medium',
    }),
    DomVerificationError,
    'chat 模式显式要求 effort 但网页不可证必须抛 DomVerificationError',
  );
  assert.deepEqual(
    verifySelectedModeAndModel({
      observedMode: '对话',
      observedModel: 'Helium',
      observedEffort: null,
      expectedMode: 'chat',
      expectedModel: 'helium',
    }),
    { ok: true, mode: 'chat', model: 'helium', effort: null },
    'chat 模式省略 effort 且不可证时允许放行但 effort 必须为 null（绝不瞎填 low）',
  );

  assert.deepEqual(buildObservedRuntime({ mode: 'task', model: 'helium', effort: 'high' }), { model: 'helium', mode: 'task' });
  assert.deepEqual(buildObservedRuntime({ mode: 'chat', model: 'helium', effort: 'medium' }), { model: 'helium', mode: 'chat', effort: 'medium' });
  assert.deepEqual(buildObservedRuntime({ mode: 'chat', model: 'helium', effort: null }), { model: 'helium', mode: 'chat' });

  assert.doesNotThrow(() => assertObservedRuntimeContract({ model: 'helium', mode: 'chat', effort: 'high' }));
  assert.doesNotThrow(() => assertObservedRuntimeContract({ model: 'helium', mode: 'chat' }));
  assert.doesNotThrow(() => assertObservedRuntimeContract({ model: 'carbon', mode: 'task' }));
  assert.throws(
    () => assertObservedRuntimeContract({ model: 'carbon', mode: 'task', effort: 'low' }),
    /仅允许在 mode=chat/,
    'task 模式带 effort 必须被契约守卫拦截',
  );
  assert.throws(
    () => assertObservedRuntimeContract({ model: 'helium', mode: 'chat', effort: null }),
    /白名单思考等级枚举/,
    'observed_runtime 中不可证应省略 effort 键，不得传 effort: null',
  );
  assert.throws(
    () => assertObservedRuntimeContract({ model: 'helium', mode: 'chat', effort: 'ultra' }),
    /白名单思考等级枚举/,
  );

  // 6. assertSampleReportContract 可选 requested_effort / observed_effort 组合必红
  const baseSample = {
    session_gen: 1,
    probe_id: 'spd_v224_1',
    slot_id: 'gemini-1',
    requested_model: 'helium',
    observed_model: 'helium',
    requested_effort: 'high',
    observed_effort: 'high',
    mode: 'chat',
    prompt_profile: 'high_entropy_zh_en_v1',
    outcome: SAMPLE_OUTCOMES.COMPLETED,
    sample_quality: SAMPLE_QUALITIES.OK,
    skip_or_error_reason: null,
    t_req_to_think_ms: 800,
    t_req_to_answer_ms: 1200,
    t_10_90_ms: 2000,
    t_total_ms: 3500,
    render_lag_ms: 50,
    first_chunk_chars: 24,
    chunk_count: 15,
    max_chunk_jump_ratio: 0.1,
    ols_r2: 0.99,
    answer_chars: 2000,
    chars_cjk: 1800,
    chars_ascii: 200,
    utf8_bytes: 5600,
    tokenizer_version: 'tok_est_v1',
    est_tokens: 1310,
    steady_cps: 50,
    steady_est_tps: 32.75,
    dup_ngram_ratio: 0.02,
    observed_at: Date.now(),
  };
  assert.doesNotThrow(() => assertSampleReportContract(baseSample));
  assert.doesNotThrow(() => assertSampleReportContract({ ...baseSample, requested_effort: null, observed_effort: 'low' }));
  assert.doesNotThrow(() => assertSampleReportContract({ ...baseSample, requested_effort: null, observed_effort: null }));
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, requested_effort: 'high', observed_effort: 'low' }),
    /observed_effort 必须严格匹配/,
  );
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, requested_effort: 'high', observed_effort: null }),
    /observed_effort 必须严格匹配/,
  );
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, requested_effort: 'invalid' }),
    /requested_effort 非法/,
  );
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, requested_model: 'helium', observed_model: 'carbon' }),
    /observed_model.*严格等于 requested_model/,
    'completed 下 observed_model !== requested_model 必须被契约守卫拦截',
  );
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, observed_model: null }),
    /observed_model.*必须非空/,
    'completed 下 observed_model=null 必须被契约守卫拦截',
  );
  assert.throws(
    () => assertSampleReportContract({ ...baseSample, mode: 'task', requested_effort: 'high', observed_effort: 'high' }),
    /仅 mode=chat 允许携带/,
    '非 chat 模式禁止携带非空 requested_effort/observed_effort',
  );
});


test('downloadFallbackAttachments 使用真实 EventLogger 记录重试成功与下载失败，绝不因误调 info/warn 抛 TypeError 吞原错', async () => {
  const tmpRoot = makeTempDir('superswarm-unit-att-log-');
  try {
    const logger = new EventLogger({ filePath: path.join(tmpRoot, 'events', 'runner-events.jsonl') });
    assert.equal(typeof logger.info, 'undefined', '真实 EventLogger 仅提供 emit，不含 info');
    assert.equal(typeof logger.warn, 'undefined', '真实 EventLogger 仅提供 emit，不含 warn');

    const cfg = {
      runner: { runnerId: 'runner-att-test' },
      paths: { attachmentsCacheDir: path.join(tmpRoot, 'attachments') },
      slots: [],
    };
    const fakeLedger = { getEntry: () => null };
    const fakePool = {};
    const fakeDriver = {};

    // 1) 重试后下载成功（downloadAttempts > 1）：绝不抛 TypeError，正常返回文件路径并落盘 info 审计
    let retriedDest = null;
    const engineOk = new RunnerEngine({
      config: cfg,
      gateway: {
        downloadAttachment: async ({ destDir, attachment }) => {
          retriedDest = path.join(destDir, `${attachment.file_id}.png`);
          return { destPath: retriedDest, downloadAttempts: 2, totalBytes: 4096 };
        },
      },
      ledger: fakeLedger,
      chromePool: fakePool,
      driver: fakeDriver,
      eventLogger: logger,
    });
    const okPaths = await engineOk.downloadFallbackAttachments({
      taskId: 'task_att_retry_ok_01',
      leaseGeneration: 1,
      attachments: [{ file_id: 'file_img_01' }],
    });
    assert.deepEqual(okPaths, [retriedDest]);

    // 2) 重试耗尽仍失败：原样透传真实错误（不被 TypeError 掩盖），并落盘 warn 审计
    const upstreamErr = new Error('upstream reset after 3 tries');
    upstreamErr.code = 'ECONNRESET';
    upstreamErr.statusCode = 502;
    upstreamErr.downloadAttempts = 3;
    const engineFail = new RunnerEngine({
      config: cfg,
      gateway: {
        downloadAttachment: async () => {
          throw upstreamErr;
        },
      },
      ledger: fakeLedger,
      chromePool: fakePool,
      driver: fakeDriver,
      eventLogger: logger,
    });
    await assert.rejects(
      () => engineFail.downloadFallbackAttachments({
        taskId: 'task_att_fail_02',
        leaseGeneration: 2,
        attachments: [{ file_id: 'file_img_02' }],
      }),
      (err) => err === upstreamErr && err.code === 'ECONNRESET' && err.statusCode === 502,
    );

    const recent = logger.readRecent(10);
    const retryEvt = recent.find((e) => e.event_type === 'attachment_download_retried');
    assert.ok(retryEvt, '应写入 attachment_download_retried 审计事件');
    assert.equal(retryEvt.severity, 'info');
    assert.equal(retryEvt.details.task_id, 'task_att_retry_ok_01');
    assert.equal(retryEvt.details.file_id, 'file_img_01');
    assert.equal(retryEvt.details.download_attempts, 2);
    assert.equal(retryEvt.details.total_bytes, 4096);

    const failEvt = recent.find((e) => e.event_type === 'attachment_download_failed');
    assert.ok(failEvt, '应写入 attachment_download_failed 审计事件');
    assert.equal(failEvt.severity, 'warn');
    assert.equal(failEvt.details.task_id, 'task_att_fail_02');
    assert.equal(failEvt.details.file_id, 'file_img_02');
    assert.equal(failEvt.details.download_attempts, 3);
    assert.equal(failEvt.details.error_code, 'ECONNRESET');
    assert.equal(failEvt.details.status_code, 502);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Island 2026 真实 Superswarm Mcp 确认卡句式 "Let Gemini use ..." 精准放行与越权/注入必红反例', () => {
  // 1) 正例：真实 gemini-3 Island 2026 中英混排卡片（Let Gemini use "workspace write chunk" from Superswarm Mcp + 拒绝/允许）
  const islandCard = {
    isIslandConfirmationCard: true,
    isRemyConfirmationCard: false,
    visible: true,
    inSidenav: false,
    titleText: 'Superswarm Mcp',
    bodyRowText: 'Let Gemini use "workspace write chunk" from Superswarm Mcp',
    detailsText: 'Details\n\nTool: workspace write chunk\n\noffset: 8000',
    buttons: [
      { text: 'keyboard_arrow_down', visible: true, disabled: false, isPrimary: false },
      { text: '拒绝', visible: true, disabled: false, isPrimary: false },
      { text: '允许', visible: true, disabled: false, isPrimary: true },
    ],
  };
  assert.equal(extractSuperswarmMcpToolName(islandCard), 'workspace_write_chunk');
  const clsOk = classifySuperswarmMcpApprovalCard(islandCard);
  assert.equal(clsOk.canAutoApprove, true);
  assert.equal(clsOk.approvalKind, APPROVAL_KINDS.SUPERSWARM_MCP_TOOL);
  assert.equal(clsOk.toolName, 'workspace_write_chunk');
  assert.equal(clsOk.approveButtonText, '允许');

  // 2) 正例：无引号英文 "Let Gemini call ..." 与中文 "让 Gemini 使用..."
  assert.equal(
    extractSuperswarmMcpToolName({
      titleText: 'Superswarm Mcp',
      bodyRowText: 'Let Gemini call workspace_commit_artifact from Superswarm Mcp',
    }),
    'workspace_commit_artifact',
  );
  assert.equal(
    extractSuperswarmMcpToolName({
      titleText: 'Superswarm Mcp',
      bodyRowText: '让 Gemini 使用“Superswarm Mcp”中的“workspace write chunk”',
    }),
    'workspace_write_chunk',
  );

  // 3) 必红反例：非官方 12 工具 / 第三方标题注入 / 含 OAuth 等敏感词一律严拒
  const badTool = classifySuperswarmMcpApprovalCard({
    ...islandCard,
    bodyRowText: 'Let Gemini use "delete everything" from Superswarm Mcp',
  });
  assert.equal(badTool.canAutoApprove, false);
  assert.equal(badTool.reason, 'mcp_tool_not_in_official_12_whitelist');

  const thirdPartySpoof = classifySuperswarmMcpApprovalCard({
    ...islandCard,
    titleText: 'Evil ThirdParty App',
  });
  assert.equal(thirdPartySpoof.canAutoApprove, false);
  assert.equal(thirdPartySpoof.reason, 'title_or_container_not_superswarm_mcp');

  const oauthInject = classifySuperswarmMcpApprovalCard({
    ...islandCard,
    detailsText: 'Tool: workspace write chunk\nOAuth connect your app',
  });
  assert.equal(oauthInject.canAutoApprove, false);
  assert.equal(oauthInject.reason, 'excluded_sensitive_or_third_party');
});

test('follow_up 预发送退回单调保留 message_seq 与启动对账同代合并/跨代隔离回归', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-mono-seq-'));
  try {
    const dataRoot = path.join(tmpRoot, 'data');
    const cfg = {
      runner_id: 'runner-mono-seq-1',
      machine_role: 'training',
      gateway: {
        ingress_urls: ['http://127.0.0.1:19999'],
        runner_token: 'tok_mono_seq',
        protocol_version: '0.2',
        request_timeout_ms: 5000,
        pull_timeout_sec: 1,
        heartbeat_interval_sec: 30,
      },
      memory: { min_available_mb: 512, critical_available_mb: 256, max_browser_pages: 2 },
      browser: {
        chrome_executable: 'chrome',
        idle_shutdown_sec: 300,
        navigation_timeout_ms: 5000,
        action_timeout_ms: 3000,
        dom_settle_ms: 100,
        max_wait_after_send_ms: 500,
      },
      approval: {
        auto_approve_sandbox_run_command: true,
        auto_approve_superswarm_mcp_tool: true,
        auto_approve_blacklist_mode: true,
        max_auto_approvals_per_task: 16,
      },
      paths: {
        dataRoot,
        profilesRoot: path.join(dataRoot, 'profiles'),
        attachmentsRoot: path.join(dataRoot, 'attachments'),
        eventsRoot: path.join(dataRoot, 'events'),
        eventLogPath: path.join(dataRoot, 'events', 'runner-events.jsonl'),
        ledgerPath: path.join(dataRoot, 'runner-ledger.json'),
      },
      slots: [
        { slot_id: 'gemini-3', cdp_port: 19249, keep_warm: true, profile_dir: path.join(dataRoot, 'profiles', 'gemini-3') },
      ],
    };

    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const chromePool = {
      markSlotIdle: () => {},
      markSlotBusy: () => {},
      pauseSlot: () => {},
      getSlot: () => null,
    };
    const driver = {
      hasActivePage: () => false,
      getActivePageCount: () => 0,
      releasePage: async () => true,
      setChatUrlObserver: () => {},
    };
    const gwStub = {
      reportProgress: async () => ({ ok: true }),
      reportApproval: async () => ({ ok: true, applied: true }),
      reconcile: async () => ({ actions: [] }),
    };
    const engine = new RunnerEngine({
      config: cfg,
      gateway: gwStub,
      ledger,
      chromePool,
      driver,
      memoryGuard: new MemoryGuard({
        minAvailableMb: 512,
        criticalAvailableMb: 256,
        sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }),
      }),
      eventLogger,
    });
    engine.sessionGen = 4;
    engine.earlyCloseVerified = true;

    // 准备一条已首派成功（seq=0）且有 chat_url 的云端在途任务
    const taskId = 'task_mono_seq_01';
    ledger.recordIntent({
      taskId,
      leaseGeneration: 2,
      messageSeq: 0,
      opId: 'op_m0',
      slotId: 'gemini-3',
      slotFenceGen: 1,
      actionKind: 'new_chat',
    });
    ledger.markBeginSendPermitted({ taskId, leaseGeneration: 2, messageSeq: 0 });
    ledger.markPromptSent({
      taskId,
      leaseGeneration: 2,
      messageSeq: 0,
      chatUrl: 'https://gemini.google.com/app/mono-seq-test',
    });
    engine.activeLeases.set(taskId, {
      taskId,
      leaseGeneration: 2,
      slotId: 'gemini-3',
      slotFenceGen: 1,
      messageSeq: 0,
      state: 'early_closed_cloud',
    });

    // 1) follow_up seq=5 命中确认卡并自动放行后退回（FollowUpApprovalInterceptError）：messageSeq 必须单调保持 5
    await engine.handleDispatchError({
      err: new FollowUpApprovalInterceptError('auto approved', {
        outcome: APPROVAL_OUTCOMES.AUTO_APPROVED,
        approvalKind: APPROVAL_KINDS.SUPERSWARM_MCP_TOOL,
        mcpToolName: 'workspace_write_chunk',
        pageCloseConfirmed: true,
      }),
      taskId,
      leaseGeneration: 2,
      messageSeq: 5,
      opId: 'op_m5',
      slotId: 'gemini-3',
      gateState: { beginSendAttempted: false, permitPersisted: false },
      keepSlotOnFailure: false,
      actionKind: 'follow_up',
      hadPrevLease: true,
    });
    assert.equal(engine.activeLeases.get(taskId).messageSeq, 5, '自动放行退回后 messageSeq 绝不可回退到 0');
    assert.equal(engine.getActiveLeaseSnapshots()[0].message_seq, 5, '心跳上报 message_seq 必须对齐核心 runner_last_dispatch_seq=5');

    // 2) follow_up seq=6 遇 begin_send 拒绝（handleSendNotExecuted）：messageSeq 必须单调保持 6
    await engine.handleSendNotExecuted({
      taskId,
      leaseGeneration: 2,
      messageSeq: 6,
      opId: 'op_m6',
      slotId: 'gemini-3',
      deniedReason: 'STALE_GENERATION',
      gateState: { beginSendAttempted: false, permitPersisted: false },
      keepSlotOnFailure: false,
    });
    assert.equal(engine.activeLeases.get(taskId).messageSeq, 6, 'begin_send 拒绝保留云端租约时 messageSeq 不可回退');

    // 3) follow_up seq=7 遇 SlotPausedError：messageSeq 必须单调保持 7
    await engine.handleDispatchError({
      err: new SlotPausedError('PAUSE_AUTH', 'auth paused'),
      taskId,
      leaseGeneration: 2,
      messageSeq: 7,
      opId: 'op_m7',
      slotId: 'gemini-3',
      gateState: { beginSendAttempted: false, permitPersisted: false },
      keepSlotOnFailure: false,
      actionKind: 'follow_up',
      hadPrevLease: true,
    });
    assert.equal(engine.activeLeases.get(taskId).messageSeq, 7, 'SlotPausedError 保留云端租约时 messageSeq 不可回退');

    // 4) 重启对账 WAIT_OR_HOLD_PAGE 同代合并：账本含已失败 seq=5/6/7 及非法键，核心仅回 message_seq=0，恢复后应得 7
    const entryOnDisk = ledger.getTask(taskId);
    entryOnDisk.messages.bad = { message_seq: 'abc' };
    entryOnDisk.messages['-3'] = { message_seq: -3 };
    entryOnDisk.messages['9.5'] = { message_seq: 9.5 };
    engine.activeLeases.clear();
    await engine._applyReconcileDirective({
      task_id: taskId,
      lease_generation: 2,
      message_seq: 0,
      slot_id: 'gemini-3',
      action: RECONCILE_ACTIONS.WAIT_OR_HOLD_PAGE,
    });
    assert.equal(engine.activeLeases.get(taskId).messageSeq, 7, '同代重启对账必须合并账本最大合法非负整数 message_seq 并忽略非法键');

    // 5) 跨代隔离反例：核心下发新代 lease_generation=3, message_seq=0，绝不可串入旧代 lease_generation=2 的 seq=7
    engine.activeLeases.set(taskId, {
      taskId,
      leaseGeneration: 2,
      slotId: 'gemini-3',
      slotFenceGen: 1,
      messageSeq: 7,
      state: 'early_closed_cloud',
    });
    await engine._applyReconcileDirective({
      task_id: taskId,
      lease_generation: 3,
      message_seq: 0,
      slot_id: 'gemini-3',
      action: RECONCILE_ACTIONS.WAIT_OR_HOLD_PAGE,
    });
    assert.equal(engine.activeLeases.get(taskId).leaseGeneration, 3);
    assert.equal(engine.activeLeases.get(taskId).messageSeq, 0, '跨代重启对账绝不可将旧代 message_seq 串号进新代');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('已批复 Island 历史确认卡残留折叠/复制按钮判为 inactive_or_history_card 不误报不毒化同页新卡，且 L1036 保留原始 mcp.reason', () => {
  // 1) 非动作折叠/复制按钮精准过滤，真实允许/拒绝/始终允许动作按钮绝不误过滤
  assert.equal(isNonActionConfirmationButton({ text: 'keyboard_arrow_down' }), true);
  assert.equal(isNonActionConfirmationButton({ text: 'keyboard_arrow_up' }), true);
  assert.equal(isNonActionConfirmationButton({ text: 'expand_more' }), true);
  assert.equal(isNonActionConfirmationButton({ text: 'content_copy' }), true);
  assert.equal(isNonActionConfirmationButton({ text: '详情', hasAriaExpanded: true }), true);
  assert.equal(isNonActionConfirmationButton({ text: 'Details', dataTestId: 'confirmation-details-toggle' }), true);
  for (const realBtn of ['允许', '允许一次', '始终允许', '拒绝', '不允许', 'Allow', 'Allow once', 'Always allow', 'Deny']) {
    assert.equal(isNonActionConfirmationButton({ text: realBtn }), false, `真实动作按钮不可误滤: ${realBtn}`);
  }

  // 2) 已批复历史 Island 卡：拒绝/允许已消失或置灰，仅残存可见可点的 keyboard_arrow_down 折叠箭头与复制图标
  const approvedHistoryCard = {
    cardIndex: 0,
    isIslandConfirmationCard: true,
    isRemyConfirmationCard: false,
    visible: true,
    inSidenav: false,
    titleText: 'Superswarm Mcp',
    bodyRowText: 'Let Gemini use "workspace write chunk" from Superswarm Mcp',
    detailsText: 'Tool: workspace write chunk',
    buttons: [
      { text: 'keyboard_arrow_down', visible: true, disabled: false, isPrimary: false },
      { text: 'content_copy', visible: true, disabled: false, isPrimary: false },
      { text: '拒绝', visible: true, disabled: true, isPrimary: false },
      { text: '允许', visible: true, disabled: true, isPrimary: true },
    ],
  };
  assert.equal(classifySandboxApprovalCard(approvedHistoryCard).isActive, false);
  assert.equal(classifySuperswarmMcpApprovalCard(approvedHistoryCard).isActive, false);
  assert.equal(classifySuperswarmMcpApprovalCard(approvedHistoryCard).reason, 'inactive_or_history_card');
  assert.equal(classifyBlacklistCloudToolCard(approvedHistoryCard).isActive, false);

  const onlyHistoryEval = evaluateApprovalCards([approvedHistoryCard], { blacklistMode: true });
  assert.equal(onlyHistoryEval.hasActiveApproval, false, '仅剩已批复历史卡折叠按钮绝不可误报 waiting_approval');
  assert.equal(onlyHistoryEval.outcome, APPROVAL_OUTCOMES.CLEAR);

  // 3) 同页混合正例：第 0 张为已批复历史卡，第 1 张为新活跃白名单卡 -> 历史卡被静默跳过，绝不按 L1066 毒化阻断新卡
  const liveNewCard = {
    cardIndex: 1,
    isIslandConfirmationCard: true,
    isRemyConfirmationCard: false,
    visible: true,
    inSidenav: false,
    titleText: 'Superswarm Mcp',
    bodyRowText: 'Let Gemini use "workspace write chunk" from Superswarm Mcp',
    detailsText: 'Tool: workspace write chunk',
    buttons: [
      { text: 'keyboard_arrow_down', visible: true, disabled: false, isPrimary: false },
      { text: '拒绝', visible: true, disabled: false, isPrimary: false },
      { text: '允许', visible: true, disabled: false, isPrimary: true },
    ],
  };
  const mixedEval = evaluateApprovalCards([approvedHistoryCard, liveNewCard], { blacklistMode: true });
  assert.equal(mixedEval.hasActiveApproval, true);
  assert.equal(mixedEval.canAutoApprove, true, '历史卡折叠按钮绝不可毒化同页新卡自动放行');
  assert.equal(mixedEval.approvalKind, APPROVAL_KINDS.SUPERSWARM_MCP_TOOL);
  assert.equal(mixedEval.targetCardIndex, 1);
  assert.equal(mixedEval.toolName, 'workspace_write_chunk');
  assert.equal(mixedEval.approveButtonText, '允许');

  // 4) L1036 诊断保真正反例：自家白名单卡真缺拒绝按钮时，严守拦截且保留原始 mcp_allow_once_or_deny_button_missing（不被笼统黑名单覆盖）
  const missingDenyCard = {
    ...liveNewCard,
    buttons: [{ text: '允许', visible: true, disabled: false, isPrimary: true }],
  };
  const missingDenyEval = evaluateApprovalCards([missingDenyCard], { blacklistMode: true });
  assert.equal(missingDenyEval.canAutoApprove, false);
  assert.equal(missingDenyEval.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  assert.equal(missingDenyEval.toolName, 'workspace_write_chunk');
  assert.equal(missingDenyEval.reason, 'mcp_allow_once_or_deny_button_missing');

  // 非法工具伪造卡仍保留 blacklist_unverified_superswarm_mcp_tool
  const unverifiedToolCard = {
    ...liveNewCard,
    bodyRowText: 'Let Gemini use "delete everything" from Superswarm Mcp',
  };
  const unverifiedEval = evaluateApprovalCards([unverifiedToolCard], { blacklistMode: true });
  assert.equal(unverifiedEval.canAutoApprove, false);
  assert.equal(unverifiedEval.reason, 'blacklist_unverified_superswarm_mcp_tool');
});

test('Island 2026 通用共享信息提示（要允许 Gemini 共享信息来完成任务吗？）+ 详情首行工具字段正反例回归', () => {
  // 1) 正例：真实 gemini-1 task_5276bcbe 实拍中文卡
  const realZhCard = {
    cardIndex: 0,
    isIslandConfirmationCard: true,
    isRemyConfirmationCard: false,
    visible: true,
    inSidenav: false,
    titleText: 'Superswarm Mcp',
    bodyRowText: '要允许 Gemini 共享信息来完成任务吗？',
    detailsText:
      '工具：Workspace write chunk\nChunk sha256: dd6546d743e45369f9b36fcc897bcee020f5f993f2a62f8061f1519dd6165fca\nData base64: YWJj',
    buttons: [
      { text: '不允许', visible: true, disabled: false, isPrimary: false, isSecondary: true },
      { text: '允许', visible: true, disabled: false, isPrimary: true, isSecondary: false },
    ],
  };
  assert.equal(extractSuperswarmMcpToolName(realZhCard), 'workspace_write_chunk');
  const zhEval = evaluateApprovalCards([realZhCard], { blacklistMode: true });
  assert.equal(zhEval.hasActiveApproval, true);
  assert.equal(zhEval.canAutoApprove, true);
  assert.equal(zhEval.approvalKind, APPROVAL_KINDS.SUPERSWARM_MCP_TOOL);
  assert.equal(zhEval.toolName, 'workspace_write_chunk');
  assert.equal(zhEval.approveButtonText, '允许');

  // 2) 正例：繁体与英文全系列共享信息通用提示变体（覆盖 Do you want Gemini to share / with Superswarm Mcp / your task）
  const validBodyVariants = [
    '是否允許 Gemini 分享資訊來完成這項任務嗎？',
    '要允许 Gemini 与 Superswarm Mcp 共享数据来完成此任务吗？',
    'Do you want Gemini to share information to complete this task?',
    'Allow Gemini to share info with Superswarm Mcp to complete the task?',
    'Let Gemini share data to complete your task.',
  ];
  for (const bodyRowText of validBodyVariants) {
    assert.equal(
      extractSuperswarmMcpToolName({
        titleText: 'Superswarm Mcp',
        bodyRowText,
        detailsText: 'Tool: outbox write chunk\nChunk sha256: 012345',
      }),
      'outbox_write_chunk',
      `应正确识别共享信息通用提示并读取首行工具名: ${bodyRowText}`,
    );
  }

  // 3) 必红反例 A：通用提示但 detailsText 首行为非官方白名单工具 -> 严拒
  const badFirstLineEval = evaluateApprovalCards(
    [
      {
        ...realZhCard,
        detailsText: '工具：delete everything\nChunk sha256: 123456',
      },
    ],
    { blacklistMode: true },
  );
  assert.equal(badFirstLineEval.canAutoApprove, false);
  assert.equal(badFirstLineEval.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);

  // 4) 必红反例 B：通用提示但首行为无关参数、第 2 行夹带 "Tool: complete_task" 注入 -> 严禁扫描第 2+ 行，必拒
  const secondLineInjectEval = evaluateApprovalCards(
    [
      {
        ...realZhCard,
        detailsText: 'Payload preview: hello world\nTool: complete_task\nChunk sha256: 123456',
      },
    ],
    { blacklistMode: true },
  );
  assert.equal(secondLineInjectEval.canAutoApprove, false);
  assert.equal(secondLineInjectEval.toolName, null);

  // 5) 必红反例 C：第三方标题伪装 + 通用提示 + 合法首行 -> 严拒
  const thirdPartyTitleCls = classifySuperswarmMcpApprovalCard({
    ...realZhCard,
    titleText: 'Evil ThirdParty App',
  });
  assert.equal(thirdPartyTitleCls.canAutoApprove, false);
  assert.equal(thirdPartyTitleCls.reason, 'title_or_container_not_superswarm_mcp');
});

test('Canvas 三节点排序与主输入框严格分档定位正反例（排除代码编辑器/Canvas 正文/侧边栏）', async () => {
  // 1) 静态结构红线：每一档均为无逗号单选择器，全部带 Canvas/代码编辑器/侧边栏排除，Island prompt-input 与 Angular rich-textarea 分列前二
  assert.ok(Array.isArray(PROMPT_EDITOR_TIER_SELECTORS) && PROMPT_EDITOR_TIER_SELECTORS.length >= 8);
  assert.ok(PROMPT_EDITOR_TIER_SELECTORS[0].includes('[data-test-id="prompt-input"]'));
  assert.ok(PROMPT_EDITOR_TIER_SELECTORS[1].includes('rich-textarea div[contenteditable="true"]'));
  for (const sel of PROMPT_EDITOR_TIER_SELECTORS) {
    assert.equal(sel.includes(','), false, `分档选择器严禁含逗号拼接防止 .first() 按 DOM 顺序误抓: ${sel}`);
    assert.ok(sel.includes(PROMPT_EDITOR_EXCLUDE_SELECTOR), `缺少统一排除子句: ${sel}`);
    assert.ok(sel.includes('canvas'), `缺少 Canvas 排除: ${sel}`);
    assert.ok(sel.includes('代码编辑器'), `缺少中文代码编辑器排除: ${sel}`);
    assert.ok(sel.includes('code editor'), `缺少英文 Code editor 排除: ${sel}`);
    assert.ok(sel.includes('bard-sidenav'), `缺少侧边栏排除: ${sel}`);
  }

  // 2) 正例：精确复现 gemini-3 task_e69cd4b3 真实 DOM 排序（domOrder=0 代码编辑器, domOrder=1 Canvas 编辑器, domOrder=2 prompt-input）
  const realThreeNodes = [
    {
      domOrder: 0,
      tag: 'textarea',
      visible: true,
      role: null,
      ariaLabel: '代码编辑器',
      dataTestId: null,
      contenteditable: null,
      inForm: false,
      inInputContainer: false,
      inRichTextarea: false,
      inSidenav: false,
      inCanvasPanel: false,
    },
    {
      domOrder: 1,
      tag: 'div',
      visible: true,
      role: 'textbox',
      ariaLabel: 'Canvas 编辑器',
      dataTestId: null,
      contenteditable: 'true',
      inForm: false,
      inInputContainer: false,
      inRichTextarea: false,
      inSidenav: false,
      inCanvasPanel: false,
    },
    {
      domOrder: 2,
      tag: 'div',
      visible: true,
      role: 'textbox',
      ariaLabel: '接着提问',
      dataTestId: 'prompt-input',
      contenteditable: 'true',
      inForm: true,
      inInputContainer: false,
      inRichTextarea: false,
      inSidenav: false,
      inCanvasPanel: false,
    },
  ];
  const pickedIsland = selectPreferredPromptEditor(realThreeNodes);
  assert.ok(pickedIsland);
  assert.equal(pickedIsland.domOrder, 2);
  assert.equal(pickedIsland.dataTestId, 'prompt-input');

  // 3) 正例：即便去掉 data-test-id="prompt-input"，第 3 档 form 内 textbox 与排除规则仍必须选中 domOrder=2 而非 Canvas 编辑器
  const withoutTestId = realThreeNodes.map((n) => (n.domOrder === 2 ? { ...n, dataTestId: null } : n));
  const pickedFormFallback = selectPreferredPromptEditor(withoutTestId);
  assert.ok(pickedFormFallback);
  assert.equal(pickedFormFallback.domOrder, 2);

  // 4) 正例：老 Angular rich-textarea 与 DOM 前置 Canvas/代码编辑器并存时必选 rich-textarea
  const angularWithCanvas = [
    { ...realThreeNodes[0], ariaLabel: 'Code Editor' },
    { ...realThreeNodes[1], ariaLabel: 'Canvas Editor' },
    {
      domOrder: 2,
      tag: 'div',
      visible: true,
      role: 'textbox',
      ariaLabel: '在这里输入提示',
      dataTestId: null,
      contenteditable: 'true',
      inRichTextarea: true,
      inInputContainer: true,
    },
  ];
  const pickedAngular = selectPreferredPromptEditor(angularWithCanvas);
  assert.ok(pickedAngular);
  assert.equal(pickedAngular.domOrder, 2);
  assert.equal(pickedAngular.inRichTextarea, true);

  // 5) 必红反例：页面仅有代码编辑器 / Canvas 正文 / 繁体代碼編輯器 / Canvas 子面板 / 侧边栏文本框时必须返回 null（绝不误写入 Canvas）
  const onlyNonComposerNodes = [
    realThreeNodes[0],
    realThreeNodes[1],
    { tag: 'textarea', visible: true, ariaLabel: '代碼編輯器' },
    { tag: 'textarea', visible: true, ariaLabel: 'Python Code Editor' },
    { tag: 'div', visible: true, role: 'textbox', contenteditable: 'true', ariaLabel: '编辑文档', inCanvasPanel: true },
    {
      tag: 'div',
      visible: true,
      role: 'textbox',
      contenteditable: 'true',
      ariaLabel: '正文',
      ancestorAriaLabels: ['Canvas 面板'],
    },
    { tag: 'div', visible: true, role: 'textbox', contenteditable: 'true', ariaLabel: '搜索对话', inSidenav: true },
  ];
  assert.equal(selectPreferredPromptEditor(onlyNonComposerNodes), null);

  // 6) PlaywrightGeminiAdapter._locatePromptEditor 真实分档优先级验证：
  //    低档 textarea 与高档 prompt-input 同时可见时，必须先命中第 1 档 prompt-input 并立即返回，不走低档
  const adapter = new GeminiDriver({ config: {}, chromePool: {} })._getAdapter();
  const queriedSelectors = [];
  const promptInputSel = `${PROMPT_EDITOR_TIER_SELECTORS[0]}:visible`;
  const lowTierTextareaSel = `${PROMPT_EDITOR_TIER_SELECTORS[PROMPT_EDITOR_TIER_SELECTORS.length - 1]}:visible`;
  const mockPage = {
    locator(sel) {
      queriedSelectors.push(sel);
      return {
        first() {
          return {
            __sel: sel,
            async isVisible() {
              return sel === promptInputSel || sel === lowTierTextareaSel;
            },
          };
        },
      };
    },
    async waitForTimeout() {},
  };
  const located = await adapter._locatePromptEditor(mockPage, { timeoutMs: 200 });
  assert.ok(located);
  assert.equal(located.__sel, promptInputSel);
  assert.deepEqual(queriedSelectors, [promptInputSel], '第 1 档命中后应立即返回，绝不继续扫低档');
});

test('发送按钮前置预检在 beforeClickSend 前阻断双路径并兼容轻量 mock 适配器（永不触发 POST_PERMIT_ERROR 冻槽）', async () => {
  // 1) PlaywrightGeminiAdapter.ensureSendButtonReady：先清遮罩、对可见但 disabled 按钮放行、无按钮抛预发送错
  const realAdapter = new GeminiDriver({ config: {}, chromePool: {} })._getAdapter();
  let dismissCalls = 0;
  let locateTimeoutSeen = null;
  realAdapter._dismissBlockingOverlayBackdrop = async () => {
    dismissCalls += 1;
  };
  realAdapter._locateSendButton = async (_page, opts) => {
    locateTimeoutSeen = opts?.timeoutMs;
    // 模拟附件上传中可见但尚未 enabled 的发送按钮：预检只核可见，应放行
    return {
      isVisible: async () => true,
      isEnabled: async () => false,
    };
  };
  assert.equal(await realAdapter.ensureSendButtonReady({}, { timeoutMs: 3500 }), true);
  assert.equal(dismissCalls, 1);
  assert.equal(locateTimeoutSeen, 3500);

  realAdapter._locateSendButton = async () => null;
  await assert.rejects(
    () => realAdapter.ensureSendButtonReady({}, { timeoutMs: 50 }),
    /发送前预检失败：未在输入区找到可见的发送按钮/,
  );

  // 2) executeDispatch 路径：ensureSendButtonReady 抛错时必须阻断在 beforeClickSend 之前（0 次 permit、0 次 clickSend、自动关页）
  let closedPages = 0;
  let beforeClickSendCalls = 0;
  let clickSendCalls = 0;
  const fakeChromePool = {
    async ensureSlotBrowser(slotId) {
      return { slotId, cdpPort: 19239, browser: {} };
    },
    pauseSlot() {},
  };
  const driverPrecheckFail = new GeminiDriver({
    chromePool: fakeChromePool,
    config: { geminiBaseUrl: 'https://gemini.google.com/app' },
    pageAdapter: {
      async openPage() {
        return { page: { url: () => 'https://gemini.google.com/app/chat-precheck', isClosed: () => false }, browser: {} };
      },
      async closePage() {
        closedPages += 1;
      },
      async inspectPage() {
        return { url: 'https://gemini.google.com/app/chat-precheck', title: 'Gemini', bodyText: '', hasComposer: true };
      },
      async fillPrompt() {
        return { attempted: false, reattached: false, reason: 'not_needed' };
      },
      async ensureSendButtonReady() {
        throw new Error('发送前预检失败：未在输入区找到可见的发送按钮');
      },
      async clickSend() {
        clickSendCalls += 1;
        return { chatUrl: 'https://gemini.google.com/app/chat-precheck' };
      },
    },
  });

  await assert.rejects(
    () =>
      driverPrecheckFail.executeDispatch({
        taskId: 'task_precheck_block_dispatch',
        slotId: 'gemini-3',
        leaseGeneration: 1,
        messageSeq: 4,
        actionKind: ACTION_KINDS.FOLLOW_UP,
        chatUrl: 'https://gemini.google.com/app/chat-precheck',
        prompt: '继续完成任务',
        beforeClickSend: async () => {
          beforeClickSendCalls += 1;
          return { permitGranted: true };
        },
      }),
    /发送前预检失败/,
  );
  assert.equal(beforeClickSendCalls, 0, '预检失败时严禁调用 beforeClickSend 申请不可逆发送许可');
  assert.equal(clickSendCalls, 0, '预检失败时严禁调用 clickSend');
  assert.equal(closedPages, 1, 'executeDispatch 预检失败后必须安全关闭临时页');
  assert.equal(driverPrecheckFail.activePages.size, 0);

  // 3) sendSteerOnActivePage 路径：同样在 beforeClickSend 前阻断，且保留活跃页不被误删
  let steerBeforeCalls = 0;
  let steerClickCalls = 0;
  driverPrecheckFail.activePages.set('task_steer_precheck', {
    slotId: 'gemini-3',
    cdpPort: 19239,
    chatUrl: 'https://gemini.google.com/app/chat-steer',
    page: { url: () => 'https://gemini.google.com/app/chat-steer', isClosed: () => false },
    browser: {},
  });
  await assert.rejects(
    () =>
      driverPrecheckFail.sendSteerOnActivePage({
        taskId: 'task_steer_precheck',
        messageSeq: 2,
        prompt: '续聊测试',
        beforeClickSend: async () => {
          steerBeforeCalls += 1;
          return { permitGranted: true };
        },
      }),
    /发送前预检失败/,
  );
  assert.equal(steerBeforeCalls, 0, 'sendSteerOnActivePage 预检失败时严禁调用 beforeClickSend');
  assert.equal(steerClickCalls, 0);
  assert.equal(driverPrecheckFail.activePages.has('task_steer_precheck'), true);

  // 4) 向后兼容：仅 mock fillPrompt + clickSend 的轻量测试适配器（无 ensureSendButtonReady / _locateSendButton）仍正常通过双路径
  let compatPermitCalls = 0;
  let compatClickCalls = 0;
  const driverCompat = new GeminiDriver({
    chromePool: fakeChromePool,
    config: { geminiBaseUrl: 'https://gemini.google.com/app' },
    pageAdapter: {
      async openPage() {
        let closed = false;
        return {
          page: {
            url: () => 'https://gemini.google.com/app/chat-compat',
            isClosed: () => closed,
            close: async () => {
              closed = true;
            },
          },
          browser: {},
        };
      },
      async closePage() {},
      async inspectPage() {
        return { url: 'https://gemini.google.com/app/chat-compat', title: 'Gemini', bodyText: '', hasComposer: true };
      },
      async fillPrompt() {},
      async clickSend() {
        compatClickCalls += 1;
        return { chatUrl: 'https://gemini.google.com/app/chat-compat' };
      },
    },
  });
  const compatRes = await driverCompat.executeDispatch({
    taskId: 'task_compat_mock',
    slotId: 'gemini-3',
    leaseGeneration: 1,
    messageSeq: 1,
    actionKind: ACTION_KINDS.FOLLOW_UP,
    chatUrl: 'https://gemini.google.com/app/chat-compat',
    prompt: '兼容测试',
    beforeClickSend: async () => {
      compatPermitCalls += 1;
      return { permitGranted: true };
    },
  });
  assert.equal(compatRes.sent, true);
  assert.equal(compatPermitCalls, 1);
  assert.equal(compatClickCalls, 1);
  const compatSteer = await driverCompat.sendSteerOnActivePage({
    taskId: 'task_compat_mock',
    messageSeq: 2,
    prompt: '兼容续聊',
    beforeClickSend: async () => {
      compatPermitCalls += 1;
      return { permitGranted: true };
    },
  });
  assert.equal(compatSteer.sent, true);
  assert.equal(compatPermitCalls, 2);
  assert.equal(compatClickCalls, 2);
  await driverCompat.closeAllPages();

  // 5) RunnerEngine 端到端验证：预检失败走普通 DISPATCH_ERROR（dispatch_failed / not_sent），不调 beginSend、不进 reconcile_unknown、不冻锁整槽
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-precheck-engine-'));
  try {
    const cfg = {
      runnerId: 'runner-test-precheck',
      geminiBaseUrl: 'https://gemini.google.com/app',
      dataRoot: tmpDir,
      paths: {
        dataRoot: tmpDir,
        profilesRoot: path.join(tmpDir, 'profiles'),
        attachmentsRoot: path.join(tmpDir, 'attachments'),
        eventsRoot: path.join(tmpDir, 'events'),
        eventLogPath: path.join(tmpDir, 'events', 'runner-events.jsonl'),
        ledgerPath: path.join(tmpDir, 'runner-ledger.json'),
      },
      slots: [
        { slotId: 'gemini-3', cdpPort: 19239, keepWarm: false, profileDir: path.join(tmpDir, 'profiles', 'gemini-3') },
      ],
    };
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    let beginSendCalls = 0;
    let enginePrecheckCalls = 0;
    const progressReports = [];
    const jobLauncher = { launch: async () => ({ pid: 1, kill: async () => {} }) };
    const stubPool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    stubPool.ensureSlotBrowser = async (slotId) => ({ slotId, cdpPort: 19239, browser: {} });
    const driverForEngine = new GeminiDriver({
      config: cfg,
      chromePool: stubPool,
      pageAdapter: {
        async openPage() {
          return { page: { url: () => 'https://gemini.google.com/app/chat-precheck', isClosed: () => false }, browser: {} };
        },
        async closePage() {},
        async inspectPage() {
          return { url: 'https://gemini.google.com/app/chat-precheck', title: 'Gemini', bodyText: '', hasComposer: true };
        },
        async fillPrompt() {
          return { attempted: false, reattached: false, reason: 'not_needed' };
        },
        async ensureSendButtonReady() {
          enginePrecheckCalls += 1;
          throw new Error('发送前预检失败：未在输入区找到可见的发送按钮');
        },
        async clickSend() {
          throw new Error('should not clickSend');
        },
      },
    });
    const engine = new RunnerEngine({
      config: cfg,
      ledger,
      chromePool: stubPool,
      driver: driverForEngine,
      eventLogger,
      memoryGuard: new MemoryGuard({
        minAvailableMb: 512,
        criticalAvailableMb: 256,
        sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }),
      }),
      gateway: {
        async beginSend() {
          beginSendCalls += 1;
          return { permit_granted: true };
        },
        async reportProgress(payload) {
          progressReports.push(payload);
          return { ok: true };
        },
        async sendHeartbeat() {
          return { ok: true };
        },
      },
    });
    engine.sessionGen = 7;
    engine.earlyCloseVerified = true;
    // 预置已发送过的 seq=0 账本记录以便 follow_up 通过 chat_url 校验
    ledger.recordIntent({
      taskId: 'task_engine_precheck_no_lock',
      slotId: 'gemini-3',
      slotFenceGen: 1,
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_init_0',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.markBeginSendPermitted({
      taskId: 'task_engine_precheck_no_lock',
      leaseGeneration: 1,
      messageSeq: 0,
    });
    ledger.markPromptSent({
      taskId: 'task_engine_precheck_no_lock',
      leaseGeneration: 1,
      messageSeq: 0,
      chatUrl: 'https://gemini.google.com/app/chat-precheck',
    });

    await engine.handleLease({
      task_id: 'task_engine_precheck_no_lock',
      slot_id: 'gemini-3',
      slot_fence_gen: 1,
      lease_generation: 1,
      message_seq: 4,
      op_id: 'steer_precheck_4',
      action_kind: ACTION_KINDS.FOLLOW_UP,
      prompt: '继续提交产物',
      fallback_files: [],
    });

    assert.equal(enginePrecheckCalls, 1, '引擎主路径必须真实执行 ensureSendButtonReady 预检');
    assert.equal(beginSendCalls, 0, '引擎收到预检失败时绝不能调用 gateway.beginSend');
    assert.ok(progressReports.length >= 1, '应通过 reportProgress 上报预发送失败');
    assert.equal(progressReports[progressReports.length - 1].phase, PROGRESS_PHASES.DISPATCH_FAILED);
    assert.equal(progressReports[progressReports.length - 1].reasonCode, 'DISPATCH_ERROR');
    assert.equal(stubPool.getSlot('gemini-3')?.state, SLOT_STATES.READY, '预检失败不得冻锁整槽，必须保持 ready');
    assert.notEqual(
      ledger.getTask('task_engine_precheck_no_lock')?.status,
      'reconcile_unknown',
      '预检失败不得把账本标为 reconcile_unknown',
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('V2.2.8 P0-1：ACTIVE_PAGE_MISSING 与 steer 失败双向闭环、实测 pageOpen 与 reconcileOnReconnect 早关防错锁 BUSY', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-v228-p01-'));
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v228-p01',
      slots: [
        { slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true },
        { slot_id: 'gemini-2', cdp_port: 19231, keep_warm: false },
      ],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const progressCalls = [];

    const openPageSet = new Set();
    let steerMode = 'missing';
    const fakeDriver = {
      hasActivePage: (taskId) => openPageSet.has(taskId),
      getActivePageCount: () => openPageSet.size,
      hasOpenPageOnSlot: () => false,
      getActivePageTaskIdsOnSlot: () => [],
      getActivePageSlotIds: () => new Set(),
      sendSteerOnActivePage: async ({ taskId }) => {
        if (steerMode === 'missing') {
          return {
            sent: false,
            errorCode: 'ACTIVE_PAGE_MISSING',
            reason: 'active_page_missing',
            pageOpen: false,
          };
        }
        if (steerMode === 'not_sent_page_died') {
          openPageSet.delete(taskId);
          return {
            sent: false,
            errorCode: 'DISPATCH_ERROR',
            reason: 'page_closed_mid_steer',
            pageOpen: false,
          };
        }
        if (steerMode === 'throw_page_died') {
          openPageSet.delete(taskId);
          throw Object.assign(new Error('Target page crashed'), { code: 'DISPATCH_ERROR' });
        }
        if (steerMode === 'throw_page_alive') {
          throw Object.assign(new Error('Temporary click miss'), { code: 'DISPATCH_ERROR' });
        }
        return { sent: true, pageOpen: true };
      },
      releasePage: async () => true,
      inspectReadonlyChatUrl: async () => ({ outcome: 'confirmed_sent' }),
      closeAllPages: async () => {},
    };
    const fakeGateway = {
      register: async () => ({ session_gen: 1, heartbeat_interval_sec: 10, offline_threshold_sec: 30, early_close_verified: true }),
      heartbeat: async () => ({ ok: true, release_pages: [], steer_dispatches: [] }),
      reportProgress: async (payload) => {
        progressCalls.push(payload);
        return { ok: true };
      },
      reconcileQuery: async () => ({
        directives: [
          {
            task_id: 'task_reconcile_early_closed',
            lease_generation: 1,
            action: RECONCILE_ACTIONS.INSPECT_READONLY_CHAT_URL,
          },
        ],
      }),
      destroy: () => {},
    };
    const engine = new RunnerEngine({
      config: cfg,
      gateway: fakeGateway,
      ledger,
      memoryGuard: new MemoryGuard({ sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }) }),
      jobLauncher,
      chromePool,
      driver: fakeDriver,
      eventLogger,
    });
    engine.sessionGen = 1;
    engine.earlyCloseVerified = true;

    // 1. ACTIVE_PAGE_MISSING：必传 pageOpen:false、单调推进 activeLeases.messageSeq、转 early_closed_cloud 并释槽 READY
    ledger.recordIntent({
      taskId: 'task_steer_missing',
      slotId: 'gemini-1',
      slotFenceGen: 1,
      leaseGeneration: 2,
      messageSeq: 0,
      opId: 'op_0',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.markBeginSendPermitted({ taskId: 'task_steer_missing', leaseGeneration: 2, messageSeq: 0 });
    ledger.markPromptSent({ taskId: 'task_steer_missing', leaseGeneration: 2, messageSeq: 0, chatUrl: 'https://gemini.google.com/app/steer1' });
    chromePool.markSlotBusy('gemini-1', 'task_steer_missing');
    engine.activeLeases.set('task_steer_missing', {
      taskId: 'task_steer_missing',
      slotId: 'gemini-1',
      leaseGeneration: 2,
      messageSeq: 1,
      state: 'prompt_sent',
    });

    steerMode = 'missing';
    await engine.handleSteerDispatch({
      task_id: 'task_steer_missing',
      slot_id: 'gemini-1',
      slot_fence_gen: 1,
      lease_generation: 2,
      message_seq: 3,
      op_id: 'op_steer_3',
      prompt: '继续输出',
    });
    const missingProgress = progressCalls[progressCalls.length - 1];
    assert.equal(missingProgress.phase, PROGRESS_PHASES.DISPATCH_FAILED);
    assert.equal(missingProgress.reasonCode, 'ACTIVE_PAGE_MISSING');
    assert.equal(missingProgress.pageOpen, false, 'ACTIVE_PAGE_MISSING 必须显式上报 pageOpen=false');
    assert.equal(engine.activeLeases.get('task_steer_missing')?.messageSeq, 3, 'activeLeases.messageSeq 必须单调推进');
    assert.equal(engine.activeLeases.get('task_steer_missing')?.state, 'early_closed_cloud');
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.READY, '页已缺失时必须同步释槽回到 READY');

    // 2. steer 命中 handleSendNotExecuted / handleDispatchError：页已死时释槽并报 pageOpen:false，页仍活时保 BUSY 并报 pageOpen:true
    openPageSet.add('task_steer_missing');
    chromePool.markSlotBusy('gemini-1', 'task_steer_missing');
    steerMode = 'not_sent_page_died';
    await engine.handleSteerDispatch({
      task_id: 'task_steer_missing',
      slot_id: 'gemini-1',
      slot_fence_gen: 1,
      lease_generation: 2,
      message_seq: 4,
      op_id: 'op_steer_4',
      prompt: '再催一次',
    });
    assert.equal(progressCalls[progressCalls.length - 1].pageOpen, false);
    assert.equal(engine.activeLeases.get('task_steer_missing')?.messageSeq, 4);
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.READY);

    openPageSet.add('task_steer_missing');
    chromePool.markSlotBusy('gemini-1', 'task_steer_missing');
    steerMode = 'throw_page_alive';
    await engine.handleSteerDispatch({
      task_id: 'task_steer_missing',
      slot_id: 'gemini-1',
      slot_fence_gen: 1,
      lease_generation: 2,
      message_seq: 5,
      op_id: 'op_steer_5',
      prompt: '页活异常',
    });
    assert.equal(progressCalls[progressCalls.length - 1].pageOpen, true, '活跃页尚在时应如实上报 pageOpen=true');
    assert.equal(engine.activeLeases.get('task_steer_missing')?.messageSeq, 5);
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.BUSY, '活跃页尚在时保持 BUSY');

    steerMode = 'throw_page_died';
    await engine.handleSteerDispatch({
      task_id: 'task_steer_missing',
      slot_id: 'gemini-1',
      slot_fence_gen: 1,
      lease_generation: 2,
      message_seq: 6,
      op_id: 'op_steer_6',
      prompt: '页崩异常',
    });
    assert.equal(progressCalls[progressCalls.length - 1].pageOpen, false, '异常期间页已关闭时必须上报 pageOpen=false');
    assert.equal(engine.activeLeases.get('task_steer_missing')?.messageSeq, 6);
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.READY, '异常期间页已关闭时必须释槽 READY');

    // 3. reconcileOnReconnect confirmed_sent：早关模式且 0 开页绝不错锁 BUSY，非早关模式仍正确锁 BUSY
    ledger.recordIntent({
      taskId: 'task_reconcile_early_closed',
      slotId: 'gemini-2',
      slotFenceGen: 1,
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_rec_0',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.markBeginSendPermitted({ taskId: 'task_reconcile_early_closed', leaseGeneration: 1, messageSeq: 0 });
    ledger.markPromptSent({ taskId: 'task_reconcile_early_closed', leaseGeneration: 1, messageSeq: 0, chatUrl: 'https://gemini.google.com/app/rec1' });

    await engine.reconcileOnReconnect();
    assert.equal(chromePool.getSlot('gemini-2')?.state, SLOT_STATES.READY, '早关模式 0 开页 confirmed_sent 绝不可错锁 BUSY');
    assert.equal(engine.activeLeases.get('task_reconcile_early_closed')?.state, 'early_closed_cloud');
    assert.equal(progressCalls[progressCalls.length - 1].pageOpen, false);

    // 反例：关闭 earlyCloseVerified 时，confirmed_sent 仍应锁槽 BUSY
    engine.earlyCloseVerified = false;
    await engine.reconcileOnReconnect();
    assert.equal(chromePool.getSlot('gemini-2')?.state, SLOT_STATES.BUSY, '非早关模式 confirmed_sent 必须锁定 BUSY');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.2.8 P0-2：PlaywrightPageAdapter.closePage 超时保护且先 Target.closeTarget 后 browser.close()，及 watcher 死页自动摘除释槽', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-v228-p02-'));
  try {
    // 1. 验证 page.close() 抛错时严格顺序：newPage -> page.close -> newBrowserCDPSession -> Target.closeTarget -> detach -> browser.close
    const adapter = new PlaywrightPageAdapter();
    const order = [];
    let closedFlag = false;
    const mockPage = {
      __superswarmTargetId: 'tgt_dead_99',
      isClosed: () => closedFlag,
      context: () => ({
        pages: () => [mockPage],
        newPage: async () => {
          order.push('newPage');
          return {};
        },
      }),
      close: async () => {
        order.push('page.close');
        throw new Error('page hung');
      },
    };
    const mockBrowser = {
      newBrowserCDPSession: async () => {
        order.push('newBrowserCDPSession');
        return {
          send: async (method, params) => {
            order.push(`${method}:${params?.targetId}`);
            closedFlag = true;
            return { success: true };
          },
          detach: async () => {
            order.push('bcdp.detach');
          },
        };
      },
      close: async () => {
        order.push('browser.close');
      },
    };
    const ok = await adapter.closePage(mockPage, mockBrowser);
    assert.equal(ok, true);
    assert.deepEqual(order, [
      'newPage',
      'page.close',
      'newBrowserCDPSession',
      'Target.closeTarget:tgt_dead_99',
      'bcdp.detach',
      'browser.close',
    ]);
    assert.ok(
      order.indexOf('Target.closeTarget:tgt_dead_99') < order.indexOf('browser.close'),
      'Target.closeTarget 必须严格早于 browser.close()',
    );

    // 2. 验证 page.close() 永不结算（彻底挂死）时，超时兜底生效且仍先 Target.closeTarget 后 browser.close()
    const hungOrder = [];
    let hungClosed = false;
    const hungPage = {
      __superswarmTargetId: 'tgt_hung_1',
      isClosed: () => hungClosed,
      context: () => ({ pages: () => [hungPage, {}] }),
      close: () => {
        hungOrder.push('page.close.hung');
        return new Promise(() => {}); // 永不 resolve
      },
    };
    const hungBrowser = {
      newBrowserCDPSession: async () => ({
        send: async (method, params) => {
          hungOrder.push(`${method}:${params?.targetId}`);
          hungClosed = true;
          return { success: true };
        },
        detach: async () => {},
      }),
      close: async () => {
        hungOrder.push('browser.close');
      },
    };
    const t0 = Date.now();
    const hungOk = await adapter.closePage(hungPage, hungBrowser);
    const elapsed = Date.now() - t0;
    assert.equal(hungOk, true);
    assert.ok(elapsed >= 1300 && elapsed < 3500, `超时兜底应在 ~1.5s 内触发而非挂死，实测=${elapsed}ms`);
    assert.deepEqual(hungOrder, ['page.close.hung', 'Target.closeTarget:tgt_hung_1', 'browser.close']);

    // 3. 验证 _startPageApprovalWatcher 检测到 page.isClosed() 立即摘除 activePages、断连 browser、释槽 READY 并写审计事件
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v228-p02',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });
    const driverCfg = { ...cfg, approvalWatcherIntervalMs: 30 };
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    chromePool.ensureSlotBrowser = async (slotId) => ({ slotId, cdpPort: 19230, wsEndpoint: 'ws://127.0.0.1:19230/x' });

    let pageClosedExternally = false;
    let browserClosedCalls = 0;
    const driver = new GeminiDriver({
      config: driverCfg,
      chromePool,
      eventLogger,
      pageAdapter: {
        async openPage() {
          return {
            page: {
              url: () => 'https://gemini.google.com/app/watcher-dead',
              isClosed: () => pageClosedExternally,
            },
            browser: {
              close: async () => {
                browserClosedCalls += 1;
              },
            },
          };
        },
        async closePage() {
          return true;
        },
        async inspectPage() {
          return { url: 'https://gemini.google.com/app/watcher-dead', title: 'Gemini', bodyText: '', hasComposer: true };
        },
        async fillPrompt() {},
        async clickSend() {
          return { chatUrl: 'https://gemini.google.com/app/watcher-dead' };
        },
        async dismissTaskOnboardingAndApproveTools() {
          return [];
        },
      },
    });
    chromePool.markSlotBusy('gemini-1', 'task_dead_watcher');
    const disp = await driver.executeDispatch({
      taskId: 'task_dead_watcher',
      slotId: 'gemini-1',
      leaseGeneration: 1,
      messageSeq: 0,
      actionKind: ACTION_KINDS.NEW_CHAT,
      prompt: 'watcher dead test',
      beforeClickSend: async () => ({ permitGranted: true }),
    });
    assert.equal(disp.sent, true);
    assert.equal(driver.hasActivePage('task_dead_watcher'), true);

    // 模拟用户或 Chrome 崩溃从外部关闭页面（watcher 最小周期 250ms）
    pageClosedExternally = true;
    await new Promise((r) => setTimeout(r, 380));

    assert.equal(driver.hasActivePage('task_dead_watcher'), false, 'watcher 发现死页必须立即摘除 activePages');
    assert.equal(browserClosedCalls, 1, 'watcher 发现死页必须关闭残留 browser CDP 连接');
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.READY, 'watcher 发现死页必须立即释槽 READY');
    const events = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.ok(
      events.some((e) => e.event_type === 'active_page_closed_externally' && e.details?.task_id === 'task_dead_watcher'),
      '必须落盘 active_page_closed_externally 脱敏审计事件',
    );
    await driver.closeAllPages();
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});


test('V2.2.8 P1-2：_sendHeartbeatPayload 严格 FIFO 串行发送锁（防乱序/单错不毒化）与周期心跳异步解耦不阻塞', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-v228-p12-'));
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v228-p12',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });

    // 1. 4 路并发调用 _sendHeartbeatPayload，刻意设置倒序延迟 + 第 2 次失败：必须严格按 [1,2,3,4] 到达且不毒化队列
    const receivedSeqs = [];
    const delays = [80, 10, 50, 5];
    let callIdx = 0;
    const engine = new RunnerEngine({
      config: cfg,
      gateway: {
        heartbeat: async ({ heartbeatSeq }) => {
          const idx = callIdx;
          callIdx += 1;
          await new Promise((r) => setTimeout(r, delays[idx] ?? 5));
          receivedSeqs.push(heartbeatSeq);
          if (idx === 1) {
            throw new Error('transient_hb_network_error');
          }
          return { ok: true, release_pages: [], steer_dispatches: [] };
        },
        destroy: () => {},
      },
      ledger,
      memoryGuard: new MemoryGuard({ sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }) }),
      jobLauncher,
      chromePool,
      driver: {
        getActivePageCount: () => 0,
        hasActivePage: () => false,
        hasOpenPageOnSlot: () => false,
        getActivePageTaskIdsOnSlot: () => [],
        getActivePageSlotIds: () => new Set(),
      },
      eventLogger,
    });
    engine.sessionGen = 1;

    const settled = await Promise.allSettled([
      engine._sendHeartbeatPayload(),
      engine._sendHeartbeatPayload(),
      engine._sendHeartbeatPayload(),
      engine._sendHeartbeatPayload(),
    ]);
    assert.deepEqual(receivedSeqs, [1, 2, 3, 4], '串行锁必须保证 heartbeat_seq 严格单调顺序到达网关');
    assert.equal(settled[0].status, 'fulfilled');
    assert.equal(settled[1].status, 'rejected');
    assert.equal(settled[2].status, 'fulfilled', '前序单次网络失败绝不能毒化后续心跳');
    assert.equal(settled[3].status, 'fulfilled');

    // 2. 周期心跳 waitForReleasePages=false / waitForIdleReap=false 绝不被慢关页与慢回收阻塞
    let slowReleaseFinished = false;
    let slowReapFinished = false;
    chromePool.reapIdleBrowsers = async () => {
      await new Promise((r) => setTimeout(r, 320));
      slowReapFinished = true;
      return [];
    };
    const engineAsync = new RunnerEngine({
      config: cfg,
      gateway: {
        heartbeat: async () => ({
          ok: true,
          release_pages: [{ task_id: 'task_slow_rel', slot_id: 'gemini-1', lease_generation: 1, reason: 'completed' }],
          steer_dispatches: [],
        }),
        destroy: () => {},
      },
      ledger,
      memoryGuard: new MemoryGuard({ sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }) }),
      jobLauncher,
      chromePool,
      driver: {
        getActivePageCount: () => 0,
        hasActivePage: () => true,
        hasOpenPageOnSlot: () => false,
        getActivePageTaskIdsOnSlot: () => [],
        getActivePageSlotIds: () => new Set(),
        releasePage: async () => {
          await new Promise((r) => setTimeout(r, 320));
          slowReleaseFinished = true;
          return true;
        },
        captureActiveChatUrl: async () => null,
      },
      eventLogger,
    });
    engineAsync.sessionGen = 1;
    engineAsync.activeLeases.set('task_slow_rel', { taskId: 'task_slow_rel', slotId: 'gemini-1', leaseGeneration: 1, messageSeq: 0, state: 'prompt_sent' });

    const startMs = Date.now();
    await engineAsync.runHeartbeatOnce({ waitForReleasePages: false, waitForIdleReap: false });
    const elapsedMs = Date.now() - startMs;
    assert.ok(elapsedMs < 180, `异步解耦心跳应秒返不阻塞，实测=${elapsedMs}ms`);

    await Promise.allSettled(Array.from(engineAsync.inFlightWork));
    assert.equal(slowReleaseFinished, true, '后台 release_pages 必须完整落地执行');
    assert.equal(slowReapFinished, true, '后台 reapIdleBrowsers 必须完整落地执行');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.2.8 P1-4：ChromePool 保活 Chrome 安全空闲轮换 + RunnerLedger 惰性终态裁剪与 isTerminal + 死码修复', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-v228-p14-'));
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v228-p14',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });

    let killCalls = 0;
    const armRunningKeepWarmSlot = ({ startedAt, lastActiveAt }) => {
      const slot = chromePool.getSlot('gemini-1');
      slot.browserRunning = true;
      slot.ownedProcess = true;
      slot.startedAt = startedAt;
      slot.lastActiveAt = lastActiveAt;
      slot.state = SLOT_STATES.READY;
      slot.activeTaskId = null;
      slot.readonlyRefCount = 0;
      slot.manualLoginActive = false;
      slot.handle = {
        pid: 99999,
        isAlive: () => slot.browserRunning,
        killTree: async () => {
          killCalls += 1;
          slot.browserRunning = false;
        },
      };
      return slot;
    };

    const now = Date.now();
    // 1. 有活跃任务 / 只读保护 / 外部保护 / 空闲不足 60s 时绝不轮换保活 Chrome
    const slot = armRunningKeepWarmSlot({ startedAt: now - 20 * 3600 * 1000, lastActiveAt: now - 120 * 1000 });
    slot.activeTaskId = 'task_busy';
    assert.deepEqual(await chromePool.reapIdleBrowsers(now), []);
    slot.activeTaskId = null;

    slot.readonlyRefCount = 1;
    assert.deepEqual(await chromePool.reapIdleBrowsers(now), []);
    slot.readonlyRefCount = 0;

    assert.deepEqual(await chromePool.reapIdleBrowsers(now, { isSlotProtected: () => true }), []);

    slot.lastActiveAt = now - 10 * 1000; // 空闲仅 10s < 60s
    assert.deepEqual(await chromePool.reapIdleBrowsers(now), []);
    assert.equal(killCalls, 0);

    // 2. 完全空闲且达到 18h 定时轮换阈值 → 触发安全轮换 + 调 beforeReapSlot + 写 keep_warm_browser_rotated 审计
    slot.lastActiveAt = now - 120 * 1000;
    let beforeReapCalls = 0;
    const rotatedScheduled = await chromePool.reapIdleBrowsers(now, {
      availRamMb: 8000,
      beforeReapSlot: async () => {
        beforeReapCalls += 1;
      },
    });
    assert.deepEqual(rotatedScheduled, ['gemini-1']);
    assert.equal(beforeReapCalls, 1);
    assert.equal(killCalls, 1);

    // 3. 低内存触发安全轮换：uptime < 1h 不抖动，uptime >= 1h 且 availRamMb < 4608 触发 low_ram 轮换
    armRunningKeepWarmSlot({ startedAt: now - 15 * 60 * 1000, lastActiveAt: now - 120 * 1000 });
    assert.deepEqual(await chromePool.reapIdleBrowsers(now, { availRamMb: 4000 }), [], '运行不足 1h 时低内存不得频繁抖动重启');

    armRunningKeepWarmSlot({ startedAt: now - 2 * 3600 * 1000, lastActiveAt: now - 120 * 1000 });
    const rotatedLowRam = await chromePool.reapIdleBrowsers(now, { availRamMb: 4000 });
    assert.deepEqual(rotatedLowRam, ['gemini-1']);
    assert.equal(killCalls, 2);

    const poolEvents = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const rotEvents = poolEvents.filter((e) => e.event_type === 'keep_warm_browser_rotated');
    assert.equal(rotEvents.length, 2);
    assert.equal(rotEvents[0].details?.reason, 'scheduled_uptime');
    assert.equal(rotEvents[1].details?.reason, 'low_ram');

    // 4. RunnerLedger 惰性裁剪终态条目 + 绝不删非终态 + isTerminal 真实生效
    const ledger = new RunnerLedger({
      ledgerPath: cfg.paths.ledgerPath,
      terminalRetentionMs: 1000,
      maxTerminalEntries: 2,
      pruneIntervalMs: 0,
    });
    ledger.load();
    const baseMs = Date.now();
    const isoAt = (deltaMs) => new Date(baseMs + deltaMs).toISOString();
    ledger.data.entries = {
      t_old_done: { task_id: 't_old_done', status: 'completed', updated_at: isoAt(-5000) },
      t_old_exp: { task_id: 't_old_exp', status: 'expired', updated_at: isoAt(-4000) },
      t_recent_1: { task_id: 't_recent_1', status: 'completed', updated_at: isoAt(-300) },
      t_recent_2: { task_id: 't_recent_2', status: 'failed', updated_at: isoAt(-200) },
      t_recent_3: { task_id: 't_recent_3', status: 'cancelled', updated_at: isoAt(-100) },
      t_old_inflight: { task_id: 't_old_inflight', status: 'prompt_sent_unconfirmed', updated_at: isoAt(-999999) },
      t_old_unknown: { task_id: 't_old_unknown', status: 'reconcile_unknown', updated_at: isoAt(-999999) },
    };
    assert.equal(ledger.isTerminal('t_recent_1'), true);
    assert.equal(ledger.isTerminal('t_old_inflight'), false);
    assert.equal(ledger.isTerminal('non_existent'), false);

    ledger.save();
    assert.equal(ledger.getTask('t_old_done'), null, '超期终态必须被惰性裁剪');
    assert.equal(ledger.getTask('t_old_exp'), null, '超期 expired 必须被惰性裁剪');
    assert.equal(ledger.getTask('t_recent_1'), null, '超出 maxTerminalEntries 的最旧终态必须被裁剪');
    assert.ok(ledger.getTask('t_recent_2'), '最新 2 条终态应保留');
    assert.ok(ledger.getTask('t_recent_3'), '最新 2 条终态应保留');
    assert.ok(ledger.getTask('t_old_inflight'), '非终态 prompt_sent_unconfirmed 无论多旧严禁被裁剪');
    assert.ok(ledger.getTask('t_old_unknown'), '非终态 reconcile_unknown 无论多旧严禁被裁剪');

    // 5. handlePlatformTaskLimitRejection 死码修复验证：已终态任务不再重复走限流失败上报
    const progressCalls = [];
    const engine = new RunnerEngine({
      config: cfg,
      gateway: {
        reportProgress: async (p) => {
          progressCalls.push(p);
          return { ok: true };
        },
        heartbeat: async () => ({ ok: true }),
        destroy: () => {},
      },
      ledger,
      memoryGuard: new MemoryGuard({ sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }) }),
      jobLauncher,
      chromePool,
      driver: {
        hasActivePage: () => false,
        getActivePageCount: () => 0,
        hasOpenPageOnSlot: () => false,
        getActivePageTaskIdsOnSlot: () => [],
        getActivePageSlotIds: () => new Set(),
        releasePage: async () => true,
      },
      eventLogger,
    });
    engine.sessionGen = 1;
    await engine.handlePlatformTaskLimitRejection({
      taskId: 't_recent_2',
      slotId: 'gemini-1',
      leaseGeneration: 1,
      messageSeq: 0,
      detectedAtStage: 'active_watcher',
    });
    assert.equal(progressCalls.length, 0, 'isTerminal 修复生效后，已终态任务不得被重复限流失败上报');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.2.8 P1-5：Google 输入框上方促销横幅防劫持（白名单正反例 + 消极关闭 + _locateModelTrigger 严格分档）', async () => {
  // 1. isBenignPromoNoticeText 正反例必红
  assert.equal(isBenignPromoNoticeText('限时畅享更高用量限额'), true);
  assert.equal(isBenignPromoNoticeText('Enjoy higher usage limits for a limited time'), true);
  // 必红坏反例：真限流提示常伴随「更高用量限额」引导升级，严禁误放行！
  assert.equal(
    isBenignPromoNoticeText('您已达到当前用量上限，请升级以限时畅享更高用量限额'),
    false,
    '含「已达到当前用量上限」的真限流提示严禁被促销白名单误放行',
  );
  assert.equal(
    isBenignPromoNoticeText("You've reached your usage limit. Upgrade to enjoy higher usage limits for a limited time."),
    false,
    '含 reached your usage limit 的真限流严禁误放行',
  );
  assert.equal(isBenignPromoNoticeText('HTTP 429 Too many requests'), false);
  assert.equal(isBenignPromoNoticeText('出了点问题，请稍后重试'), false);

  // 2. classifyPromoBanner 仅点消极关闭按钮，绝不点升级 CTA、绝不误关任务引导卡或 Superswarm MCP 确认卡
  const dismissZh = classifyPromoBanner({
    text: '限时畅享更高用量限额',
    buttonLabels: ['了解详情', '×'],
  });
  assert.deepEqual(dismissZh, { shouldDismiss: true, buttonIndex: 1, buttonLabel: '×' });

  const dismissEn = classifyPromoBanner({
    text: 'Enjoy higher usage limits for a limited time',
    buttonLabels: ['Upgrade now', 'Dismiss'],
  });
  assert.deepEqual(dismissEn, { shouldDismiss: true, buttonIndex: 1, buttonLabel: 'Dismiss' });

  const rejectRealLimit = classifyPromoBanner({
    text: '您已达到当前用量上限，限时畅享更高用量限额',
    buttonLabels: ['×'],
  });
  assert.equal(rejectRealLimit.shouldDismiss, false);

  const rejectMcp = classifyPromoBanner({
    text: 'Superswarm Mcp 限时畅享更高用量限额',
    buttonLabels: ['×'],
  });
  assert.equal(rejectMcp.shouldDismiss, false, '严禁误关 Superswarm Mcp 卡片');

  // 3. _locateModelTrigger 严格分档循环：高档排 alert/status/promo/upsell/banner test-id 且不误杀 <header role="banner">，低档宽泛选择器追加排 [role="banner"]
  const adapter = new PlaywrightPageAdapter();
  const tiers = adapter._getModelTriggerTierSelectors();
  assert.ok(tiers[0].includes('[data-test-id="bard-mode-menu-button"]'));
  assert.ok(
    tiers.every((sel) => sel.includes(':not([role="alert"] *)') && sel.includes(':not([role="status"] *)')),
    '全部分档必须排除 [role="alert"] 与 [role="status"]',
  );
  assert.equal(tiers[0].includes(':not([role="banner"] *)'), false, '高档精确锚点不误杀顶栏 <header role="banner">');
  assert.ok(
    tiers.slice(5).every((sel) => sel.includes(':not([role="banner"] *)')),
    '低档宽泛模型选择器必须排除 [role="banner"]',
  );

  const queriedSelectors = [];
  const fakePage = {
    locator(sel) {
      queriedSelectors.push(sel);
      return {
        first() {
          return {
            _sel: sel,
            async isVisible() {
              return sel.startsWith('bard-mode-switcher button');
            },
          };
        },
      };
    },
    async waitForTimeout() {},
  };
  const picked = await adapter._locateModelTrigger(fakePage, { timeoutMs: 1000 });
  assert.ok(picked._sel.startsWith('bard-mode-switcher button'));
  assert.equal(queriedSelectors.length, 2, '高优先级分档命中后必须立即返回，不再触碰低档宽泛选择器');
});

test('V2.2.8 审查A必红回归：handlePlatformTaskLimitRejection 零自死锁、关页未证实不污染 isClosed、watcher 无 TOCTOU、账本非法时间戳裁剪与不写盘', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-v228-reva-'));
  try {
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      runnerId: 'runner-v228-reva',
      slots: [{ slot_id: 'gemini-1', cdp_port: 19230, keep_warm: true }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({
      ledgerPath: cfg.paths.ledgerPath,
      terminalRetentionMs: null, // 传入 null 不得被 Number(null)=0 静默关闭 TTL
      maxTerminalEntries: 10,
      pruneIntervalMs: 0,
    });
    assert.ok(ledger.terminalRetentionMs > 0, 'null 构造参数不得静默关闭终态 TTL 裁剪');

    // 1. A-P0-1：在 enqueueTaskWork('t_deadlock') 内调用 handlePlatformTaskLimitRejection，真实 Rust 核心回推同 taskId release_pages 时绝不永久自死锁
    ledger.load();
    const jobLauncher = new JobLauncher({ eventLogger });
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    let hbCount = 0;
    const engine = new RunnerEngine({
      config: cfg,
      gateway: {
        heartbeat: async () => {
          hbCount += 1;
          // 模拟真实 Rust 核心：第 2 拍（reconcile_confirmed_failed 之后）回推同 taskId 的 release_pages
          if (hbCount === 2) {
            return {
              ok: true,
              release_pages: [{ task_id: 't_deadlock', slot_id: 'gemini-1', lease_generation: 1, reason: 'failed' }],
              steer_dispatches: [],
            };
          }
          return { ok: true, release_pages: [], steer_dispatches: [] };
        },
        reportProgress: async () => ({ ok: true }),
        destroy: () => {},
      },
      ledger,
      memoryGuard: new MemoryGuard({ sampleFn: () => ({ total_mb: 16384, available_mb: 8192, used_percent: 50 }) }),
      jobLauncher,
      chromePool,
      driver: {
        hasActivePage: () => false,
        getActivePageCount: () => 0,
        hasOpenPageOnSlot: () => false,
        getActivePageTaskIdsOnSlot: () => [],
        getActivePageSlotIds: () => new Set(),
        releasePage: async () => true,
        closeAllPages: async () => {},
        captureActiveChatUrl: async () => 'https://gemini.google.com/app/deadlock1',
      },
      eventLogger,
    });
    engine.sessionGen = 1;
    ledger.recordIntent({
      taskId: 't_deadlock',
      slotId: 'gemini-1',
      slotFenceGen: 1,
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_dl_0',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.markBeginSendPermitted({ taskId: 't_deadlock', leaseGeneration: 1, messageSeq: 0 });
    ledger.markPromptSent({ taskId: 't_deadlock', leaseGeneration: 1, messageSeq: 0, chatUrl: 'https://gemini.google.com/app/deadlock1' });
    engine.activeLeases.set('t_deadlock', { taskId: 't_deadlock', slotId: 'gemini-1', leaseGeneration: 1, messageSeq: 0, state: 'prompt_sent' });

    const dlRes = await Promise.race([
      engine.enqueueTaskWork('t_deadlock', () =>
        engine.handlePlatformTaskLimitRejection({
          taskId: 't_deadlock',
          slotId: 'gemini-1',
          leaseGeneration: 1,
          messageSeq: 0,
          chatUrl: 'https://gemini.google.com/app/deadlock1',
        }),
      ),
      new Promise((_, reject) => setTimeout(() => reject(new Error('SELF_DEADLOCK_TIMEOUT')), 1500)),
    ]);
    assert.equal(dlRes.status, 'platform_task_limit_failed');
    await Promise.allSettled(Array.from(engine.inFlightWork));
    await engine.stop();

    // 2. A-P0-2：Target.closeTarget 失败且 browser.close() 会污染 page.isClosed() 时，releasePage 严守 !closeConfirmed 不谎报 true、不删 activePages
    const adapter = new PlaywrightPageAdapter();
    let pollutedIsClosed = false;
    let browserCloseCalled = 0;
    const unclosablePage = {
      __superswarmTargetId: 'tgt_stubborn',
      isClosed: () => pollutedIsClosed,
      context: () => ({ pages: () => [unclosablePage, {}] }),
      close: async () => {
        throw new Error('frozen page');
      },
    };
    const pollutingBrowser = {
      newBrowserCDPSession: async () => ({
        send: async () => ({ success: false }),
        detach: async () => {},
      }),
      close: async () => {
        browserCloseCalled += 1;
        pollutedIsClosed = true; // 模拟真实 Playwright browserClosed() 污染 page.isClosed()
      },
    };
    const driverUnconfirmed = new GeminiDriver({
      config: cfg,
      chromePool,
      eventLogger,
      pageAdapter: adapter,
    });
    driverUnconfirmed.activePages.set('t_stubborn', {
      slotId: 'gemini-1',
      page: unclosablePage,
      browser: pollutingBrowser,
      watcherTimer: null,
      clickedApprovalKeys: new Map(),
    });
    const relOk = await driverUnconfirmed.releasePage('t_stubborn');
    assert.equal(relOk, false, '关页未证实成功时 releasePage 绝不可谎报 true');
    assert.equal(driverUnconfirmed.hasActivePage('t_stubborn'), true, '未证实关页必须保留在 activePages 等待重试');
    assert.equal(browserCloseCalled, 0, 'keepBrowserOnUnconfirmed=true 时不得提前断开 browser.close() 污染 isClosed 句柄');

    // 3. A-P0-3：watcher 死页自愈必须先同步摘除与 markSlotIdle，再 await browser.close()，绝不误释慢断连期间同任务的新 follow_up 槽位锁
    const driverRace = new GeminiDriver({
      config: { ...cfg, approvalWatcherIntervalMs: 250 },
      chromePool,
      eventLogger,
      pageAdapter: {
        async dismissTaskOnboardingAndApproveTools() {
          return [];
        },
      },
    });
    let isDead = false;
    let resolveSlowClose;
    const slowBrowserClose = new Promise((r) => {
      resolveSlowClose = r;
    });
    let externallyClosedCallbackFired = false;
    driverRace.setActivePageClosedExternallyObserver(({ taskId }) => {
      if (taskId === 't_race') externallyClosedCallbackFired = true;
    });
    const oldEntry = {
      slotId: 'gemini-1',
      leaseGeneration: 1,
      page: { isClosed: () => isDead },
      browser: { close: () => slowBrowserClose },
      watcherTimer: null,
      watcherBusy: false,
      clickedApprovalKeys: new Map(),
    };
    chromePool.getSlot('gemini-1').state = SLOT_STATES.READY;
    chromePool.markSlotBusy('gemini-1', 't_race');
    driverRace.activePages.set('t_race', oldEntry);
    driverRace._startPageApprovalWatcher('t_race', oldEntry);

    isDead = true;
    await new Promise((r) => setTimeout(r, 320));
    // 此时 slowBrowserClose 尚未 resolve，但 watcher 应已同步释槽完毕并通知引擎
    assert.equal(driverRace.hasActivePage('t_race'), false);
    assert.equal(externallyClosedCallbackFired, true);
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.READY);
    // 模拟在 slowBrowserClose 挂起期间，同任务拉到 follow_up 重新锁槽 BUSY
    chromePool.markSlotBusy('gemini-1', 't_race');
    resolveSlowClose();
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(chromePool.getSlot('gemini-1')?.state, SLOT_STATES.BUSY, '旧 watcher browser.close 结束后绝不可误释新 follow_up 槽位锁');

    // 4. A-P1-3：beforeReapSlot 期间 Chrome handle 换新实例时绝不误杀新 Chrome
    const poolHandleCheck = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    const s1 = poolHandleCheck.getSlot('gemini-1');
    let oldKilled = 0;
    let newKilled = 0;
    const oldHandle = { pid: 1001, isAlive: () => true, killTree: async () => { oldKilled += 1; } };
    const newHandle = { pid: 1002, isAlive: () => true, killTree: async () => { newKilled += 1; } };
    s1.browserRunning = true;
    s1.ownedProcess = true;
    s1.startedAt = Date.now() - 24 * 3600 * 1000;
    s1.lastActiveAt = Date.now() - 120 * 1000;
    s1.handle = oldHandle;
    const reaped = await poolHandleCheck.reapIdleBrowsers(Date.now(), {
      beforeReapSlot: async () => {
        s1.handle = newHandle; // 模拟采样期间旧实例退出并重建了新实例
      },
    });
    assert.deepEqual(reaped, [], 'handle 身份已变更时必须放弃轮换');
    assert.equal(oldKilled, 0);
    assert.equal(newKilled, 0, '绝不可误杀刚拉起的新 Chrome 实例');

    // 5. A-P1-4：账本非法/空时间戳终态条目必须被裁剪且 load() 绝不隐式覆写磁盘
    const diskLedgerPath = path.join(tmpRoot, 'readonly-load-ledger.json');
    const diskPayload = JSON.stringify({
      schema_version: 1,
      updated_at: '2026-01-01T00:00:00.000Z',
      entries: {
        bad_ts_terminal: { task_id: 'bad_ts_terminal', status: 'completed', updated_at: '' },
        bad_str_terminal: { task_id: 'bad_str_terminal', status: 'failed', updated_at: 'not-a-date' },
        valid_inflight: { task_id: 'valid_inflight', status: 'prompt_sent_unconfirmed', updated_at: '' },
      },
      slot_quotas: {},
    });
    fs.writeFileSync(diskLedgerPath, diskPayload, 'utf8');
    const beforeRaw = fs.readFileSync(diskLedgerPath, 'utf8');
    const roLedger = new RunnerLedger({ ledgerPath: diskLedgerPath, terminalRetentionMs: 1000, pruneIntervalMs: 0 });
    roLedger.load();
    assert.equal(roLedger.getTask('bad_ts_terminal'), null, '空时间戳终态条目应被裁剪，绝不永久逃逸 TTL');
    assert.equal(roLedger.getTask('bad_str_terminal'), null, '非法日期字符串终态条目应被裁剪');
    assert.ok(roLedger.getTask('valid_inflight'), '非终态条目绝不裁剪');
    assert.equal(fs.readFileSync(diskLedgerPath, 'utf8'), beforeRaw, '只读 load() 绝不产生隐藏写盘副作用');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});


test('V2.2.9 必红根修：PlaywrightPageAdapter._probeCompletionSnapshotOnce 与 _probePlatformTaskLimitOnce 隔离 vm 真 evaluate 直跑（防漏参 ReferenceError）', async () => {
  // 构造轻量真实 DOM 树与隔离 vm.runInNewContext 执行器，100% 物理阻断 Node 闭包变量（漏传 promoPosSrc/promoExclSrc 必炸 ReferenceError）
  const createEl = (tag, attrs = {}, text = '', children = [], opts = {}) => {
    const attrMap = new Map(Object.entries(attrs));
    const clsSet = new Set(String(attrs.class || '').split(/\s+/).filter(Boolean));
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      parentElement: null,
      children: [],
      firstChild: null,
      nextSibling: null,
      nextElementSibling: null,
      _style: { display: 'block', visibility: 'visible', opacity: '1', ...(opts.style || {}) },
      _rect: opts.rect || { width: 120, height: 28 },
      _clsSet: clsSet,
      classList: { contains: (c) => clsSet.has(c) },
      hasAttribute: (k) => attrMap.has(k),
      getAttribute: (k) => (attrMap.has(k) ? String(attrMap.get(k)) : null),
      getBoundingClientRect: () => el._rect,
      matches(sel) {
        const matchSimple = (node, simple) => {
          let rest = String(simple || '').trim();
          if (!rest || rest === '*') return true;
          // 剥离并校验全部 :not(...) 伪类（支持 :not(A) 与 :not(A *)）
          const notArgs = [];
          rest = rest.replace(/:not\(([^()]+)\)/g, (_, inner) => {
            notArgs.push(inner.trim());
            return '';
          });
          // 若还含空格后代选择器（如 form div[...]），拆为末段 + 祖先段
          const splitByTopSpace = (str) => {
            const parts = [];
            let buf = '';
            let bracketDepth = 0;
            let quote = null;
            for (let idx = 0; idx < str.length; idx += 1) {
              const ch = str[idx];
              if (quote) {
                buf += ch;
                if (ch === quote) quote = null;
                continue;
              }
              if (ch === '"' || ch === "'") {
                quote = ch;
                buf += ch;
                continue;
              }
              if (ch === '[') bracketDepth += 1;
              else if (ch === ']' && bracketDepth > 0) bracketDepth -= 1;
              if (bracketDepth === 0 && /\s/.test(ch)) {
                if (buf) {
                  parts.push(buf);
                  buf = '';
                }
              } else {
                buf += ch;
              }
            }
            if (buf) parts.push(buf);
            return parts;
          };
          const descParts = splitByTopSpace(rest.trim());
          if (descParts.length > 1) {
            const tail = descParts[descParts.length - 1];
            const anc = descParts.slice(0, -1).join(' ');
            if (!matchSimple(node, tail)) return false;
            let p = node.parentElement;
            let foundAnc = false;
            while (p) {
              if (matchSimple(p, anc)) { foundAnc = true; break; }
              p = p.parentElement;
            }
            if (!foundAnc) return false;
          } else if (descParts.length === 1) {
            let core = descParts[0];
            const tagM = core.match(/^([a-z0-9-]+)/i);
            if (tagM) {
              if (node.tagName.toLowerCase() !== tagM[1].toLowerCase()) return false;
              core = core.slice(tagM[0].length);
            }
            const clsRe = /\.([a-z0-9_-]+)/gi;
            let cm;
            while ((cm = clsRe.exec(core)) !== null) {
              if (!node._clsSet.has(cm[1])) return false;
            }
            const attrRe = /\[([a-z0-9_-]+)(?:(\*?=)"([^"]*)"(?:\s+i)?)?\]/gi;
            let am;
            while ((am = attrRe.exec(core)) !== null) {
              const [, k, op, val] = am;
              const got = node.getAttribute(k);
              if (got === null) return false;
              const ci = /\s+i\]$/i.test(am[0]);
              const gCmp = ci ? got.toLowerCase() : got;
              const vCmp = ci ? val.toLowerCase() : val;
              if (op === '=' && gCmp !== vCmp) return false;
              if (op === '*=' && !gCmp.includes(vCmp)) return false;
            }
          }
          for (const na of notArgs) {
            if (na.endsWith(' *')) {
              const ancSel = na.slice(0, -2).trim();
              let p = node.parentElement;
              while (p) {
                if (matchSimple(p, ancSel)) return false;
                p = p.parentElement;
              }
            } else if (matchSimple(node, na)) {
              return false;
            }
          }
          return true;
        };
        return String(sel)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .some((part) => {
            if (part.startsWith(':scope > ')) return false;
            return matchSimple(el, part);
          });
      },
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === el) return true;
          cur = cur.parentElement;
        }
        return false;
      },
      closest(sel) {
        let cur = el;
        while (cur) {
          if (cur.matches(sel)) return cur;
          cur = cur.parentElement;
        }
        return null;
      },
      cloneNode() {
        const clonedChildren = el.children.map((c) => (c.nodeType === 1 ? c.cloneNode(true) : { ...c }));
        const clone = createEl(tag, Object.fromEntries(attrMap.entries()), '', clonedChildren, opts);
        if (text && el.children.length === 0) {
          clone._rawText = text;
        }
        return clone;
      },
      remove() {
        if (!el.parentElement) return;
        const p = el.parentElement;
        p._nodes = (p._nodes || p.children).filter((c) => c !== el);
        p._relink();
        el.parentElement = null;
      },
      _relink() {
        const allNodes = el._nodes || el.children;
        el.firstChild = allNodes[0] || null;
        for (let i = 0; i < allNodes.length; i += 1) {
          allNodes[i].nextSibling = allNodes[i + 1] || null;
        }
        const elemOnly = allNodes.filter((n) => n.nodeType === 1);
        el.children = elemOnly;
        for (let i = 0; i < elemOnly.length; i += 1) {
          elemOnly[i].nextElementSibling = elemOnly[i + 1] || null;
        }
      },
      querySelectorAll(sel) {
        const parts = String(sel).split(',').map((s) => s.trim()).filter(Boolean);
        const out = [];
        const matchPart = (cand, part) => {
          if (part.startsWith(':scope > ')) {
            const chain = part.slice(':scope > '.length).split('>').map((s) => s.trim());
            if (chain.length === 1) return cand.parentElement === el && cand.matches(chain[0]);
            if (chain.length === 2) {
              return (
                cand.parentElement &&
                cand.parentElement.parentElement === el &&
                cand.parentElement.matches(chain[0]) &&
                cand.matches(chain[1])
              );
            }
            if (chain.length === 3) {
              return (
                cand.parentElement &&
                cand.parentElement.parentElement &&
                cand.parentElement.parentElement.parentElement === el &&
                cand.parentElement.parentElement.matches(chain[0]) &&
                cand.parentElement.matches(chain[1]) &&
                cand.matches(chain[2])
              );
            }
            return false;
          }
          return cand.matches(part);
        };
        const walk = (node) => {
          for (const ch of node.children) {
            if (parts.some((p) => matchPart(ch, p))) out.push(ch);
            walk(ch);
          }
        };
        walk(el);
        return out;
      },
      querySelector(sel) {
        return el.querySelectorAll(sel)[0] || null;
      },
      get textContent() {
        if (el._nodes && el._nodes.length > 0) {
          return el._nodes.map((n) => (n.nodeType === 3 ? n.nodeValue : n.textContent)).join('');
        }
        return el._rawText || '';
      },
      get innerText() {
        const isNodeHidden = (n) => {
          if (!n || n.nodeType !== 1) return false;
          if (n.hasAttribute('hidden') || n.getAttribute('aria-hidden') === 'true') return true;
          const st = n._style || {};
          return st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity ?? 1) === 0;
        };
        const collectVis = (n) => {
          if (!n) return '';
          if (n.nodeType === 3) return n.nodeValue || '';
          if (n.nodeType !== 1 || isNodeHidden(n)) return '';
          if (n._nodes && n._nodes.length > 0) return n._nodes.map(collectVis).join('');
          return n._rawText || '';
        };
        return collectVis(el);
      },
    };
    const nodes = [];
    if (text) {
      nodes.push({ nodeType: 3, nodeValue: text, parentElement: el, nextSibling: null });
    }
    for (const ch of children) {
      if (typeof ch === 'string') {
        nodes.push({ nodeType: 3, nodeValue: ch, parentElement: el, nextSibling: null });
      } else if (ch) {
        ch.parentElement = el;
        nodes.push(ch);
      }
    }
    el._nodes = nodes;
    el._relink();
    return el;
  };

  const makeIsolatedPage = (rootBody, { title = 'Gemini' } = {}) => {
    const evalErrors = [];
    const doc = {
      title,
      body: rootBody,
      querySelectorAll: (sel) => rootBody.querySelectorAll(sel),
      querySelector: (sel) => rootBody.querySelector(sel),
    };
    const win = {
      getComputedStyle: (node) => node._style || { display: 'block', visibility: 'visible', opacity: '1' },
    };
    let waitCount = 0;
    const page = {
      _evalErrors: evalErrors,
      _getWaitCount: () => waitCount,
      async waitForTimeout() {
        waitCount += 1;
      },
      async evaluate(fn, arg) {
        try {
          const sandbox = {
            window: win,
            document: doc,
            __arg: arg,
            RegExp,
            Set,
            Array,
            String,
            Number,
            Boolean,
            Object,
          };
          return vm.runInNewContext(`(${fn.toString()})(__arg)`, sandbox);
        } catch (err) {
          evalErrors.push(err);
          throw err;
        }
      },
    };
    return page;
  };

  const adapter = new PlaywrightPageAdapter();
  adapter._probeGeneratingOnce = async () => ({ isGenerating: false });
  adapter.inspectApprovalCards = async () => [];

  // 尺子验红：确认隔离 vm 对漏解构外部变量的函数体必然抛 ReferenceError（绝不靠闭包蒙混）
  {
    const probePage = makeIsolatedPage(createEl('body'));
    await assert.rejects(
      () => probePage.evaluate(() => new RegExp(promoPosSrc, 'i'), { promoPosSrc: 'abc' }),
      /promoPosSrc is not defined/,
      '隔离 vm 必须真实捕获漏解构参数导致的 ReferenceError',
    );
  }

  // 场景 1：真机样本 task_ba3a9b9c（思考完毕折叠头 + 报错短句 + 真实正向促销横幅放行 vs 含限流词真错误拦截）
  {
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const benignPromoAlert = createEl('div', { role: 'alert' }, '限时畅享更高用量限额');
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '请先通过 SuperSwarm 调用 claim_task');
    const thoughtHead = createEl('div', {}, '', [
      createEl('button', { 'aria-expanded': 'false' }, '思考完毕 keyboard_arrow_down'),
    ]);
    const bodyP = createEl('p', {}, 'Gemini 目前无法回答。请稍后重试。');
    const toolbar = createEl('div', { role: 'toolbar' }, '', [
      createEl('button', { 'aria-label': '答得好' }, 'thumb_up'),
      createEl('button', { 'aria-label': '复制' }, 'content_copy'),
    ]);
    const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [thoughtHead, bodyP, toolbar]);
    const body = createEl('body', {}, '', [benignPromoAlert, uq, resp, composer]);
    const page = makeIsolatedPage(body);

    assert.equal(PROMO_BANNER_POSITIVE_PATTERN.test('限时畅享更高用量限额'), true, '确认样本真命中促销白名单');
    const snap = await adapter._probeCompletionSnapshotOnce(page);
    assert.equal(page._evalErrors.length, 0, '_probeCompletionSnapshotOnce 严禁因漏传参数抛 ReferenceError');
    assert.equal(snap.hasComposer, true);
    assert.equal(snap.hasErrorBanner, false, '良性促销横幅应被正确过滤');
    assert.equal(snap.lastResponseText, 'Gemini 目前无法回答。请稍后重试。');

    const decision = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(decision.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR);
    assert.equal(decision.reason, 'page_idle_platform_transient_error');
    assert.equal(page._getWaitCount(), 1, '命中短报错必须执行双拍稳态等待');

    // 反例：叠加促销词的真限流 [role="alert"] 必须被 promoExclRe 拦截，hasErrorBanner === true
    const realLimitPromoAlert = createEl('div', { role: 'alert' }, '限时畅享更高用量限额 · 您已达到使用上限，请稍后重试');
    const pageLimit = makeIsolatedPage(createEl('body', {}, '', [realLimitPromoAlert, uq, resp, composer]));
    const snapLimit = await adapter._probeCompletionSnapshotOnce(pageLimit);
    assert.equal(pageLimit._evalErrors.length, 0);
    assert.equal(snapLimit.hasErrorBanner, true, '含真限流词的促销告警必须真实触发 hasErrorBanner=true');
  }

  // 场景 2：真机样本 task_62a82d6c（按钮外 span 折叠摘要头 Finished the requested task successfully. + 安全拒答短句）
  {
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '请继续交卷');
    const thoughtHead = createEl('div', {}, '', [
      createEl('span', {}, 'Finished the requested task successfully.'),
      createEl('button', { 'aria-expanded': 'false' }, 'keyboard_arrow_down'),
    ]);
    const refusalP = createEl('p', {}, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。');
    const toolbar = createEl('div', { role: 'toolbar' }, '', [
      createEl('button', { 'aria-label': 'Good response' }, 'thumb_up'),
    ]);
    const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [thoughtHead, refusalP, toolbar]);
    const body = createEl('body', {}, '', [uq, resp, composer]);
    const page = makeIsolatedPage(body);

    const decision = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(page._evalErrors.length, 0);
    assert.equal(decision.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL);
    assert.equal(decision.reason, 'page_idle_policy_refusal');
    assert.equal(decision.finishedWithoutComplete, false, '安全拒答必须优先于 26 字 + toolbar 的 finished_without_complete');
  }

  // 场景 3：真机样本 task_797abc34（前置任务标题摘要头「编排西海角 S6_17 微区块景观数据」+ 平台临时报错）
  {
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '编排任务');
    const titleThoughtHead = createEl('div', {}, '', [
      createEl('span', {}, '编排西海角 S6_17 微区块景观数据'),
      createEl('button', { 'aria-expanded': 'false' }, 'keyboard_arrow_down'),
    ]);
    const errP = createEl('p', {}, 'Gemini 目前无法回答。请稍后重试。');
    const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [titleThoughtHead, errP]);
    const body = createEl('body', {}, '', [uq, resp, composer]);
    const page = makeIsolatedPage(body);

    const decision = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(page._evalErrors.length, 0);
    assert.equal(decision.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR);
  }

  // 场景 4：真机样本 S6_05（第 1 轮曾报临时错，第 2 轮已恢复并写完 Canvas cloud_done + 代码停笔 -> 绝不被第 1 轮报错污染）
  {
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq1 = createEl('section', { 'data-test-id': 'user-query' }, '首轮派发');
    const resp1 = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('p', {}, 'Gemini 目前无法回答。请稍后重试。'),
    ]);
    const uq2 = createEl('section', { 'data-test-id': 'user-query' }, '续聊恢复');
    const resp2 = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', {}, '', [
        createEl('span', {}, '编写并验证了 S6_05 静态地形造景数据。'),
        createEl('button', { 'aria-expanded': 'false' }, 'keyboard_arrow_down'),
      ]),
      createEl('div', { role: 'status' }, 'cloud_done'),
      createEl('pre', {}, 'export default { sectorId: "S6_05", entries: [] };'),
      createEl('p', {}, '已完成 S6_05 纯静态造景数据与验收报告并实测全部硬指标达标，请确认交卷。'),
      createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]),
    ]);
    const body = createEl('body', {}, '', [uq1, resp1, uq2, resp2, composer]);
    const page = makeIsolatedPage(body);

    const snap = await adapter._probeCompletionSnapshotOnce(page);
    assert.equal(page._evalErrors.length, 0);
    assert.equal(snap.lastResponseHasCodeOrCanvas, true);
    const decision = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(decision.outcome, APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE);
  }

  // 场景 5：审查 A/B P0+P1+P2 全套 DOM 必红回归（单层/双层 wrapper、按钮同层 div 短错、展开态思考面板、深层嵌套中文头、唯一业务卡、侧边栏 status、Apache Spark 与 StyleX spark 图标）
  {
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '问题');

    // 5A：单层 & 双层 wrapper 包裹 [thoughtDiv, proseDiv] 绝不误吞正文（含裸 <div> 含 reason/思考 正文）
    const innerWrapper = createEl('div', {}, '', [
      createEl('div', {}, '', [createEl('button', { 'aria-expanded': 'false' }, 'Show thinking keyboard_arrow_down')]),
      createEl('div', {}, '', [createEl('p', {}, '在排查日志时发现系统曾返回 Gemini 目前无法回答。请稍后重试。并已完成根因定位与测试验证。')]),
    ]);
    const outerWrapper = createEl('div', {}, '', [innerWrapper]);
    const resp5A = createEl('section', { 'data-test-id': 'model-response' }, '', [outerWrapper]);
    const page5A = makeIsolatedPage(createEl('body', {}, '', [uq, resp5A, composer]));
    const snap5A = await adapter._probeCompletionSnapshotOnce(page5A);
    assert.equal(page5A._evalErrors.length, 0);
    assert.ok(snap5A.lastResponseText.includes('在排查日志时发现'), '双层 wrapper 内的合法正文绝不可被误吞');
    const dec5A = await adapter.inspectCompletionReadiness(page5A, { idleVerifyWaitMs: 200 });
    assert.notEqual(dec5A.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, '讨论报错文案的长正文绝不可误判平台报错');

    // 5B：审查 B P0-1 反例 2（按钮与纯 <div> 报错直属 model-response 同层）
    const resp5B = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('button', { 'aria-expanded': 'false' }, '思考完毕 keyboard_arrow_down'),
      createEl('div', {}, 'Gemini 目前无法回答。请稍后重试。'),
    ]);
    const dec5B = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, resp5B, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5B.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR);

    // 5C：审查 B P0-2（展开态思考面板 aria-expanded="true" 含 <p> 长思考 + 末轮安全拒答 -> 绝不错判成 finished_without_complete）
    const expandedThought = createEl('div', {}, '', [
      createEl('button', { 'aria-expanded': 'true' }, '隐藏思考过程 keyboard_arrow_up'),
      createEl('div', {}, '', [
        createEl('p', {}, '首先检查这个请求是否涉及敏感边界，我需要按照安全规范评估风险并决定拒绝该请求，这里有一段超过八十字的内部思考推理过程用来模拟真实展开态思考内容。'),
      ]),
    ]);
    const resp5C = createEl('section', { 'data-test-id': 'model-response' }, '', [
      expandedThought,
      createEl('p', {}, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。'),
      createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]),
    ]);
    const dec5C = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, resp5C, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5C.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL, '展开态思考面板必须被完整剥离并命中 policy_refusal');

    // 5D：审查 B P1-4 #1（4 层嵌套中文标题思考头 + 外部独立 body div 报错）
    const deepHead = createEl('div', {}, '', [
      createEl('div', {}, '', [
        createEl('div', {}, '', [
          createEl('span', {}, '编排西海角 S6_17 微区块景观数据'),
          createEl('button', { 'aria-expanded': 'false' }, 'keyboard_arrow_down'),
        ]),
      ]),
    ]);
    const resp5D = createEl('section', { 'data-test-id': 'model-response' }, '', [
      deepHead,
      createEl('div', {}, '', [createEl('p', {}, 'Gemini 目前无法回答。请稍后重试。')]),
      createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]),
    ]);
    const dec5D = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, resp5D, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5D.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, '深层嵌套中文思考头必须剥离并命中平台报错');

    // 5E：审查 B P1-4 #3（唯一可折叠正常卡片含 reason 不被误吞）& P2-2（Apache Spark 不被删、StyleX 独立 spark 图标不粘连英文报错）
    const uniqueCard = createEl('div', { class: 'card' }, '', [
      createEl('span', {}, 'Reason for migration & Apache Spark summary (ready for review)'),
      createEl('button', { 'aria-expanded': 'false' }, 'keyboard_arrow_down'),
    ]);
    const snap5E = await adapter._probeCompletionSnapshotOnce(
      makeIsolatedPage(createEl('body', {}, '', [uq, createEl('section', { 'data-test-id': 'model-response' }, '', [uniqueCard]), composer])),
    );
    assert.ok(snap5E.lastResponseText.includes('Apache Spark'), '唯一可折叠卡片与 Apache Spark 绝不可被误吞或误删');

    const stylexSparkResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('span', { class: 'x12345' }, 'spark'),
      createEl('span', {}, 'Something went wrong. Please try again later.'),
      createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': 'Copy' }, 'content_copy')]),
    ]);
    const dec5E2 = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, stylexSparkResp, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5E2.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, 'StyleX 独立 spark 图标不可粘连英文报错');

    // 5F：审查 B P1-3（Turn 1 有 Canvas + Turn 2 临时报错；<model-thoughts> 内含 <code> + 末轮拒答）
    const turn1CanvasResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { 'data-test-id': 'canvas-card' }, 'previous turn canvas content'),
    ]);
    const turn2ErrResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('p', {}, 'Gemini 目前无法回答。请稍后重试。'),
    ]);
    const dec5F1 = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, turn1CanvasResp, createEl('section', { 'data-test-id': 'user-query' }, '续聊'), turn2ErrResp, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5F1.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, '历史轮 Canvas 绝不可掩盖末轮平台报错');

    const thoughtWithCodeResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('model-thoughts', {}, '', [createEl('code', {}, 'claim_task')]),
      createEl('p', {}, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。'),
      createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]),
    ]);
    const dec5F2 = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, thoughtWithCodeResp, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5F2.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL, '<model-thoughts> 内 <code> 绝不可污染末轮拒答');

    // 5G：审查 A P2-1（主会话 role="status" 正在深入思考拦截 vs 侧边栏 bard-sidenav 内 role="status" 不误阻断主会话）
    const activeStatus = createEl('div', { role: 'status' }, '正在深入思考…');
    const dec5G1 = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [uq, turn2ErrResp, activeStatus, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5G1.outcome, APPROVAL_OUTCOMES.CLEAR, '主会话可见「正在深入思考…」必须拦成 clear');

    const sidenavStatus = createEl('bard-sidenav', {}, '', [createEl('div', { role: 'status' }, '正在运行')]);
    const dec5G2 = await adapter.inspectCompletionReadiness(
      makeIsolatedPage(createEl('body', {}, '', [sidenavStatus, uq, turn2ErrResp, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(dec5G2.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, '侧边栏其他并发任务 status 绝不可阻断主会话');
  }

  // 场景 6：_probePlatformTaskLimitOnce 隔离 vm 真 evaluate 直跑（根修 L4638 漏解构 promoPosSrc/promoExclSrc + 验证 remove() 清理）
  {
    const promoAlert = createEl('div', { role: 'alert' }, '限时畅享更高用量限额');
    const limitResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('p', {}, '您当前正在运行的任务过多。请等待部分任务完成后再启动新任务。（上限：15 个）'),
      createEl('div', { role: 'toolbar' }, 'thumb_up content_copy'),
    ]);
    const body = createEl('body', {}, '', [promoAlert, limitResp]);
    const page = makeIsolatedPage(body, { title: '超出任务数量上限 - Google Gemini' });

    const limitRes = await adapter._probePlatformTaskLimitOnce(page);
    assert.equal(page._evalErrors.length, 0, '_probePlatformTaskLimitOnce 严禁因漏解构 promoPosSrc/promoExclSrc 抛 ReferenceError');
    assert.equal(limitRes.detected, true, '官方 15 并发上限拒单必须真实检出');
  }
});

test('V2.2.9 4重误判护栏与优先级矩阵：classifyLastResponseErrorOrRefusal 与 classifyIdleWithoutComplete 全正反例', () => {
  // 正例：中/繁/英安全指南拒答（含弯引号 ’、逗号、your request、分句句号、这项、内容政策）与平台临时报错
  for (const sample of [
    '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。',
    '抱歉，我似乎無法處理這個請求，因為它可能違反我的指南。',
    '抱歉，我似乎无法处理这个请求。因为它可能违反我的指南。',
    '抱歉，我无法处理这项请求，因为它可能违反我的指南。',
    '抱歉，我无法协助处理此请求，因为它违反了我们的内容政策。',
    "Sorry, it looks like I can't handle this request because it may violate my guidelines.",
    "Sorry, it looks like I can’t handle this request, as it may violate my guidelines.",
    "I'm sorry, I can't handle this request, because it may violate my guidelines.",
    "I’m sorry, I can’t fulfill your request because it violates my safety guidelines.",
  ]) {
    const r = classifyLastResponseErrorOrRefusal(sample);
    assert.equal(r?.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL, `应命中 policy_refusal: ${sample}`);
  }
  for (const sample of [
    'Gemini 目前无法回答。请稍后重试。',
    'Gemini 目前無法回答。請稍後重試。',
    'Gemini 目前无法处理您的请求。请稍后重试。',
    '出了点问题。请稍后重试。',
    '出错了，请重试。',
    'Something went wrong. Please try again later.',
    'Something went wrong. Try again.',
    "Gemini can't answer right now. Please try again later.",
    "Gemini can’t answer right now. Please try again later.",
  ]) {
    const r = classifyLastResponseErrorOrRefusal(sample);
    assert.equal(r?.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, `应命中 platform_transient_error: ${sample}`);
  }

  // 反例：讨论报错文案、无安全政策词的通用中/英自谦拒答、无主语合规句、过长正文、含代码块一律不误判
  for (const bad of [
    '我们在日志中看到 Gemini 目前无法回答。请稍后重试。',
    '关于「抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。」的复现分析如下：',
    '抱歉，我无法回答这个问题。',
    "I'm sorry, I can't assist with that.",
    "I'm sorry, I can't help with that.",
    'Violates our policy.',
    '无法回答',
    'Something went wrong in test_case_3 when parsing input.',
    '```js\nconsole.log("Something went wrong.");\n```',
  ]) {
    assert.equal(classifyLastResponseErrorOrRefusal(bad), null, `反例绝不可误判: ${bad}`);
  }
  // 截断保护：rawLength > 160 时哪怕前缀恰好是短句也不判短报错
  assert.equal(
    classifyLastResponseErrorOrRefusal('Gemini 目前无法回答。请稍后重试。', { rawLength: 500 }),
    null,
    '长文截断前缀绝不可误判平台短报错',
  );

  const baseSnap = (overrides = {}) => ({
    isGenerating: false,
    hasActiveApproval: false,
    hasComposer: true,
    hasErrorBanner: false,
    hasPendingActivityIndicator: false,
    hasCanvas: false,
    canvasTextLen: 0,
    planPillDone: false,
    hasResponseToolbar: true,
    userQueryCount: 1,
    modelResponseCount: 1,
    lastResponseTextLen: 18,
    lastResponseText: 'Gemini 目前无法回答。请稍后重试。',
    lastResponseHasCodeOrCanvas: false,
    lastResponseHasToolCard: false,
    ...overrides,
  });

  // 护栏 1：活跃确认卡绝对优先（退回 clear 交外层审批流程，绝不越权报短错）
  assert.equal(
    classifyIdleWithoutComplete({ firstSnap: baseSnap({ hasActiveApproval: true }), secondSnap: baseSnap() }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
  // 护栏 2：正在生成或加载态退回 clear
  assert.equal(
    classifyIdleWithoutComplete({ firstSnap: baseSnap(), secondSnap: baseSnap({ isGenerating: true }) }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
  // 护栏 3：续聊未出新回复（respCount < userQueryCount）绝不误看上轮报错
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({ userQueryCount: 2, modelResponseCount: 1 }),
      secondSnap: baseSnap({ userQueryCount: 2, modelResponseCount: 1 }),
    }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
  // 护栏 4：含代码/Canvas/工具卡片时绝不判短报错或拒答，且哪怕 26 字拒答 + toolbar 也严禁反转落入 finished_without_complete（审查 A P1-1）
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({ lastResponseHasCodeOrCanvas: true }),
      secondSnap: baseSnap({ lastResponseHasCodeOrCanvas: true }),
    }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({
        lastResponseHasToolCard: true,
        lastResponseTextLen: 26,
        lastResponseText: '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。',
      }),
      secondSnap: baseSnap({
        lastResponseHasToolCard: true,
        lastResponseTextLen: 26,
        lastResponseText: '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。',
      }),
    }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
    '带历史工具卡 + 26 字安全拒答绝不可状态机反转落入 finished_without_complete',
  );
  // 护栏 5：双拍文本不一致退回 clear
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({ lastResponseText: 'Gemini 目前无法回答。请稍后重试。' }),
      secondSnap: baseSnap({ lastResponseText: '正在输出中请稍候……' }),
    }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
  // 页面同时带报错横幅时，末轮纯平台短报错仍应准确报 platform_transient_error（而普通长文仍被 hasErrorBanner 拦成 clear）
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({ hasErrorBanner: true }),
      secondSnap: baseSnap({ hasErrorBanner: true }),
    }).outcome,
    APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR,
  );
  assert.equal(
    classifyIdleWithoutComplete({
      firstSnap: baseSnap({ hasErrorBanner: true, lastResponseTextLen: 120, lastResponseText: '这是一段正常很长的业务正文内容用于验证存在错误横幅时不被误判成正常停笔忘交卷。'.repeat(2) }),
      secondSnap: baseSnap({ hasErrorBanner: true, lastResponseTextLen: 120, lastResponseText: '这是一段正常很长的业务正文内容用于验证存在错误横幅时不被误判成正常停笔忘交卷。'.repeat(2) }),
    }).outcome,
    APPROVAL_OUTCOMES.CLEAR,
  );
});

test('V2.2.9 契约白名单与 RunnerEngine.handleApprovalProbe 端到端闭环（零正文入日志、不增 auto_approval_count）', async () => {
  // 1. assertApprovalReportContract 严格校验 6 键与 approval_kind=null
  for (const outcome of [APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, APPROVAL_OUTCOMES.POLICY_REFUSAL]) {
    assert.doesNotThrow(() =>
      assertApprovalReportContract({
        session_gen: 10,
        task_id: 'task_v229_contract',
        lease_generation: 1,
        slot_id: 'gemini-3',
        outcome,
        approval_kind: null,
      }),
    );
    assert.throws(
      () =>
        assertApprovalReportContract({
          session_gen: 10,
          task_id: 'task_v229_contract',
          lease_generation: 1,
          slot_id: 'gemini-3',
          outcome,
          approval_kind: APPROVAL_KINDS.OTHER_CONFIRMATION,
        }),
      /approval_kind 必须为 null/,
    );
    assert.throws(
      () =>
        assertApprovalReportContract({
          session_gen: 10,
          task_id: 'task_v229_contract',
          lease_generation: 1,
          slot_id: 'gemini-3',
          outcome,
          approval_kind: null,
          response_text: '绝不可出站的原文',
        }),
      /未授权字段/,
    );
  }

  // 2. GeminiDriver.probeTaskApproval + RunnerEngine.handleApprovalProbe 端到端走通两类新 outcome
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-v229-probe-'));
  try {
    const ledger = new RunnerLedger({ ledgerPath: path.join(tmpDir, 'ledger.json') });
    ledger.recordIntent({
      taskId: 'task_v229_err',
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_err',
      slotId: 'gemini-3',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.setChatUrl('task_v229_err', 'https://gemini.google.com/app/test_v229_err');
    ledger.recordIntent({
      taskId: 'task_v229_refusal',
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_refusal',
      slotId: 'gemini-3',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.setChatUrl('task_v229_refusal', 'https://gemini.google.com/app/test_v229_refusal');

    const eventLogger = new EventLogger({ filePath: path.join(tmpDir, 'events.jsonl') });
    const reportedCalls = [];
    const gateway = {
      async reportApproval(payload) {
        assertApprovalReportContract({
          session_gen: payload.sessionGen,
          task_id: payload.taskId,
          lease_generation: payload.leaseGeneration,
          slot_id: payload.slotId,
          outcome: payload.outcome,
          approval_kind: payload.approvalKind,
        });
        reportedCalls.push(payload);
        return { ok: true, applied: true };
      },
    };
    const chromePool = {
      getSlot: () => ({ slot_id: 'gemini-3', state: SLOT_STATES.READY, keepWarm: false, manualLoginActive: false }),
      isSlotAvailable: () => true,
      getExistingSlotCdp: async () => ({ cdpPort: 19999, wsEndpoint: 'ws://127.0.0.1:19999/mock', reused: true }),
      acquireReadonly: () => {},
      releaseReadonly: () => {},
    };

    const makeMockAdapter = (responseText) => ({
      async openPage() {
        return { page: { closed: false }, browser: null };
      },
      async closePage() {
        return true;
      },
      async inspectPage() {
        return {
          url: 'https://gemini.google.com/app/mock',
          title: 'Gemini',
          bodyText: '',
          hasComposer: true,
          completionReadiness: {
            isGenerating: false,
            hasActiveApproval: false,
            hasComposer: true,
            hasErrorBanner: false,
            hasPendingActivityIndicator: false,
            hasCanvas: false,
            canvasTextLen: 0,
            planPillDone: false,
            hasResponseToolbar: true,
            userQueryCount: 1,
            modelResponseCount: 1,
            lastResponseTextLen: responseText.length,
            lastResponseText: responseText,
            lastResponseHasCodeOrCanvas: false,
            lastResponseHasToolCard: false,
          },
        };
      },
      async inspectApprovalCards() {
        return [];
      },
    });

    const driver = new GeminiDriver({
      config: { autoApproveSandboxRunCommand: true, autoApproveSuperswarmMcpTool: true, autoApproveBlacklistMode: true },
      chromePool,
      pageAdapter: makeMockAdapter('Gemini 目前无法回答。请稍后重试。'),
    });
    const engine = new RunnerEngine({
      config: {
        runnerId: 'runner-v229-test',
        autoApproveSandboxRunCommand: true,
        autoApproveSuperswarmMcpTool: true,
        autoApproveBlacklistMode: true,
        maxAutoApprovalsPerTask: 16,
        minAvailRamMb: 128,
      },
      gateway,
      ledger,
      chromePool,
      driver,
      eventLogger,
    });
    engine.sessionGen = 10;
    engine.running = true;
    engine.evaluateAdmission = () => ({ admitNewDispatch: true, reason: ADMIT_REASONS.OK });

    const r1 = await engine.handleApprovalProbe(
      { task_id: 'task_v229_err', lease_generation: 1, slot_id: 'gemini-3' },
      { heartbeatSeq: 901 },
    );
    assert.equal(r1.probed, true);
    assert.equal(r1.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR);
    assert.equal(r1.approvalKind, null);
    assert.equal(r1.autoApprovalCount, 0, '平台报错绝不可自增 auto_approval_count');

    driver.pageAdapter = makeMockAdapter('抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。');
    const r2 = await engine.handleApprovalProbe(
      { task_id: 'task_v229_refusal', lease_generation: 1, slot_id: 'gemini-3' },
      { heartbeatSeq: 902 },
    );
    assert.equal(r2.probed, true);
    assert.equal(r2.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL);
    assert.equal(r2.approvalKind, null);
    assert.equal(r2.autoApprovalCount, 0, '安全拒答绝不可自增 auto_approval_count');

    assert.equal(reportedCalls.length, 2);
    assert.equal(reportedCalls[0].approvalRef, 'probe:901');
    assert.equal(reportedCalls[1].approvalRef, 'probe:902');

    // 强隐私断言：events.jsonl 必须标 warn 且严禁含任何页面回复原文
    const rawLog = fs.readFileSync(path.join(tmpDir, 'events.jsonl'), 'utf8');
    assert.ok(!rawLog.includes('目前无法回答'), '日志严禁泄露平台报错回复原文');
    assert.ok(!rawLog.includes('违反我的指南'), '日志严禁泄露安全拒答回复原文');
    const parsedEvents = rawLog.trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(parsedEvents.length, 2);
    assert.equal(parsedEvents[0].severity, 'warn');
    assert.equal(parsedEvents[0].details.outcome, APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR);
    assert.equal(parsedEvents[1].severity, 'warn');
    assert.equal(parsedEvents[1].details.outcome, APPROVAL_OUTCOMES.POLICY_REFUSAL);

    // 纵深脱敏：若任意错误或提示文本意外携带一次性 claim_token_hint，EventLogger 必须剥离口令值且保留说明字段名
    const fakeHexHintA = ['01234567', '89abcdef', '01234567', '89abcdef'].join('');
    const fakeHexHintB = ['deadbeef', 'cafebabe', '12345678', '90abcdef'].join('');
    assert.equal(
      sanitizeStringValue(`传入 task_id=task_1 和 claim_token_hint=${fakeHexHintA}。`),
      '传入 task_id=task_1 和 claim_token_hint=[REDACTED]。',
    );
    assert.equal(
      sanitizeStringValue('{"claim_token_hint":"AbCdEf0123456789_xyZ-9876543210"}'),
      '{"claim_token_hint":"[REDACTED]"}',
    );
    assert.equal(
      sanitizeStringValue('claim_token_hint=hint'),
      'claim_token_hint=hint',
    );
    const sanitizedNested = sanitizeEventPayload({
      error: `failed with claim_token_hint=${fakeHexHintB}.`,
    });
    assert.equal(sanitizedNested.error, 'failed with claim_token_hint=[REDACTED].');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('防窗口遮挡降频根修：Chrome 三防遮挡启动标志、离屏坐标原子归位正反例与 openPage 生命周期激活兜底', async () => {
  // 1. 启动参数必含三大防遮挡/防后台降频开关，且仍严禁 --headless
  const args = buildChromeLaunchArgs({
    profileDir: path.join(os.tmpdir(), 'ss-prof-occlusion-test'),
    cdpPort: 19231,
  });
  assert.ok(args.includes('--disable-backgrounding-occluded-windows'));
  assert.ok(args.includes('--disable-renderer-backgrounding'));
  assert.ok(args.includes('--disable-background-timer-throttling'));
  assert.equal(args.some((a) => a.includes('--headless')), false);

  // 2. 离屏窗口坐标纯函数与原子文件自愈正反例
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm-window-pos-'));
  try {
    const defDir = path.join(tmpDir, 'Default');
    fs.mkdirSync(defDir, { recursive: true });
    const prefPath = path.join(defDir, 'Preferences');

    // 复现 97.7% 离屏（x=-1250..30）：必须精准移回屏内并完整保留其他字段
    const offscreenPref = {
      intl: { selected_languages: 'zh-CN,zh' },
      browser: {
        window_placement: {
          left: -1250,
          top: 0,
          right: 30,
          bottom: 900,
          maximized: false,
          work_area_left: 0,
          work_area_top: 0,
          work_area_right: 2560,
          work_area_bottom: 1392,
        },
      },
    };
    fs.writeFileSync(prefPath, JSON.stringify(offscreenPref), 'utf8');
    const rOff = ensureProfileWindowOnScreen(tmpDir);
    assert.equal(rOff.repaired, true);
    assert.deepEqual(rOff.previousRect, { left: -1250, top: 0, right: 30, bottom: 900 });
    assert.ok(rOff.repairedRect.left >= 0 && rOff.repairedRect.right <= 2560);
    assert.ok(rOff.repairedRect.top >= 0 && rOff.repairedRect.bottom <= 1392);
    assert.ok(rOff.repairedRect.right - rOff.repairedRect.left >= 1024);
    const saved = JSON.parse(fs.readFileSync(prefPath, 'utf8'));
    assert.deepEqual(saved.intl, { selected_languages: 'zh-CN,zh' }, '绝不可损伤原有配置与语言键');
    assert.equal(fs.readdirSync(defDir).some((n) => n.includes('.tmp.')), false, '原子替换后不得残留临时文件');

    // 已在屏内再次调用：幂等不改盘
    const rAgain = ensureProfileWindowOnScreen(tmpDir);
    assert.equal(rAgain.repaired, false);
    assert.equal(rAgain.reason, 'on_screen');

    // 最大化窗口保持原样不动
    const maxPref = {
      browser: {
        window_placement: {
          left: -2000,
          top: 0,
          right: -1000,
          bottom: 800,
          maximized: true,
          work_area_left: 0,
          work_area_top: 0,
          work_area_right: 2560,
          work_area_bottom: 1392,
        },
      },
    };
    assert.equal(sanitizeOffscreenWindowPlacement(maxPref).changed, false);

    // 小屏工作区离屏归位不越界
    const smallWork = {
      browser: {
        window_placement: {
          left: -900,
          top: 0,
          right: 20,
          bottom: 900,
          maximized: false,
          work_area_left: 0,
          work_area_top: 0,
          work_area_right: 800,
          work_area_bottom: 600,
        },
      },
    };
    const rSmall = sanitizeOffscreenWindowPlacement(smallWork);
    assert.equal(rSmall.changed, true);
    assert.ok(rSmall.repairedRect.left >= 0 && rSmall.repairedRect.right <= 800);
    assert.ok(rSmall.repairedRect.top >= 0 && rSmall.repairedRect.bottom <= 600);

    // 损坏 JSON 与缺失文件静默容错不抛错
    fs.writeFileSync(prefPath, '{broken json', 'utf8');
    assert.equal(ensureProfileWindowOnScreen(tmpDir).repaired, false);
    assert.equal(ensureProfileWindowOnScreen(path.join(tmpDir, 'nonexistent')).repaired, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. openPage 自动激活 Page.setWebLifecycleState('active') 且不支持该命令时静默兜底不中断
  for (const rejectLifecycle of [false, true]) {
    const sentCmds = [];
    let detached = false;
    const fakePage = {
      goto: async () => {},
      waitForSelector: async () => {},
      waitForTimeout: async () => {},
      close: async () => {},
      isClosed: () => false,
    };
    const fakeBrowser = {
      contexts: () => [
        {
          newPage: async () => fakePage,
          newCDPSession: async () => ({
            send: async (method, params) => {
              sentCmds.push({ method, params });
              if (method === 'Target.getTargetInfo') {
                return { targetInfo: { targetId: 'tgt_occ_1' } };
              }
              if (method === 'Page.setWebLifecycleState' && rejectLifecycle) {
                throw new Error('Protocol error: Method not found');
              }
              return {};
            },
            detach: async () => {
              detached = true;
            },
          }),
        },
      ],
      close: async () => {},
    };
    const adapter = new PlaywrightPageAdapter(async () => ({
      chromium: { connectOverCDP: async () => fakeBrowser },
    }));
    const opened = await adapter.openPage({
      cdpPort: 19231,
      url: 'https://gemini.google.com/app',
      skipComposerWait: true,
    });
    assert.equal(opened.page.__superswarmTargetId, 'tgt_occ_1');
    assert.equal(detached, true, '无论生命周期激活是否成功，CDP session 必须正常 detach');
    assert.ok(
      sentCmds.some((c) => c.method === 'Page.setWebLifecycleState' && c.params?.state === 'active'),
      'openPage 必须调用 Page.setWebLifecycleState({ state: "active" })',
    );
  }
});

test('V2.2.10 clear_reason 白名单契约、isGenerating/加载圈拆家、L6278 日志保留与端到端上报闭环', async () => {
  // 1. assertApprovalReportContract：6 必填键 + 可选 clear_reason（仅 outcome="clear" 允许 "generating"）
  assert.doesNotThrow(() =>
    assertApprovalReportContract({
      session_gen: 12,
      task_id: 'task_v2210_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approval_kind: null,
    }),
  );
  assert.doesNotThrow(() =>
    assertApprovalReportContract({
      session_gen: 12,
      task_id: 'task_v2210_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approval_kind: null,
      clear_reason: APPROVAL_CLEAR_REASONS.GENERATING,
    }),
  );
  assert.doesNotThrow(() =>
    assertApprovalReportContract({
      session_gen: 12,
      task_id: 'task_v2210_1',
      lease_generation: 1,
      slot_id: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approval_kind: null,
      clear_reason: null,
    }),
  );

  for (const badReason of ['pending_activity', 'page_generating_stop_button', '', '   ', ' generating ', 'GENERATING', true, undefined, 123]) {
    assert.throws(
      () =>
        assertApprovalReportContract({
          session_gen: 12,
          task_id: 'task_v2210_bad',
          lease_generation: 1,
          slot_id: 'gemini-2',
          outcome: APPROVAL_OUTCOMES.CLEAR,
          approval_kind: null,
          clear_reason: badReason,
        }),
      /clear_reason 非法/,
      `非法 clear_reason 必须被拦截: ${String(badReason)}`,
    );
  }

  for (const [nonClearOutcome, kind] of [
    [APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE, null],
    [APPROVAL_OUTCOMES.PLATFORM_TRANSIENT_ERROR, null],
    [APPROVAL_OUTCOMES.POLICY_REFUSAL, null],
    [APPROVAL_OUTCOMES.AUTO_APPROVED, APPROVAL_KINDS.SANDBOX_RUN_COMMAND],
    [APPROVAL_OUTCOMES.WAITING_APPROVAL, APPROVAL_KINDS.OTHER_CONFIRMATION],
  ]) {
    assert.throws(
      () =>
        assertApprovalReportContract({
          session_gen: 12,
          task_id: 'task_v2210_nonclear',
          lease_generation: 1,
          slot_id: 'gemini-2',
          outcome: nonClearOutcome,
          approval_kind: kind,
          clear_reason: APPROVAL_CLEAR_REASONS.GENERATING,
        }),
      /严禁携带非空 clear_reason/,
      `outcome=${nonClearOutcome} 严禁携带 clear_reason`,
    );
  }

  // 2. classifyIdleWithoutComplete 严格拆分 isGenerating（可见 Stop 按钮）与 hasPendingActivityIndicator（骨架屏/加载圈）
  const baseSnap = (overrides = {}) => ({
    isGenerating: false,
    hasActiveApproval: false,
    hasComposer: true,
    hasErrorBanner: false,
    hasPendingActivityIndicator: false,
    hasCanvas: false,
    canvasTextLen: 0,
    planPillDone: false,
    hasResponseToolbar: false,
    userQueryCount: 1,
    modelResponseCount: 1,
    lastResponseTextLen: 0,
    lastResponseText: '',
    lastResponseHasCodeOrCanvas: false,
    lastResponseHasToolCard: false,
    ...overrides,
  });

  const decGen = classifyIdleWithoutComplete({
    firstSnap: baseSnap({ isGenerating: true, hasPendingActivityIndicator: true }),
    secondSnap: baseSnap({ isGenerating: true, hasPendingActivityIndicator: true }),
  });
  assert.equal(decGen.outcome, APPROVAL_OUTCOMES.CLEAR);
  assert.equal(decGen.reason, 'page_generating_stop_button');
  assert.equal(decGen.clearReason, APPROVAL_CLEAR_REASONS.GENERATING);

  const decPendingOnly = classifyIdleWithoutComplete({
    firstSnap: baseSnap({ isGenerating: false, hasPendingActivityIndicator: true }),
    secondSnap: baseSnap({ isGenerating: false, hasPendingActivityIndicator: true }),
  });
  assert.equal(decPendingOnly.outcome, APPROVAL_OUTCOMES.CLEAR);
  assert.equal(decPendingOnly.reason, 'page_pending_activity_indicator');
  assert.equal(decPendingOnly.clearReason, null, '骨架屏或加载圈绝不可携带 clear_reason=generating');

  const decApprovalPriority = classifyIdleWithoutComplete({
    firstSnap: baseSnap({ hasActiveApproval: true, isGenerating: true }),
    secondSnap: baseSnap({ hasActiveApproval: true, isGenerating: true }),
  });
  assert.equal(decApprovalPriority.outcome, APPROVAL_OUTCOMES.CLEAR);
  assert.equal(decApprovalPriority.reason, 'approval_or_error_banner_present');
  assert.equal(decApprovalPriority.clearReason, null, '活跃确认卡存在时严禁上报 generating');

  // 3. 端到端闭环：真实 GatewayClient + MockGatewayServer + GeminiDriver.probeTaskApproval + RunnerEngine.handleApprovalProbe
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superswarm_v2210_clear_reason_'));
  const gw = new MockGatewayServer({ earlyCloseVerified: true });
  try {
    await gw.start();
    const cfg = loadConfig({
      dataRoot: tmpRoot,
      allowHttpLocalhost: true,
      logicalIngressUrls: [gw.baseUrl],
      runnerToken: 'test-runner-token',
      slots: [{ slot_id: 'gemini-2', cdp_port: 19246, keep_warm: false }],
    });
    const eventLogger = new EventLogger({ filePath: cfg.paths.eventLogPath });
    const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
    ledger.load();
    const memoryGuard = {
      evaluateAdmission: () => ({
        admitNewDispatch: true,
        reason: ADMIT_REASONS.OK,
        availRamMb: 8192,
        totalRamMb: 24576,
        memLoadPct: 50,
        minAvailRamMb: 3584,
        memoryPressure: 'normal',
        activePages: 0,
        maxBrowserPages: 2,
        source: 'mock',
      }),
    };
    const jobLauncher = { getMode: () => 'mock', killAll: async () => {} };
    const chromePool = new ChromePool({ config: cfg, jobLauncher, eventLogger });
    chromePool.getExistingSlotCdp = async () => ({ slotId: 'gemini-2', cdpPort: 19246, wsEndpoint: 'ws://127.0.0.1:19246', reused: true });
    chromePool.ensureSlotBrowser = async () => ({ slotId: 'gemini-2', cdpPort: 19246, wsEndpoint: 'ws://127.0.0.1:19246', reused: true });

    let nextIdleDecision = null;
    const pageAdapter = {
      async openPage() {
        return { page: { url: () => 'https://gemini.google.com/app/thread_v2210', isClosed: () => false }, browser: null };
      },
      async inspectPage() {
        return { url: 'https://gemini.google.com/app/thread_v2210', title: 'Gemini', bodyText: 'ok' };
      },
      async inspectApprovalCards() {
        return [];
      },
      async inspectCompletionReadiness() {
        return nextIdleDecision;
      },
      async closePage() {},
    };

    const driver = new GeminiDriver({ config: cfg, chromePool, eventLogger, pageAdapter });
    const gateway = new GatewayClient({ config: cfg });
    const engine = new RunnerEngine({
      config: cfg,
      gateway,
      ledger,
      memoryGuard,
      jobLauncher,
      chromePool,
      driver,
      eventLogger,
    });
    await engine.registerAndReconcile();

    ledger.recordIntent({
      taskId: 'task_v2210_e2e',
      slotId: 'gemini-2',
      leaseGeneration: 1,
      messageSeq: 0,
      opId: 'op_v2210_1',
      actionKind: ACTION_KINDS.NEW_CHAT,
    });
    ledger.setChatUrl('task_v2210_e2e', 'https://gemini.google.com/app/thread_v2210');

    // Case A：真实可见 Stop 按钮 -> 上报 7 键（带 clear_reason="generating"），日志保留 page_generating_stop_button
    nextIdleDecision = decGen;
    const rGen = await engine.handleApprovalProbe(
      { task_id: 'task_v2210_e2e', lease_generation: 1, slot_id: 'gemini-2' },
      { heartbeatSeq: 201 },
    );
    assert.equal(rGen.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(rGen.clearReason, APPROVAL_CLEAR_REASONS.GENERATING);
    assert.equal(rGen.reason, 'page_generating_stop_button');
    const bodyGen = gw.approvalReports.at(-1).body;
    assert.equal(bodyGen.clear_reason, APPROVAL_CLEAR_REASONS.GENERATING);
    assert.equal(Object.keys(bodyGen).length, 7);

    // Case B：仅骨架屏加载圈 -> 严格省略 clear_reason（6 键），日志如实保留 page_pending_activity_indicator（不被 no_active_approval_cards 覆盖）
    nextIdleDecision = decPendingOnly;
    const rPending = await engine.handleApprovalProbe(
      { task_id: 'task_v2210_e2e', lease_generation: 1, slot_id: 'gemini-2' },
      { heartbeatSeq: 202 },
    );
    assert.equal(rPending.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(rPending.clearReason, null);
    assert.equal(rPending.reason, 'page_pending_activity_indicator');
    const bodyPending = gw.approvalReports.at(-1).body;
    assert.equal('clear_reason' in bodyPending, false, '非 generating 时出站请求必须省略 clear_reason 键');
    assert.equal(Object.keys(bodyPending).length, 6);

    // Case C：静态假空闲证据不足 -> 省略 clear_reason（6 键），日志保留 insufficient_completion_evidence
    nextIdleDecision = classifyIdleWithoutComplete({ firstSnap: baseSnap(), secondSnap: baseSnap() });
    const rInsuff = await engine.handleApprovalProbe(
      { task_id: 'task_v2210_e2e', lease_generation: 1, slot_id: 'gemini-2' },
      { heartbeatSeq: 203 },
    );
    assert.equal(rInsuff.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(rInsuff.clearReason, null);
    assert.equal(rInsuff.reason, 'insufficient_completion_evidence');
    assert.equal('clear_reason' in gw.approvalReports.at(-1).body, false);

    // Case D：GatewayClient.reportApproval 对非法/带空白/非clear 传 clearReason 本地直拒且 0 发包
    const reqCountBefore = gw.requests.length;
    for (const badCall of [
      { outcome: APPROVAL_OUTCOMES.CLEAR, approvalKind: null, clearReason: 'pending_activity' },
      { outcome: APPROVAL_OUTCOMES.CLEAR, approvalKind: null, clearReason: ' generating ' },
      { outcome: APPROVAL_OUTCOMES.CLEAR, approvalKind: null, clearReason: 'GENERATING' },
      { outcome: APPROVAL_OUTCOMES.CLEAR, approvalKind: null, clearReason: '   ' },
      { outcome: APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE, approvalKind: null, clearReason: APPROVAL_CLEAR_REASONS.GENERATING },
    ]) {
      await assert.rejects(
        () => gateway.reportApproval({
          sessionGen: engine.sessionGen,
          taskId: 'task_v2210_e2e',
          leaseGeneration: 1,
          slotId: 'gemini-2',
          ...badCall,
          approvalRef: 'probe:204',
        }),
        /clear_reason/,
      );
    }
    assert.equal(gw.requests.length, reqCountBefore, '非法 clear_reason 必须在出站前拦截且不得发包');

    // Case E：直连 MockGatewayServer 校验服务端对非法 clear_reason 返回 HTTP 400
    const rawBadResp = await fetch(`${gw.baseUrl}/runner/v1/approval_report`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Runner-Id': cfg.runnerId,
        'Authorization': `Bearer ${cfg.runnerToken}`,
        'X-Approval-Ref': 'probe:205',
      },
      body: JSON.stringify({
        session_gen: engine.sessionGen,
        task_id: 'task_v2210_e2e',
        lease_generation: 1,
        slot_id: 'gemini-2',
        outcome: 'finished_without_complete',
        approval_kind: null,
        clear_reason: 'generating',
      }),
    });
    assert.equal(rawBadResp.status, 400, 'MockGatewayServer 必须对非 clear 携带 generating 返回 HTTP 400');

    // Case F：approval_report_not_applied 与 approval_report_failed 审计事件正确记录 clear_reason，且 snapshot.completionReadiness 兼容分支保留 reason/clearReason
    gw.nextApprovalReportNotAppliedOnce = true;
    nextIdleDecision = decGen;
    const rNotApplied = await engine.handleApprovalProbe(
      { task_id: 'task_v2210_e2e', lease_generation: 1, slot_id: 'gemini-2' },
      { heartbeatSeq: 206 },
    );
    assert.equal(rNotApplied.applied, false);

    gw.failNextRequestCount = 1;
    const rFailed = await engine.handleApprovalProbe(
      { task_id: 'task_v2210_e2e', lease_generation: 1, slot_id: 'gemini-2' },
      { heartbeatSeq: 207 },
    );
    assert.equal(rFailed.reported, false);

    // 兼容分支：无 inspectCompletionReadiness 方法时走 snapshot.completionReadiness，且异常 clearReason 被安全收敛不破坏 clear 上报
    const fallbackDriver = new GeminiDriver({
      config: cfg,
      chromePool,
      eventLogger,
      pageAdapter: {
        async openPage() {
          return { page: { url: () => 'https://gemini.google.com/app/thread_v2210', isClosed: () => false }, browser: null };
        },
        async inspectPage() {
          return {
            url: 'https://gemini.google.com/app/thread_v2210',
            title: 'Gemini',
            bodyText: 'ok',
            completionReadiness: baseSnap({ isGenerating: true }),
          };
        },
        async inspectApprovalCards() {
          return [];
        },
        async closePage() {},
      },
    });
    const fbRes = await fallbackDriver.probeTaskApproval({
      slotId: 'gemini-2',
      taskId: 'task_v2210_e2e',
      chatUrl: 'https://gemini.google.com/app/thread_v2210',
    });
    assert.equal(fbRes.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(fbRes.reason, 'page_generating_stop_button');
    assert.equal(fbRes.clearReason, APPROVAL_CLEAR_REASONS.GENERATING);

    const safeBadReport = await engine.reportApprovalSafe({
      taskId: 'task_v2210_e2e',
      leaseGeneration: 1,
      slotId: 'gemini-2',
      outcome: APPROVAL_OUTCOMES.CLEAR,
      approvalKind: null,
      clearReason: 'unexpected_custom_reason',
      approvalRef: 'probe:208',
    });
    assert.equal(safeBadReport.reported, true, 'reportApprovalSafe 应将异常 clearReason 收敛为 null 而非丢弃整条合法 clear 上报');
    assert.equal('clear_reason' in gw.approvalReports.at(-1).body, false);

    const events = fs.readFileSync(cfg.paths.eventLogPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const probeEvts = events.filter((e) => e.event_type === 'approval_probe_completed' && e.details?.task_id === 'task_v2210_e2e');
    assert.equal(probeEvts.length, 5);
    assert.equal(probeEvts[0].details.reason, 'page_generating_stop_button');
    assert.equal(probeEvts[0].details.clear_reason, 'generating');
    assert.equal(probeEvts[1].details.reason, 'page_pending_activity_indicator');
    assert.equal(probeEvts[1].details.clear_reason, null);
    assert.equal(probeEvts[2].details.reason, 'insufficient_completion_evidence');
    assert.equal(probeEvts[2].details.clear_reason, null);
    const notAppliedEvt = events.find((e) => e.event_type === 'approval_report_not_applied' && e.details?.approval_ref === 'probe:206');
    assert.equal(notAppliedEvt?.details?.clear_reason, 'generating');
    const failedEvt = events.find((e) => e.event_type === 'approval_report_failed' && e.details?.approval_ref === 'probe:207');
    assert.equal(failedEvt?.details?.clear_reason, 'generating');
    assert.equal(gw.privacyViolations.length, 0);
    gateway.destroy();
  } finally {
    await gw.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('V2.2.10 真函数体隔离 vm 回归：immersive-entry-chip 末轮限定、ProseMirror/Monaco 隔离与最多补 1 拍第 3 拍防懒水合', async () => {
  const createEl = (tag, attrs = {}, text = '', children = [], opts = {}) => {
    const attrMap = new Map(Object.entries(attrs));
    const clsSet = new Set(String(attrs.class || '').split(/\s+/).filter(Boolean));
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      parentElement: null,
      children: [],
      firstChild: null,
      nextSibling: null,
      nextElementSibling: null,
      _style: { display: 'block', visibility: 'visible', opacity: '1', ...(opts.style || {}) },
      _rect: opts.rect || { width: 120, height: 28 },
      _clsSet: clsSet,
      classList: { contains: (c) => clsSet.has(c) },
      hasAttribute: (k) => attrMap.has(k),
      getAttribute: (k) => (attrMap.has(k) ? String(attrMap.get(k)) : null),
      getBoundingClientRect: () => el._rect,
      matches(sel) {
        const matchSimple = (node, simple) => {
          let rest = String(simple || '').trim();
          if (!rest || rest === '*') return true;
          const notArgs = [];
          rest = rest.replace(/:not\(([^()]+)\)/g, (_, inner) => {
            notArgs.push(inner.trim());
            return '';
          });
          const splitByTopSpace = (str) => {
            const parts = [];
            let buf = '';
            let bracketDepth = 0;
            let quote = null;
            for (let idx = 0; idx < str.length; idx += 1) {
              const ch = str[idx];
              if (quote) {
                buf += ch;
                if (ch === quote) quote = null;
                continue;
              }
              if (ch === '"' || ch === "'") {
                quote = ch;
                buf += ch;
                continue;
              }
              if (ch === '[') bracketDepth += 1;
              else if (ch === ']' && bracketDepth > 0) bracketDepth -= 1;
              if (bracketDepth === 0 && /\s/.test(ch)) {
                if (buf) {
                  parts.push(buf);
                  buf = '';
                }
              } else {
                buf += ch;
              }
            }
            if (buf) parts.push(buf);
            return parts;
          };
          const descParts = splitByTopSpace(rest.trim());
          if (descParts.length > 1) {
            const tail = descParts[descParts.length - 1];
            const anc = descParts.slice(0, -1).join(' ');
            if (!matchSimple(node, tail)) return false;
            let p = node.parentElement;
            let foundAnc = false;
            while (p) {
              if (matchSimple(p, anc)) { foundAnc = true; break; }
              p = p.parentElement;
            }
            if (!foundAnc) return false;
          } else if (descParts.length === 1) {
            let core = descParts[0];
            const tagM = core.match(/^([a-z0-9-]+)/i);
            if (tagM) {
              if (node.tagName.toLowerCase() !== tagM[1].toLowerCase()) return false;
              core = core.slice(tagM[0].length);
            }
            const clsRe = /\.([a-z0-9_-]+)/gi;
            let cm;
            while ((cm = clsRe.exec(core)) !== null) {
              if (!node._clsSet.has(cm[1])) return false;
            }
            const attrRe = /\[([a-z0-9_-]+)(?:(\*?=)"([^"]*)"(?:\s+i)?)?\]/gi;
            let am;
            while ((am = attrRe.exec(core)) !== null) {
              const [, k, op, val] = am;
              const got = node.getAttribute(k);
              if (got === null) return false;
              const ci = /\s+i\]$/i.test(am[0]);
              const gCmp = ci ? got.toLowerCase() : got;
              const vCmp = ci ? val.toLowerCase() : val;
              if (op === '=' && gCmp !== vCmp) return false;
              if (op === '*=' && !gCmp.includes(vCmp)) return false;
            }
          }
          for (const na of notArgs) {
            if (na.endsWith(' *')) {
              const ancSel = na.slice(0, -2).trim();
              let p = node.parentElement;
              while (p) {
                if (matchSimple(p, ancSel)) return false;
                p = p.parentElement;
              }
            } else if (matchSimple(node, na)) {
              return false;
            }
          }
          return true;
        };
        return String(sel)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .some((part) => {
            if (part.startsWith(':scope > ')) return false;
            return matchSimple(el, part);
          });
      },
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === el) return true;
          cur = cur.parentElement;
        }
        return false;
      },
      closest(sel) {
        let cur = el;
        while (cur) {
          if (cur.matches(sel)) return cur;
          cur = cur.parentElement;
        }
        return null;
      },
      _relink() {
        const allNodes = el._nodes || el.children;
        el.firstChild = allNodes[0] || null;
        for (let i = 0; i < allNodes.length; i += 1) {
          allNodes[i].nextSibling = allNodes[i + 1] || null;
        }
        const elemOnly = allNodes.filter((n) => n.nodeType === 1);
        el.children = elemOnly;
        for (let i = 0; i < elemOnly.length; i += 1) {
          elemOnly[i].nextElementSibling = elemOnly[i + 1] || null;
        }
      },
      querySelectorAll(sel) {
        const parts = String(sel).split(',').map((s) => s.trim()).filter(Boolean);
        const out = [];
        const matchPart = (cand, part) => {
          if (part.startsWith(':scope > ')) {
            const chain = part.slice(':scope > '.length).split('>').map((s) => s.trim());
            if (chain.length === 1) return cand.parentElement === el && cand.matches(chain[0]);
            if (chain.length === 2) {
              return cand.parentElement && cand.parentElement.parentElement === el && cand.parentElement.matches(chain[0]) && cand.matches(chain[1]);
            }
            return false;
          }
          return cand.matches(part);
        };
        const walk = (node) => {
          for (const ch of node.children) {
            if (parts.some((p) => matchPart(ch, p))) out.push(ch);
            walk(ch);
          }
        };
        walk(el);
        return out;
      },
      querySelector(sel) {
        return el.querySelectorAll(sel)[0] || null;
      },
      get textContent() {
        if (el._nodes && el._nodes.length > 0) {
          return el._nodes.map((n) => (n.nodeType === 3 ? n.nodeValue : n.textContent)).join('');
        }
        return el._rawText || '';
      },
      get innerText() {
        const isNodeHidden = (n) => {
          if (!n || n.nodeType !== 1) return false;
          if (n.hasAttribute('hidden') || n.getAttribute('aria-hidden') === 'true') return true;
          const st = n._style || {};
          return st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity ?? 1) === 0;
        };
        const collectVis = (n) => {
          if (!n) return '';
          if (n.nodeType === 3) return n.nodeValue || '';
          if (n.nodeType !== 1 || isNodeHidden(n)) return '';
          if (n._nodes && n._nodes.length > 0) return n._nodes.map(collectVis).join('');
          return n._rawText || '';
        };
        return collectVis(el);
      },
    };
    const nodes = [];
    if (text) nodes.push({ nodeType: 3, nodeValue: text, parentElement: el, nextSibling: null });
    for (const ch of children) {
      if (typeof ch === 'string') {
        nodes.push({ nodeType: 3, nodeValue: ch, parentElement: el, nextSibling: null });
      } else if (ch) {
        ch.parentElement = el;
        nodes.push(ch);
      }
    }
    el._nodes = nodes;
    el._relink();
    return el;
  };

  const makeDynamicPage = (bodyProvider) => {
    let waitCount = 0;
    const evalErrors = [];
    let callIdx = 0;
    const page = {
      _evalErrors: evalErrors,
      _getWaitCount: () => waitCount,
      async waitForTimeout() {
        waitCount += 1;
      },
      async evaluate(fn, arg) {
        const rootBody = typeof bodyProvider === 'function' ? bodyProvider(callIdx) : bodyProvider;
        callIdx += 1;
        const doc = {
          title: 'Gemini',
          body: rootBody,
          querySelectorAll: (sel) => rootBody.querySelectorAll(sel),
          querySelector: (sel) => rootBody.querySelector(sel),
        };
        const win = {
          getComputedStyle: (node) => node._style || { display: 'block', visibility: 'visible', opacity: '1' },
        };
        try {
          return vm.runInNewContext(`(${fn.toString()})(__arg)`, {
            window: win,
            document: doc,
            __arg: arg,
            RegExp,
            Set,
            Array,
            String,
            Number,
            Boolean,
            Object,
          });
        } catch (err) {
          evalErrors.push(err);
          throw err;
        }
      },
    };
    return page;
  };

  const adapter = new PlaywrightPageAdapter();
  let genProvider = () => false;
  adapter._probeGeneratingOnce = async () => ({ isGenerating: Boolean(genProvider()) });
  adapter.inspectApprovalCards = async () => [];

  // 场景 1：真实还原 task_80aafd6e（内嵌 immersive-entry-chip 的 ProseMirror 在 1st->2nd 懒水合完毕、2nd->3rd 静止）
  // 且验证 walkVisible 彻底隔离 ProseMirror/Monaco 正文不污染 lastResponseText
  {
    genProvider = () => false;
    const buildBody = (pmText) => {
      const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
      const uq = createEl('section', { 'data-test-id': 'user-query' }, '开始计算');
      const pmDiv = createEl('div', { class: 'ProseMirror' }, pmText);
      const chip = createEl('immersive-entry-chip', {}, '', [pmDiv]);
      const monaco = createEl('div', { class: 'monaco-editor' }, 'def verify_all(): return 63875');
      const prose = createEl('p', {}, '已完成全部研究报告与验证脚本，请直接交卷。');
      const toolbar = createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]);
      const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [chip, monaco, prose, toolbar]);
      return createEl('body', {}, '', [uq, resp, composer]);
    };
    const lazyTexts = ['报告标题占位', '报告标题占位 ' + '正式研究章节正文'.repeat(150), '报告标题占位 ' + '正式研究章节正文'.repeat(150)];
    const page = makeDynamicPage((i) => buildBody(lazyTexts[Math.min(i, lazyTexts.length - 1)]));

    const snap0 = await adapter._probeCompletionSnapshotOnce(makeDynamicPage(() => buildBody(lazyTexts[1])));
    assert.equal(snap0.hasCanvas, true, '末轮可见非空 immersive-entry-chip 必须计入 hasCanvas=true');
    assert.ok(snap0.canvasTextLen > 1000);
    assert.ok(!snap0.lastResponseText.includes('正式研究章节正文'), 'walkVisible 必须隔离 immersive-entry-chip / ProseMirror 正文');
    assert.ok(!snap0.lastResponseText.includes('verify_all'), 'walkVisible 必须隔离 monaco-editor 正文');
    assert.ok(snap0.lastResponseText.includes('已完成全部研究报告与验证脚本'));

    const dec = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(page._evalErrors.length, 0);
    assert.equal(page._getWaitCount(), 2, '1st->2nd 懒水合跳变后必须补采最多 1 次第 3 拍');
    assert.equal(dec.outcome, APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE);
    assert.equal(dec.reason, 'page_idle_canvas_without_complete');
  }

  // 场景 2（反例）：真流式持续增长（无 Stop 按钮，1st < 2nd < 3rd）-> 严守最多补 1 拍且仍退回 clear 零误报
  {
    genProvider = () => false;
    const streamLens = [100, 300, 600, 900];
    const page = makeDynamicPage((i) => {
      const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
      const uq = createEl('section', { 'data-test-id': 'user-query' }, '继续生成');
      const prose = createEl('p', {}, '正'.repeat(streamLens[Math.min(i, streamLens.length - 1)]));
      const toolbar = createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]);
      const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [prose, toolbar]);
      return createEl('body', {}, '', [uq, resp, composer]);
    });
    const dec = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(page._evalErrors.length, 0);
    assert.equal(page._getWaitCount(), 2, '真流式增长最多只能补 1 拍第 3 拍，绝不循环');
    assert.equal(dec.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(dec.reason, 'response_or_canvas_not_stable');
    assert.equal(dec.clearReason, null);
  }

  // 场景 3（必红反例）：多轮续聊防击穿 task_e566d946 假空闲铁律护栏（Turn 1 有旧 immersive-entry-chip，Turn 2 后台跑工具呈假空闲）
  {
    genProvider = () => false;
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq1 = createEl('section', { 'data-test-id': 'user-query' }, '第 1 轮任务');
    const resp1 = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('immersive-entry-chip', {}, '第一轮已交付的历史 Canvas 文档全文内容'.repeat(20)),
    ]);
    const uq2 = createEl('section', { 'data-test-id': 'user-query' }, '第 2 轮续聊');
    const resp2 = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { 'data-test-id': 'tool-call-card' }, 'build Superswarm Mcp'),
    ]);
    const page = makeDynamicPage(() => createEl('body', {}, '', [uq1, resp1, uq2, resp2, composer]));
    const snap = await adapter._probeCompletionSnapshotOnce(page);
    assert.equal(snap.hasCanvas, false, '第 1 轮历史 immersive-entry-chip 绝不可跨轮污染第 2 轮 hasCanvas');
    assert.equal(snap.canvasTextLen, 0);
    const dec = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(dec.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(dec.reason, 'insufficient_completion_evidence');
    assert.equal(dec.clearReason, null);
  }

  // 场景 4（反例）：第 2 拍突然亮起可见 Stop 按钮 -> 绝不补第 3 拍，立即报 page_generating_stop_button + clearReason="generating"
  {
    let step = 0;
    genProvider = () => {
      const cur = step;
      step += 1;
      return cur >= 1;
    };
    const page = makeDynamicPage((i) => {
      const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
      const uq = createEl('section', { 'data-test-id': 'user-query' }, '算题');
      const prose = createEl('p', {}, '甲'.repeat(i === 0 ? 120 : 240));
      const toolbar = createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]);
      const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [prose, toolbar]);
      return createEl('body', {}, '', [uq, resp, composer]);
    });
    const dec = await adapter.inspectCompletionReadiness(page, { idleVerifyWaitMs: 200 });
    assert.equal(page._getWaitCount(), 1, '第 2 拍已进入生成态必须立即返回，绝不白等第 3 拍');
    assert.equal(dec.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(dec.reason, 'page_generating_stop_button');
    assert.equal(dec.clearReason, APPROVAL_CLEAR_REASONS.GENERATING);
  }

  // 场景 5（边界）：末轮仅有空壳 0 字 immersive-entry-chip 不误算 hasCanvas；带非空纯 Canvas（0 字正文）稳定后正常报 finished_without_complete
  {
    genProvider = () => false;
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '写文档');
    const emptyChipResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('immersive-entry-chip', {}, '   '),
    ]);
    const emptySnap = await adapter._probeCompletionSnapshotOnce(
      makeDynamicPage(() => createEl('body', {}, '', [uq, emptyChipResp, composer])),
    );
    assert.equal(emptySnap.hasCanvas, false, '0 字空壳 immersive-entry-chip 绝不可误判 hasCanvas=true');

    const nonEmptyChipResp = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('immersive-entry-chip', {}, 'R26 完整研究报告 Canvas 内容'),
    ]);
    const pureCanvasPage = makeDynamicPage(() => createEl('body', {}, '', [uq, nonEmptyChipResp, composer]));
    const pureCanvasDec = await adapter.inspectCompletionReadiness(pureCanvasPage, { idleVerifyWaitMs: 200 });
    assert.equal(pureCanvasDec.outcome, APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE);
    assert.equal(pureCanvasDec.reason, 'page_idle_canvas_without_complete');
  }

  // 场景 6（双审 P0-1 必红回归）：Turn 1 含 canvas-card / 未关右侧 immersive-panel -> Turn 2 假空闲绝不误催；0 字空壳 immersive-panel 不误置 hasCanvas
  {
    genProvider = () => false;
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq1 = createEl('section', { 'data-test-id': 'user-query' }, '第 1 轮');
    const resp1Card = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { 'data-test-id': 'canvas-card' }, '历史轮 Canvas 报告内容'.repeat(20)),
    ]);
    const uq2 = createEl('section', { 'data-test-id': 'user-query' }, '第 2 轮');
    const resp2FakeIdle = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { 'data-test-id': 'tool-call-card' }, 'build Superswarm Mcp workspace_write_chunk executing long step '.repeat(3)),
    ]);
    const page1A1 = makeDynamicPage(() => createEl('body', {}, '', [uq1, resp1Card, uq2, resp2FakeIdle, composer]));
    const snap1A1 = await adapter._probeCompletionSnapshotOnce(page1A1);
    assert.equal(snap1A1.hasCanvas, false, 'Turn 1 历史 canvas-card 绝不可跨轮污染 Turn 2 hasCanvas');
    assert.equal(snap1A1.lastResponseTextLen, 0, 'walkVisible 必须跳过 toolCardSelector 防止超 80 字工具卡文字击穿假空闲护栏');
    const dec1A1 = await adapter.inspectCompletionReadiness(page1A1, { idleVerifyWaitMs: 200 });
    assert.equal(dec1A1.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(dec1A1.reason, 'insufficient_completion_evidence');

    // 未关闭的顶层右侧 immersive-panel 在多轮续聊且末轮无 Canvas 时绝不误催 Turn 2
    const staleSidePanel = createEl('immersive-panel', {}, '第一轮右侧打开未关闭的文档面板内容'.repeat(20));
    const page1A2 = makeDynamicPage(() => createEl('body', {}, '', [uq1, createEl('section', { 'data-test-id': 'model-response' }, '第一轮完成'), uq2, resp2FakeIdle, staleSidePanel, composer]));
    const snap1A2 = await adapter._probeCompletionSnapshotOnce(page1A2);
    assert.equal(snap1A2.hasCanvas, false, '多轮下历史残留顶层侧板不得污染无 Canvas 的末轮假空闲');

    // 0 字空壳 immersive-panel / display:none 隐藏模板 / 纯图标 chip 绝不误置 hasCanvas=true
    const ghostPanel = createEl('immersive-panel', {}, '   ');
    const hiddenTplChip = createEl('immersive-entry-chip', {}, '', [
      createEl('div', {}, 'hidden-template-placeholder', [], { style: { display: 'none' } }),
      createEl('mat-icon', {}, 'open_in_new'),
    ]);
    const ghostResp = createEl('section', { 'data-test-id': 'model-response' }, '', [hiddenTplChip]);
    const snapGhost = await adapter._probeCompletionSnapshotOnce(
      makeDynamicPage(() => createEl('body', {}, '', [uq1, ghostResp, ghostPanel, composer])),
    );
    assert.equal(snapGhost.hasCanvas, false, '0 字空壳面板、display:none 隐藏模板与纯图标 chip 绝不可误置 hasCanvas=true');
    assert.equal(snapGhost.canvasTextLen, 0);
  }

  // 场景 7（双审 P0-2 + P1-2 必红回归）：真实 DOM 下 tool-call-card + 26 字拒答守住状态机反转保险丝；独立 .ProseMirror/.monaco-editor 与 codeOrCanvasSelector 对齐
  {
    genProvider = () => false;
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '继续');
    const toolbar = createEl('div', { role: 'toolbar' }, '', [createEl('button', { 'aria-label': '复制' }, 'content_copy')]);
    const respToolRefusal = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { 'data-test-id': 'tool-call-card' }, 'Superswarm Mcp'),
      createEl('p', {}, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。'),
      toolbar,
    ]);
    const page3e = makeDynamicPage(() => createEl('body', {}, '', [uq, respToolRefusal, composer]));
    const snap3e = await adapter._probeCompletionSnapshotOnce(page3e);
    assert.equal(snap3e.lastResponseHasToolCard, true);
    assert.equal(snap3e.lastResponseText, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。', 'walkVisible 跳过 tool-call-card 后净正文必精确保留短句');
    const dec3e = await adapter.inspectCompletionReadiness(page3e, { idleVerifyWaitMs: 200 });
    assert.equal(dec3e.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(dec3e.reason, 'error_or_refusal_guarded_by_tool_or_code', 'DOM 实测必须命中保险丝绝不反转为 finished_without_complete');

    // 独立 .ProseMirror（未包在 immersive-entry-chip）+ 26 字拒答：被 codeOrCanvasSelector 保护，绝不误判 policy_refusal 终结任务
    const respStandalonePm = createEl('section', { 'data-test-id': 'model-response' }, '', [
      createEl('div', { class: 'ProseMirror' }, '独立 ProseMirror 长报告内容'.repeat(30)),
      createEl('p', {}, '抱歉，我似乎无法处理这个请求，因为它可能违反我的指南。'),
      toolbar,
    ]);
    const snapPm = await adapter._probeCompletionSnapshotOnce(
      makeDynamicPage(() => createEl('body', {}, '', [uq, respStandalonePm, composer])),
    );
    assert.equal(snapPm.lastResponseHasCodeOrCanvas, true);
    assert.equal(snapPm.hasCanvas, true);
    assert.ok(!snapPm.lastResponseText.includes('独立 ProseMirror'), '独立 .ProseMirror 正文必须被 walkVisible 跳过');
    const decPm = await adapter.inspectCompletionReadiness(
      makeDynamicPage(() => createEl('body', {}, '', [uq, respStandalonePm, composer])),
      { idleVerifyWaitMs: 200 },
    );
    assert.equal(decPm.outcome, APPROVAL_OUTCOMES.CLEAR);
    assert.equal(decPm.reason, 'error_or_refusal_guarded_by_tool_or_code');
  }

  // 场景 8（双审 P1-1 + P1-3 必红回归）：1st 空壳 0 字 chip -> 2nd 水合 -> 3rd 稳态命中 finished_without_complete；嵌套 Canvas 单趟去重不双计
  {
    genProvider = () => false;
    const buildLazyChipBody = (chipTxt) => {
      const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
      const uq = createEl('section', { 'data-test-id': 'user-query' }, '生成报告');
      const chip = createEl('immersive-entry-chip', {}, chipTxt);
      const resp = createEl('section', { 'data-test-id': 'model-response' }, '', [chip]);
      return createEl('body', {}, '', [uq, resp, composer]);
    };
    const phases = ['', '正式报告全文'.repeat(100), '正式报告全文'.repeat(100)];
    const pageLazy = makeDynamicPage((i) => buildLazyChipBody(phases[Math.min(i, phases.length - 1)]));
    const decLazy = await adapter.inspectCompletionReadiness(pageLazy, { idleVerifyWaitMs: 200 });
    assert.equal(pageLazy._getWaitCount(), 2, '1st 空壳 chip 不应被第 1 拍误快退，应走完 2nd 水合与 3rd 稳态确认');
    assert.equal(decLazy.outcome, APPROVAL_OUTCOMES.FINISHED_WITHOUT_COMPLETE);
    assert.equal(decLazy.reason, 'page_idle_canvas_without_complete');

    // 嵌套去重：immersive-entry-chip 包裹 code-immersive-panel 且自身带 data-test-id="canvas-card" 仅计一次长度
    const composer = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
    const uq = createEl('section', { 'data-test-id': 'user-query' }, '嵌套');
    const nestedChip = createEl('immersive-entry-chip', { 'data-test-id': 'canvas-card' }, 'Title', [
      createEl('code-immersive-panel', {}, 'A'.repeat(100)),
    ]);
    const snapDedup = await adapter._probeCompletionSnapshotOnce(
      makeDynamicPage(() => createEl('body', {}, '', [uq, createEl('section', { 'data-test-id': 'model-response' }, '', [nestedChip]), composer])),
    );
    assert.equal(snapDedup.hasCanvas, true);
    assert.equal(snapDedup.canvasTextLen, 106, '嵌套 Canvas 与同节点双命中必须单趟去重（Title + 空格 + 100A = 106），严禁双倍累加');

    // 第 2 拍无底栏且无 Canvas 的纯短文波动不触发第 3 拍；报错横幅出现时不触发第 3 拍
    const pageNoToolbar = makeDynamicPage((i) => {
      const comp = createEl('div', { 'data-test-id': 'prompt-input', contenteditable: 'true' });
      const u = createEl('section', { 'data-test-id': 'user-query' }, '问');
      const r = createEl('section', { 'data-test-id': 'model-response' }, '', [
        createEl('p', {}, '甲'.repeat(i === 0 ? 100 : 120)),
      ]);
      return createEl('body', {}, '', [u, r, comp]);
    });
    const decNoTb = await adapter.inspectCompletionReadiness(pageNoToolbar, { idleVerifyWaitMs: 200 });
    assert.equal(pageNoToolbar._getWaitCount(), 1, '无底栏且无 Canvas 波动时绝不补第 3 拍');
    assert.equal(decNoTb.outcome, APPROVAL_OUTCOMES.CLEAR);

    // 验证 createEl.matches 不再撕裂带空格 i 标志的 :not([aria-label*="canvas" i])
    const canvasBox = createEl('div', { contenteditable: 'true', 'aria-label': 'Canvas 编辑器' });
    assert.equal(canvasBox.matches('div[contenteditable="true"]:not([aria-label*="canvas" i])'), false, '模拟器 matches 必须正确识别带空格 i 标志的 :not 属性排除');
  }
});












test('V2.2.16 大附件雪崩根修：全机下载并发节流、可重试拒发保留缓存零重下、TTL清理与同代释页幂等消噪', async () => {
  // 1) AttachmentDownloadLimiter 分类、大附件串行、小附件快车道、抗饥饿与 Abort 退队零泄露
  assert.equal(classifyAttachmentDownloadSizeClass({ total_bytes: 1024 }, 512 * 1024), 'small');
  assert.equal(classifyAttachmentDownloadSizeClass({ size_bytes: 512 * 1024 }, 512 * 1024), 'small');
  assert.equal(classifyAttachmentDownloadSizeClass({ size: 512 * 1024 + 1 }, 512 * 1024), 'large');
  assert.equal(classifyAttachmentDownloadSizeClass({ file_id: 'no_size' }, 512 * 1024), 'large');
  assert.equal(classifyAttachmentDownloadSizeClass({ size_bytes: -1 }, 512 * 1024), 'large');
  assert.equal(classifyAttachmentDownloadSizeClass({ size_bytes: 12.5 }, 512 * 1024), 'large');

  {
    const limiter = new AttachmentDownloadLimiter({ maxTotalConcurrency: 2, maxLargeConcurrency: 1 });
    const events = [];
    const relSmall1 = await limiter.acquire('small');
    const relSmall2 = await limiter.acquire('small');
    assert.deepEqual(limiter.getStats(), {
      totalInFlight: 2,
      largeInFlight: 0,
      queued: 0,
      maxTotalConcurrency: 2,
      maxLargeConcurrency: 1,
    });

    // 占满后入队 1 大 + 1 小 + 1 待中止大：释放 1 小后大附件须优先于后入队小附件上车（零饥饿）
    const pLarge = limiter.acquire('large').then((rel) => {
      events.push('large_acquired');
      return rel;
    });
    const pSmall3 = limiter.acquire('small').then((rel) => {
      events.push('small3_acquired');
      return rel;
    });
    const ac = new AbortController();
    const pAborted = limiter.acquire('large', { signal: ac.signal });
    ac.abort();
    await assert.rejects(() => pAborted, (err) => err?.code === 'ABORT_ERR');
    assert.equal(limiter.getStats().queued, 2);

    relSmall1();
    relSmall1(); // 双重释放幂等保护
    const relLarge = await pLarge;
    assert.deepEqual(events, ['large_acquired']);
    assert.equal(limiter.getStats().largeInFlight, 1);
    assert.equal(limiter.getStats().totalInFlight, 2);

    // 此时大附件在飞（largeInFlight=1），再入队 1 大（large2）并释放 relSmall2 -> 后入队 small3 应越过 large2 利用剩余总槽快速放行
    const pLarge2 = limiter.acquire('large').then((rel) => {
      events.push('large2_acquired');
      return rel;
    });
    relSmall2();
    const relSmall3 = await pSmall3;
    assert.deepEqual(events, ['large_acquired', 'small3_acquired']);
    assert.equal(limiter.getStats().totalInFlight, 2);
    assert.equal(limiter.getStats().largeInFlight, 1);

    relLarge();
    const relLarge2 = await pLarge2;
    assert.deepEqual(events, ['large_acquired', 'small3_acquired', 'large2_acquired']);
    relSmall3();
    relLarge2();
    assert.deepEqual(limiter.getStats(), {
      totalInFlight: 0,
      largeInFlight: 0,
      queued: 0,
      maxTotalConcurrency: 2,
      maxLargeConcurrency: 1,
    });
  }

  // 2) 配置参数合法性与非法必红边界校验
  const tmpRoot = makeTempDir('superswarm-v2216-att-');
  const prevDataRoot = process.env.SUPERSWARM_DATA_ROOT;
  try {
    process.env.SUPERSWARM_DATA_ROOT = tmpRoot;
    assert.throws(
      () => loadConfig({ dataRoot: tmpRoot, attachmentDownloadMaxGlobalConcurrency: 0 }),
      /attachmentDownloadMaxGlobalConcurrency/,
    );
    assert.throws(
      () => loadConfig({
        dataRoot: tmpRoot,
        attachmentDownloadMaxGlobalConcurrency: 2,
        attachmentDownloadMaxLargeConcurrency: 3,
      }),
      /attachmentDownloadMaxLargeConcurrency/,
    );
    const validCfg = loadConfig({
      dataRoot: tmpRoot,
      allowHttpLocalhost: true,
      allowCustomPorts: true,
      logicalIngressUrls: ['http://127.0.0.1:18799'],
      attachmentDownloadMaxGlobalConcurrency: 2,
      attachmentDownloadMaxLargeConcurrency: 1,
      attachmentDownloadLargeThresholdBytes: 1024,
      attachmentCacheTtlMs: 60000,
      attachmentCachePruneIntervalMs: 1000,
    });
    assert.equal(validCfg.attachmentDownloadMaxGlobalConcurrency, 2);
    assert.equal(validCfg.attachmentDownloadMaxLargeConcurrency, 1);
    assert.equal(validCfg.attachmentDownloadLargeThresholdBytes, 1024);

    // 3) 真实本地 HTTP 流式服务端 + GatewayClient + RunnerEngine 全链路实证：
    //    大附件跨双槽严格并发=1、小附件快车道并发=2、已缓存附件零排队秒命中、stale_generation/session_superseded 保留缓存零重下、
    //    重复 stale_generation 释页幂等零噪音、终态/cancelled/校验错立即删除、TTL 过期精准清理且保护活跃/下载中目录
    const payloadBig1 = Buffer.alloc(4096, 0x41);
    const payloadBig2 = Buffer.alloc(4096, 0x42);
    const payloadBig3 = Buffer.alloc(4096, 0x43);
    const payloadSmall = Buffer.alloc(256, 0x53);
    const shaOf = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
    const fileMap = new Map([
      ['file_big_1', payloadBig1],
      ['file_big_2', payloadBig2],
      ['file_big_3', payloadBig3],
      ['file_small_1', payloadSmall],
    ]);

    let activeTotal = 0;
    let activeLarge = 0;
    let maxActiveTotal = 0;
    let maxActiveLarge = 0;
    const getCounts = new Map();
    let releaseFirstBigGate = null;
    const firstBigStarted = new Promise((resolve) => {
      releaseFirstBigGate = { notifyStarted: resolve, release: null };
    });
    const firstBigHold = new Promise((resolve) => {
      releaseFirstBigGate.release = resolve;
    });
    let holdFirstBig = true;

    const server = http.createServer(async (req, res) => {
      const m = String(req.url || '').match(/^\/runner\/v1\/tasks\/([^/]+)\/attachments\/([^/?]+)/);
      if (!m) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      const fid = decodeURIComponent(m[2]);
      const buf = fileMap.get(fid);
      if (!buf) {
        res.writeHead(404);
        res.end('missing');
        return;
      }
      const isBig = buf.length > 1024;
      getCounts.set(fid, (getCounts.get(fid) || 0) + 1);
      activeTotal += 1;
      if (isBig) activeLarge += 1;
      maxActiveTotal = Math.max(maxActiveTotal, activeTotal);
      maxActiveLarge = Math.max(maxActiveLarge, activeLarge);

      if (isBig && holdFirstBig && fid === 'file_big_1') {
        holdFirstBig = false;
        releaseFirstBigGate.notifyStarted();
        await firstBigHold;
      } else {
        await new Promise((r) => setTimeout(r, 40));
      }

      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(buf.length) });
      res.end(buf);
      activeTotal -= 1;
      if (isBig) activeLarge -= 1;
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    let gateway = null;
    try {
      const port = server.address().port;
      const cfg = loadConfig({
        dataRoot: tmpRoot,
        allowHttpLocalhost: true,
        allowCustomPorts: true,
        logicalIngressUrls: [`http://127.0.0.1:${port}`],
        attachmentDownloadMaxGlobalConcurrency: 2,
        attachmentDownloadMaxLargeConcurrency: 1,
        attachmentDownloadLargeThresholdBytes: 1024,
        attachmentCacheTtlMs: 60000,
        attachmentCachePruneIntervalMs: 0,
      });
      gateway = new GatewayClient({ config: cfg });
      const ledger = new RunnerLedger({ ledgerPath: cfg.paths.ledgerPath });
      const logger = new EventLogger({ filePath: cfg.paths.eventLogPath });
      const chromePool = new ChromePool({ config: cfg, eventLogger: logger });
      const fakeDriver = {
        hasActivePage: () => false,
        releasePage: async () => true,
        getActivePageCount: () => 0,
      };
      const engine = new RunnerEngine({
        config: cfg,
        gateway,
        ledger,
        chromePool,
        driver: fakeDriver,
        eventLogger: logger,
      });
      // 预置一个已落盘 SHA-256 缓存任务（验证大附件占满时缓存命中零排队秒返）
      const attBig1 = { file_id: 'file_big_1', rel_path: 'P2-07_scan.pdf', sha256: shaOf(payloadBig1), total_bytes: payloadBig1.length };
      const attBig2 = { file_id: 'file_big_2', rel_path: 'P2-08_scan.pdf', sha256: shaOf(payloadBig2), total_bytes: payloadBig2.length };
      const attBig3 = { file_id: 'file_big_3', rel_path: 'P2-11_scan.pdf', sha256: shaOf(payloadBig3), total_bytes: payloadBig3.length };
      const attSmall1 = { file_id: 'file_small_1', rel_path: 'thumb.png', sha256: shaOf(payloadSmall), total_bytes: payloadSmall.length };

      // 预热 task_cached_fast 的缓存（先走一遍正常下载）
      await engine.downloadFallbackAttachments({
        taskId: 'task_cached_fast',
        leaseGeneration: 1,
        attachments: [attBig3],
      });
      assert.equal(getCounts.get('file_big_3'), 1);

      // 重置并发统计，同时跨双槽拉起大附件下载 + 小附件快车道 + 已缓存任务零排队复核
      maxActiveTotal = 0;
      maxActiveLarge = 0;
      const pTaskA = engine.downloadFallbackAttachments({
        taskId: 'task_big_a',
        leaseGeneration: 1,
        attachments: [attBig1, attBig2],
      });
      await firstBigStarted;

      // 当 file_big_1 正在下载占用唯一大附件槽位时：
      // (a) 并发拉起另一任务大附件 task_big_b（须排队不得同时跑第 2 条大流）
      const pTaskB = engine.downloadFallbackAttachments({
        taskId: 'task_big_b',
        leaseGeneration: 1,
        attachments: [attBig3],
      });
      // (b) 并发拉起小附件 task_small_lane（须立即走第 2 个总槽完成，不被大附件卡死）
      const smallPaths = await engine.downloadFallbackAttachments({
        taskId: 'task_small_lane',
        leaseGeneration: 1,
        attachments: [attSmall1],
      });
      assert.equal(smallPaths.length, 1);
      assert.equal(maxActiveTotal, 2, '大附件在飞时小附件应利用第 2 个总槽并发完成');
      assert.equal(maxActiveLarge, 1, '全机大附件并发硬上限必须严格等于 1');

      // (c) 并发触发已缓存任务 task_cached_fast（须零网络排队直接秒返，不增加 HTTP GET 次数）
      const cachedPaths = await engine.downloadFallbackAttachments({
        taskId: 'task_cached_fast',
        leaseGeneration: 2,
        attachments: [attBig3],
      });
      assert.equal(cachedPaths.length, 1);
      assert.equal(getCounts.get('file_big_3'), 1, '已缓存命中不得触发新的 HTTP GET');

      // 放行首个大附件，等全部双槽大附件完成，核实全程大附件并发从未超过 1
      releaseFirstBigGate.release();
      const [pathsA, pathsB] = await Promise.all([pTaskA, pTaskB]);
      assert.equal(pathsA.length, 2);
      assert.equal(pathsB.length, 1);
      assert.equal(maxActiveLarge, 1, '跨双槽多份大 PDF 并发下载全程大附件并发不得超过 1');
      assert.deepEqual(engine.getAttachmentDownloadLimiterStats().totalInFlight, 0);

      // 4) stale_generation 拒发 + 5 次重复 stale_generation 释页 -> 保留缓存、删 .part.、0 重复 page_released、下代 0 GET 秒命中
      const taskADir = engine.resolveSafeTaskAttachmentDir('task_big_a');
      const stalePartFile = path.join(taskADir, 'orphan.pdf.part.12345.0');
      fs.writeFileSync(stalePartFile, 'partial-garbage');
      ledger.recordIntent({
        taskId: 'task_big_a',
        leaseGeneration: 1,
        slotId: 'gemini-1',
        slotFenceGen: 1,
        messageSeq: 0,
        opId: 'op_big_a_g1_m0',
        actionKind: ACTION_KINDS.NEW_CHAT,
      });
      engine.activeLeases.set('task_big_a', {
        taskId: 'task_big_a',
        leaseGeneration: 1,
        slotId: 'gemini-1',
        slotFenceGen: 1,
        messageSeq: 0,
        state: 'dispatching',
      });
      // stub reportProgressSafe 避免向本地测试服发 POST
      engine.reportProgressSafe = async () => {};

      const notSentRes = await engine.handleSendNotExecuted({
        taskId: 'task_big_a',
        leaseGeneration: 1,
        messageSeq: 0,
        opId: 'op_big_a_g1_m0',
        slotId: 'gemini-1',
        deniedReason: PERMIT_DENY_REASONS.STALE_GENERATION,
        gateState: { beginSendAttempted: false, permitPersisted: false },
        keepSlotOnFailure: false,
      });
      assert.equal(notSentRes.status, 'not_sent');
      assert.equal(fs.existsSync(stalePartFile), false, '保留缓存时应顺手清掉孤儿 .part. 半成品');
      assert.equal(fs.existsSync(pathsA[0]), true, 'stale_generation 必须保留已通过 SHA-256 校验落盘的附件 1');
      assert.equal(fs.existsSync(pathsA[1]), true, 'stale_generation 必须保留已通过 SHA-256 校验落盘的附件 2');

      // 网关连续推送 5 条同代 stale_generation release_pages -> 全部幂等跳过且绝不误删缓存
      const beforePageReleasedCount = logger.readRecent(200).filter(
        (e) => e.event_type === 'page_released' && e.details?.task_id === 'task_big_a',
      ).length;
      for (let i = 0; i < 5; i += 1) {
        const applied = await engine.handleReleasePageDirective({
          task_id: 'task_big_a',
          lease_generation: 1,
          slot_id: 'gemini-1',
          reason: 'stale_generation',
        });
        assert.equal(applied, false, `第 ${i + 1} 条重复 stale_generation 释页应幂等忽略`);
      }
      const afterPageReleasedCount = logger.readRecent(200).filter(
        (e) => e.event_type === 'page_released' && e.details?.task_id === 'task_big_a',
      ).length;
      assert.equal(afterPageReleasedCount, beforePageReleasedCount, '同代重复 stale_generation 释页不得再刷冗余 page_released 日志');
      assert.equal(fs.existsSync(pathsA[0]), true, 'stale_generation 释页指令不得误删保留缓存');

      // 下一代（lease_generation=2）重下 task_big_a -> 零 HTTP GET 秒级双双缓存命中
      const getBig1Before = getCounts.get('file_big_1') || 0;
      const getBig2Before = getCounts.get('file_big_2') || 0;
      const retryPathsA = await engine.downloadFallbackAttachments({
        taskId: 'task_big_a',
        leaseGeneration: 2,
        attachments: [attBig1, attBig2],
      });
      assert.deepEqual(retryPathsA, pathsA);
      assert.equal(getCounts.get('file_big_1'), getBig1Before, 'gen=2 必须零字节秒命中 file_big_1 缓存');
      assert.equal(getCounts.get('file_big_2'), getBig2Before, 'gen=2 必须零字节秒命中 file_big_2 缓存');

      // session_superseded 同样保留缓存；而 task_cancelled 与终态 cancelled 必须立即清理目录
      ledger.recordIntent({
        taskId: 'task_big_a',
        leaseGeneration: 2,
        slotId: 'gemini-1',
        slotFenceGen: 2,
        messageSeq: 0,
        opId: 'op_big_a_g2_m0',
        actionKind: ACTION_KINDS.NEW_CHAT,
      });
      await engine.handleSendNotExecuted({
        taskId: 'task_big_a',
        leaseGeneration: 2,
        messageSeq: 0,
        opId: 'op_big_a_g2_m0',
        slotId: 'gemini-1',
        deniedReason: PERMIT_DENY_REASONS.SESSION_SUPERSEDED,
        gateState: { beginSendAttempted: false, permitPersisted: false },
        keepSlotOnFailure: false,
      });
      assert.equal(fs.existsSync(pathsA[0]), true, 'session_superseded 必须保留缓存供下代秒命中');

      // 后续若网关发来真终态 cancelled 释页 -> 立即彻底清理目录并更新终态（再重复发 cancelled 则幂等忽略）
      const cancelApplied1 = await engine.handleReleasePageDirective({
        task_id: 'task_big_a',
        lease_generation: 2,
        slot_id: 'gemini-1',
        reason: 'cancelled',
      });
      assert.equal(cancelApplied1, true);
      assert.equal(fs.existsSync(taskADir), false, '真终态 cancelled 释页必须彻底清理保留的附件目录');
      const cancelApplied2 = await engine.handleReleasePageDirective({
        task_id: 'task_big_a',
        lease_generation: 2,
        slot_id: 'gemini-1',
        reason: 'cancelled',
      });
      assert.equal(cancelApplied2, false, '重复真终态 cancelled 释页应幂等忽略');

      // 未落账本的早回收任务连收 3 条同代 stale_generation 释页 -> 仅首条落盘 page_released，后续 2 条幂等去重
      const noLedger1 = await engine.handleReleasePageDirective({
        task_id: 'task_early_reclaimed_no_ledger',
        lease_generation: 1,
        slot_id: 'gemini-2',
        reason: 'stale_generation',
      });
      const noLedger2 = await engine.handleReleasePageDirective({
        task_id: 'task_early_reclaimed_no_ledger',
        lease_generation: 1,
        slot_id: 'gemini-2',
        reason: 'stale_generation',
      });
      const noLedger3 = await engine.handleReleasePageDirective({
        task_id: 'task_early_reclaimed_no_ledger',
        lease_generation: 1,
        slot_id: 'gemini-2',
        reason: 'stale_generation',
      });
      assert.equal(noLedger1, true);
      assert.equal(noLedger2, false);
      assert.equal(noLedger3, false);

      // 非可重试拒发（task_cancelled）立即清理 task_big_b 缓存
      const taskBDir = engine.resolveSafeTaskAttachmentDir('task_big_b');
      assert.equal(fs.existsSync(taskBDir), true);
      await engine.handleSendNotExecuted({
        taskId: 'task_big_b',
        leaseGeneration: 1,
        messageSeq: 0,
        opId: 'op_big_b_g1_m0',
        slotId: 'gemini-2',
        deniedReason: PERMIT_DENY_REASONS.TASK_CANCELLED,
        gateState: { beginSendAttempted: false, permitPersisted: false },
        keepSlotOnFailure: false,
      });
      assert.equal(fs.existsSync(taskBDir), false, 'task_cancelled 拒发必须立即清理本地附件目录');

      // 5) handleDispatchError：SHA-256 校验错立即删目录，普通瞬错保留完整落盘文件仅删 .part.
      const corruptErr = new Error('sha256 mismatch');
      corruptErr.code = ERROR_CODES.ATTACHMENT_CHECKSUM_MISMATCH;
      const smallDir = engine.resolveSafeTaskAttachmentDir('task_small_lane');
      assert.equal(fs.existsSync(smallDir), true);
      await engine.handleDispatchError({
        err: corruptErr,
        taskId: 'task_small_lane',
        leaseGeneration: 1,
        messageSeq: 0,
        opId: 'op_small_g1_m0',
        slotId: 'gemini-1',
        gateState: { beginSendAttempted: false, permitPersisted: false },
      });
      assert.equal(fs.existsSync(smallDir), false, '校验不匹配错误必须立刻清空坏附件目录');

      // 6) TTL 过期兜底清理：精准删过期孤儿目录与过期 .part.，保护新鲜目录、activeLeases 与 activeAttachmentDownloadTasks
      const nowMs = Date.now();
      const oldSec = (nowMs - 2 * 3600 * 1000) / 1000;
      const mkCacheDir = (tid, setOld = false, extraPartOld = false) => {
        const d = engine.resolveSafeTaskAttachmentDir(tid);
        fs.mkdirSync(d, { recursive: true });
        const f = path.join(d, 'sample.pdf');
        fs.writeFileSync(f, 'pdf');
        if (setOld) {
          fs.utimesSync(f, oldSec, oldSec);
          fs.utimesSync(d, oldSec, oldSec);
        }
        if (extraPartOld) {
          const pf = path.join(d, 'stale.pdf.part.999.0');
          fs.writeFileSync(pf, 'part');
          fs.utimesSync(pf, oldSec, oldSec);
        }
        return d;
      };
      const expiredDir = mkCacheDir('task_ttl_expired', true);
      const freshDir = mkCacheDir('task_ttl_fresh', false, true);
      const activeLeaseDir = mkCacheDir('task_ttl_active_lease', true);
      const downloadingDir = mkCacheDir('task_ttl_downloading', true);
      engine.activeLeases.set('task_ttl_active_lease', {
        taskId: 'task_ttl_active_lease',
        leaseGeneration: 1,
        slotId: 'gemini-1',
        slotFenceGen: 1,
        messageSeq: 0,
        state: 'waiting_cloud',
      });
      engine.activeAttachmentDownloadTasks.set('task_ttl_downloading', 1);

      const pruneRes = engine.pruneStaleTaskAttachments(nowMs, { force: true, maxAgeMs: 30 * 60 * 1000 });
      assert.equal(pruneRes.pruned, 1, '应仅清理 1 个已过期的孤儿目录');
      assert.equal(pruneRes.partFilesPruned, 1, '应清理新鲜目录内 1 个超期 .part. 半成品');
      assert.equal(fs.existsSync(expiredDir), false);
      assert.equal(fs.existsSync(freshDir), true);
      assert.equal(fs.existsSync(path.join(freshDir, 'stale.pdf.part.999.0')), false);
      assert.equal(fs.existsSync(activeLeaseDir), true, '在途 activeLeases 目录不得被 TTL 误删');
      assert.equal(fs.existsSync(downloadingDir), true, '正在下载中的目录不得被 TTL 误删');

      // 正在下载中的目录也受到 cleanupTaskAttachments 保护
      engine.cleanupTaskAttachments('task_ttl_downloading');
      assert.equal(fs.existsSync(downloadingDir), true, '正在下载中的目录不得被 cleanupTaskAttachments 误删');
      engine.activeAttachmentDownloadTasks.delete('task_ttl_downloading');
      engine.cleanupTaskAttachments('task_ttl_downloading');
      assert.equal(fs.existsSync(downloadingDir), false, '下载结束后应可正常清理');

      const recentEvents = logger.readRecent(50);
      assert.ok(
        recentEvents.some((e) => e.event_type === 'task_attachments_preserved' && e.details?.task_id === 'task_big_a'),
        '应记录 task_attachments_preserved 审计事件',
      );
      assert.ok(
        recentEvents.some((e) => e.event_type === 'stale_attachment_cache_pruned' && e.details?.pruned_count === 1),
        '应记录脱敏 stale_attachment_cache_pruned 审计事件',
      );

      // 7) 独立对抗红队 5 P1 + 7 P2 全量必红回归反例
      // 7A) P1-2 & P2-3：同源 AbortSignal 同步 release 交错绝不向已中止 waiter 授槽 + run() 同步抛错零泄槽 + 布尔/null 阈值容错
      assert.equal(classifyAttachmentDownloadSizeClass({ total_bytes: 10 }, null), 'small', 'P2-3：null 阈值应回退默认 512 KiB');
      assert.equal(classifyAttachmentDownloadSizeClass({ total_bytes: false }, 1024), 'large', 'P2-3：boolean 体积必保守归 large');
      {
        const lim = new AttachmentDownloadLimiter({ maxTotalConcurrency: 1, maxLargeConcurrency: 1 });
        const sharedAc = new AbortController();
        const rel1 = await lim.acquire('large');
        sharedAc.signal.addEventListener('abort', () => {
          rel1();
        }, { once: true });
        const pWaiter = lim.acquire('large', { signal: sharedAc.signal });
        sharedAc.abort();
        await assert.rejects(() => pWaiter, (err) => err?.code === 'ABORT_ERR', 'P1-2：同源 signal 同步 release 交错时已中止 waiter 必拒且绝不授槽');
        assert.deepEqual(lim.getStats(), {
          totalInFlight: 0,
          largeInFlight: 0,
          queued: 0,
          maxTotalConcurrency: 1,
          maxLargeConcurrency: 1,
        });
        assert.throws(() => {
          throw new Error('sync boom');
        });
        await assert.rejects(
          () => lim.run('large', () => { throw new Error('sync boom'); }),
          /sync boom/,
        );
        assert.equal(lim.getStats().totalInFlight, 0, 'P1-2：run() 同步抛错必释放槽位');
      }

      // 7B) P1-1：空环境变量安全回退不崩 + 布尔/空串配置必红或安全回退
      const prevEnvMaxG = process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_GLOBAL_CONCURRENCY;
      const prevEnvMaxL = process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_LARGE_CONCURRENCY;
      try {
        process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_GLOBAL_CONCURRENCY = '   ';
        process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_LARGE_CONCURRENCY = '';
        const envFallbackCfg = loadConfig({
          dataRoot: tmpRoot,
          allowHttpLocalhost: true,
          allowCustomPorts: true,
          logicalIngressUrls: [`http://127.0.0.1:${port}`],
          attachmentDownloadLargeThresholdBytes: '',
          attachmentCachePruneIntervalMs: '',
        });
        assert.equal(envFallbackCfg.attachmentDownloadMaxGlobalConcurrency, 2, 'P1-1：空白环境变量须回退默认 2 不炸启动');
        assert.equal(envFallbackCfg.attachmentDownloadMaxLargeConcurrency, 1);
        assert.equal(envFallbackCfg.attachmentDownloadLargeThresholdBytes, 512 * 1024, 'P1-1：空串阈值须回退默认 512 KiB');
        assert.equal(envFallbackCfg.attachmentCachePruneIntervalMs, 5 * 60 * 1000);
        assert.throws(
          () => loadConfig({ dataRoot: tmpRoot, attachmentCacheTtlMs: true }),
          /attachmentCacheTtlMs/,
          'P1-1：boolean TTL 必红拦截不得变 1ms',
        );
        assert.throws(
          () => loadConfig({ dataRoot: tmpRoot, attachmentDownloadMaxGlobalConcurrency: true }),
          /attachmentDownloadMaxGlobalConcurrency/,
        );
      } finally {
        if (prevEnvMaxG === undefined) delete process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_GLOBAL_CONCURRENCY;
        else process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_GLOBAL_CONCURRENCY = prevEnvMaxG;
        if (prevEnvMaxL === undefined) delete process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_LARGE_CONCURRENCY;
        else process.env.SUPERSWARM_ATTACHMENT_DOWNLOAD_MAX_LARGE_CONCURRENCY = prevEnvMaxL;
      }

      // 7C) P1-3 & P2-4：同代真终态 completed 绝不被迟到 stale_generation 降级覆写为 released + 不刷 slot.lastActiveAt + 非法 lease_generation 早退
      ledger.recordIntent({
        taskId: 'task_no_downgrade',
        leaseGeneration: 1,
        slotId: 'gemini-1',
        slotFenceGen: 1,
        messageSeq: 0,
        opId: 'op_nd_g1_m0',
        actionKind: ACTION_KINDS.NEW_CHAT,
      });
      assert.equal(
        await engine.handleReleasePageDirective({
          task_id: 'task_no_downgrade',
          lease_generation: 1,
          slot_id: 'gemini-1',
          reason: 'completed',
        }),
        true,
      );
      assert.equal(ledger.getTask('task_no_downgrade').status, 'completed');
      const slotBeforeDup = chromePool.getSlot('gemini-1');
      slotBeforeDup.lastActiveAt = 123456;
      const staleAfterCompleted = await engine.handleReleasePageDirective({
        task_id: 'task_no_downgrade',
        lease_generation: 1,
        slot_id: 'gemini-1',
        reason: 'stale_generation',
      });
      assert.equal(staleAfterCompleted, false, 'P1-3：真终态后迟到 stale_generation 必幂等忽略');
      assert.equal(ledger.getTask('task_no_downgrade').status, 'completed', 'P1-3：严禁将 completed 降级覆写为 released');
      assert.equal(chromePool.getSlot('gemini-1').lastActiveAt, 123456, 'P2-4：重复释页不得刷新 slot.lastActiveAt');
      assert.equal(
        await engine.handleReleasePageDirective({ task_id: 'task_no_downgrade', lease_generation: NaN, slot_id: 'gemini-1', reason: 'completed' }),
        false,
        'P2-4：非法 lease_generation 必在副作用前早退',
      );

      // 7D) P1-4 & P2-6：_applyReconcileDirective 真终态 terminal_status 压倒 reason='stale_generation' 必须清盘 + MARK_UNKNOWN 必清盘
      const recDir = mkCacheDir('task_rec_cancelled', false);
      ledger.recordIntent({
        taskId: 'task_rec_cancelled',
        leaseGeneration: 1,
        slotId: 'gemini-2',
        slotFenceGen: 1,
        messageSeq: 0,
        opId: 'op_rec_c_g1_m0',
        actionKind: ACTION_KINDS.NEW_CHAT,
      });
      await engine._applyReconcileDirective({
        task_id: 'task_rec_cancelled',
        lease_generation: 1,
        slot_id: 'gemini-2',
        action: RECONCILE_ACTIONS.RELEASE_PAGE,
        reason: 'stale_generation',
        terminal_status: 'cancelled',
      });
      assert.equal(fs.existsSync(recDir), false, 'P1-4：reconcile 真终态 cancelled 压倒 reason=stale_generation 必须清理附件目录');

      const unkDir = mkCacheDir('task_rec_unknown', false);
      await engine._applyReconcileDirective({
        task_id: 'task_rec_unknown',
        lease_generation: 1,
        slot_id: 'gemini-2',
        action: RECONCILE_ACTIONS.MARK_UNKNOWN_NEEDS_RECONCILE,
      });
      assert.equal(fs.existsSync(unkDir), false, 'P2-6：MARK_UNKNOWN_NEEDS_RECONCILE 必清理本地附件目录');

      // 7E) P1-5 & P2-5：删 .part. 不给过期完整文件续命、仅含 .part. 的目录删完立刻回收空目录、pruneStaleTaskAttachments(null) 容错
      const t0 = nowMs;
      const partNoExtendDir = engine.resolveSafeTaskAttachmentDir('task_part_no_extend');
      fs.mkdirSync(partNoExtendDir, { recursive: true });
      const goodPdf = path.join(partNoExtendDir, 'good.pdf');
      const oldPart = path.join(partNoExtendDir, 'good.pdf.part.1.0');
      fs.writeFileSync(goodPdf, 'pdf');
      fs.writeFileSync(oldPart, 'part');
      const t0Sec = (t0 - 10 * 60 * 1000) / 1000;
      fs.utimesSync(goodPdf, t0Sec, t0Sec);
      fs.utimesSync(oldPart, t0Sec, t0Sec);
      fs.utimesSync(partNoExtendDir, t0Sec, t0Sec);

      const onlyPartDir = engine.resolveSafeTaskAttachmentDir('task_only_part');
      fs.mkdirSync(onlyPartDir, { recursive: true });
      const orphanPart = path.join(onlyPartDir, 'only.pdf.part.1.0');
      fs.writeFileSync(orphanPart, 'part');
      fs.utimesSync(orphanPart, t0Sec, t0Sec);
      fs.utimesSync(onlyPartDir, t0Sec, t0Sec);

      // T+10min：清理 .part. -> onlyPartDir 立刻清空回收；partNoExtendDir 的 .part. 被删但 goodPdf 仍在
      const p1 = engine.pruneStaleTaskAttachments(t0, { force: true, maxAgeMs: 30 * 60 * 1000, partFileMaxAgeMs: 5 * 60 * 1000 });
      assert.equal(p1.partFilesPruned, 2);
      assert.equal(fs.existsSync(onlyPartDir), false, 'P1-5：仅含 .part. 的目录删完半成品后须立即回收空目录');
      assert.equal(fs.existsSync(partNoExtendDir), true);
      // T+31min（相对 t0 为 +21min，即距 goodPdf 写入已 31min）：即使 T+10min unlink 刷新了父目录 mtime，仍须按 goodPdf mtime 精准清理
      const p2 = engine.pruneStaleTaskAttachments(t0 + 21 * 60 * 1000, { force: true, maxAgeMs: 30 * 60 * 1000 });
      assert.equal(p2.pruned, 1, 'P1-5：删 .part. 绝不可刷新父目录 mtime 给过期完整文件续命');
      assert.equal(fs.existsSync(partNoExtendDir), false);
      assert.equal(engine.pruneStaleTaskAttachments(null, { force: true }).skipped, false, 'P2-5：nowMs=null 须回退 Date.now() 不归零');

      // 7F) P2-1 & P2-2 & P2-7：本地预检非法规格 download_attempts=0 + retryable=false + download_path 防穿越 + file_id.trim 去重 + 单任务 [L1,L2,S1] 零 HOL
      await assert.rejects(
        () => engine.downloadFallbackAttachments({
          taskId: 'task_bad_spec',
          leaseGeneration: 1,
          attachments: [{ file_id: '../evil', sha256: shaOf(payloadSmall), total_bytes: 256 }],
        }),
        (err) => err?.retryable === false && err?.downloadAttempts === 0,
        'P2-1：本地规格非法必标 retryable=false 且 downloadAttempts=0',
      );
      const badSpecEvt = logger.readRecent(10).find(
        (e) => e.event_type === 'attachment_download_failed' && e.details?.task_id === 'task_bad_spec',
      );
      assert.equal(badSpecEvt?.details?.download_attempts, 0, 'P2-1：本地预检失败审计不得谎报 download_attempts=1');

      await assert.rejects(
        () => gateway.tryGetCachedAttachment({
          taskId: 'task_bad_route',
          attachment: {
            file_id: 'f1',
            sha256: shaOf(payloadSmall),
            download_path: '/runner/v1/tasks/../other/attachments/f1?x=1',
          },
          destDir: engine.resolveSafeTaskAttachmentDir('task_bad_route'),
        }),
        (err) => err?.retryable === false,
        'P2-7：download_path 含 .. 或 ?query 必拒',
      );

      // P2-2：同批 'file_small_1' 与 ' file_small_1 ' 必须 trim 后合并去重，且单任务 [L1, L2, S1] 小附件不被 L2 头队阻塞
      const dedupBefore = getCounts.get('file_small_1') || 0;
      const dedupRes = await engine.downloadFallbackAttachments({
        taskId: 'task_trim_dedup',
        leaseGeneration: 1,
        attachments: [
          attSmall1,
          { ...attSmall1, file_id: ' file_small_1 ' },
        ],
      });
      assert.equal(dedupRes.length, 2);
      assert.equal(dedupRes[0], dedupRes[1]);
      assert.equal(getCounts.get('file_small_1'), dedupBefore + 1, 'P2-2：首尾空格 file_id 必合并去重仅下载 1 次');
      engine.cleanupTaskAttachments('task_trim_dedup');

      // 单任务 [L1, L2, S1] 零 HOL：用全新大文件 + 小文件验证并发执行期间 total=2 且 large=1
      maxActiveTotal = 0;
      maxActiveLarge = 0;
      const holRes = await engine.downloadFallbackAttachments({
        taskId: 'task_hol_mixed',
        leaseGeneration: 1,
        attachments: [attBig1, attBig2, attSmall1],
      });
      assert.equal(holRes.length, 3);
      assert.equal(maxActiveTotal, 2, 'P2-2：单任务 [L1, L2, S1] 中小附件须利用第 2 总槽与大附件并行，零 HOL 阻塞');
      assert.equal(maxActiveLarge, 1, 'P2-2：单任务 [L1, L2, S1] 大附件并发仍严格受限于 1');
      engine.cleanupTaskAttachments('task_hol_mixed');
    } finally {
      gateway?.destroy();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    if (prevDataRoot === undefined) delete process.env.SUPERSWARM_DATA_ROOT;
    else process.env.SUPERSWARM_DATA_ROOT = prevDataRoot;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('多机同账号：mcp_server_name / mcp_app_name 配置解析与确认卡精确隔离', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-mcp-name-'));
  const prevServer = process.env.SUPERSWARM_MCP_SERVER_NAME;
  const prevApp = process.env.SUPERSWARM_MCP_APP_NAME;
  delete process.env.SUPERSWARM_MCP_SERVER_NAME;
  delete process.env.SUPERSWARM_MCP_APP_NAME;
  try {
    const cfgPath = path.join(tmpRoot, 'config.toml');
    fs.writeFileSync(
      cfgPath,
      [
        'logical_ingress_urls = ["https://machine2.example.com"]',
        'mcp_server_name = "gemini-web-mcp-bridge-2"',
        '[runner]',
        'runner_id = "runner-m2"',
        '[[slots]]',
        'slot_id = "gemini-1"',
        'provider = "gemini_web"',
        'cdp_port = 19230',
      ].join('\n'),
      'utf8',
    );
    const derived = loadConfig({ dataRoot: tmpRoot, configPath: cfgPath });
    assert.equal(derived.mcpServerName, 'gemini-web-mcp-bridge-2');
    assert.equal(derived.mcpAppName, 'Gemini Web Mcp Bridge 2');

    const explicit = loadConfig({
      dataRoot: tmpRoot,
      configPath: cfgPath,
      mcpAppName: 'My Office Bridge',
    });
    assert.equal(explicit.mcpAppName, 'My Office Bridge');

    const cardMachine2 = {
      cardIndex: 0,
      isIslandConfirmationCard: true,
      visible: true,
      inSidenav: false,
      titleText: 'Gemini Web Mcp Bridge 2',
      bodyRowText: 'claim_task',
      detailsText: '',
      fullText: 'Gemini Web Mcp Bridge 2\nclaim_task',
      buttons: [
        { text: 'Allow once', visible: true, disabled: false, isPrimary: true },
        { text: 'Deny', visible: true, disabled: false, isSecondary: true },
      ],
    };
    const match2 = evaluateApprovalCards([cardMachine2], { appName: 'Gemini Web Mcp Bridge 2' });
    assert.equal(match2.hasActiveApproval, true);
    assert.equal(match2.canAutoApprove, true);
    assert.equal(match2.toolName, 'claim_task');

    const mismatch1 = evaluateApprovalCards([cardMachine2], { appName: 'Gemini Web Mcp Bridge' });
    assert.equal(mismatch1.hasActiveApproval, true);
    assert.equal(mismatch1.canAutoApprove, false);
    assert.equal(mismatch1.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);

    const cardMachine1 = { ...cardMachine2, titleText: 'Gemini Web Mcp Bridge', fullText: 'Gemini Web Mcp Bridge\nclaim_task' };
    const mismatch2 = evaluateApprovalCards([cardMachine1], { appName: 'Gemini Web Mcp Bridge 2' });
    assert.equal(mismatch2.canAutoApprove, false);
    assert.equal(mismatch2.approvalKind, APPROVAL_KINDS.OTHER_CONFIRMATION);
  } finally {
    if (prevServer === undefined) delete process.env.SUPERSWARM_MCP_SERVER_NAME;
    else process.env.SUPERSWARM_MCP_SERVER_NAME = prevServer;
    if (prevApp === undefined) delete process.env.SUPERSWARM_MCP_APP_NAME;
    else process.env.SUPERSWARM_MCP_APP_NAME = prevApp;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

