import fs from "fs";
import os from "os";
import path from "path";
import v8 from "v8";
import zlib from "zlib";
import crypto from "crypto";
import type { Express, Request, Response, NextFunction } from "express";

export type IncidentSeverity = "critical" | "error" | "warn";
export type IncidentSource = "frontend" | "backend" | "auth" | "database" | "watchdog";
export type IncidentStatus = "open" | "ack" | "resolved";
export type BackupTriggerType = "pre_tour" | "pre_update" | "manual" | "pre_restore";

export interface StabilitySettings {
  alertsEnabled: boolean;
  alertChatIds: string;
  minSeverity: IncidentSeverity;
  cooldownSec: number;
  hangThresholdMs: number;
  fallbackToChannel: boolean;
  autoBackupPreTour: boolean;
  autoBackupPreUpdate: boolean;
  maxBackupsKeep: number;
}

export interface IncidentOccurrence {
  at: number;
  message: string;
  actor?: string;
  page?: string;
  endpoint?: string;
  detail?: string;
}

export interface StabilityIncident {
  id: string;
  fingerprint: string;
  severity: IncidentSeverity;
  source: IncidentSource;
  category: string;
  title: string;
  message: string;
  details: Record<string, any>;
  count: number;
  status: IncidentStatus;
  firstAt: number;
  lastAt: number;
  lastAlertAt: number;
  ackAt?: number;
  resolvedAt?: number;
  occurrences: IncidentOccurrence[];
}

export interface BackupRecord {
  id: string;
  createdAt: number;
  appVersion: string;
  season: string;
  triggerType: BackupTriggerType;
  reason: string;
  dedupKey?: string;
  sizeBytes: number;
  compressed: boolean;
  includesMatches: boolean;
  counts: {
    teams: number;
    players: number;
    fixtures: number;
    doneFixtures: number;
    matchesCount: number;
  };
  filename: string;
  storedOnDisk: boolean;
  storedInPg: boolean;
}

export interface StabilityContext {
  app: Express;
  getDb: () => any;
  setDb: (nextDb: any) => void;
  save: (dirtyKeys?: string | string[] | Set<string>) => void;
  saveNow: (immediatePg?: boolean, dirtyKeys?: string | string[] | Set<string>) => void;
  S: () => string;
  admin: (req: any, res: any, next: any) => any;
  fail: (res: any, msg: string, code?: number) => any;
  uid: () => string;
  esc: (s: any) => string;
  tn: (id: string) => string;
  compName: (id: string) => string;
  roundLabel: (f: any) => string;
  getDataDir: () => string;
  getDbFile: () => string;
  getMatchesDir: () => string;
  getCodeReg: () => any;
  setCodeReg: (nextReg: any) => void;
  saveCodeRegistry: () => void;
  getPgActive: () => boolean;
  pgQuery: (text: string, params?: any[]) => Promise<any>;
  pgImportAll: (d: { db: any; matches: Map<string, any>; codes: any; sessions: Record<string, any>; source: string }) => Promise<any>;
  invalidateAgg: () => void;
  clearMatchCaches: () => void;
  getRunningCount: () => number;
  getQueueLength: () => number;
  areAllProvidersAuthBlocked: (now?: number) => boolean;
  getTgToken: () => string;
  getTgChat: () => string;
  getPersonalBotToken?: () => string;
  sendTelegramDirectMessage: (token: string, chatId: string, rawText: string, parseMode?: "HTML" | "plain", replyMarkup?: any) => Promise<any>;
  buildTelegramRecipientsList: () => any[];
  readSecretsFile: () => Record<string, any>;
  saveSecretsFile: (updates: Record<string, any>) => boolean;
  getAppVersion: () => string;
  getSiteUrl: () => string;
  reclaimStaleMatches?: (now?: number) => number;
  getPgPoolStats?: () => { total: number; idle: number; waiting: number } | null;
  disableDiskIO?: boolean;
}

const DEFAULT_STABILITY_SETTINGS: StabilitySettings = {
  alertsEnabled: true,
  alertChatIds: "",
  minSeverity: "error",
  cooldownSec: 300,
  hangThresholdMs: 8000,
  fallbackToChannel: false,
  autoBackupPreTour: true,
  autoBackupPreUpdate: true,
  maxBackupsKeep: 30,
};

const MAX_INCIDENTS = 250;
const SEVERITY_RANK: Record<IncidentSeverity, number> = {
  warn: 1,
  error: 2,
  critical: 3,
};

const SAFE_BACKUP_ID_RE = /^[a-zA-Z0-9_-]{4,96}$/;

export function redactSensitiveText(input: any, maxLen = 600): string {
  let s = String(input ?? "");
  if (!s) return "";
  s = s
    .replace(/postgres(?:ql)?:\/\/[^\s"'`<>]+/gi, "postgresql://[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "AIza[REDACTED]")
    .replace(/\bsk-[0-9A-Za-z_-]{16,}\b/g, "sk-[REDACTED]")
    .replace(/(?:\bbot|\b)\d{6,14}:[A-Za-z0-9_-]{20,}\b/g, "[BOT_TOKEN_REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]")
    .replace(/\b[A-Z0-9]{4}-[A-Z0-9]{4}\b/g, "[CODE]")
    .replace(/("?(?:password|secret|token|code|apiKey|geminiKeys|databaseUrl|x-token|x-code)"?\s*[:=]\s*)"?[^"\s,}]{3,}"?/gi, '$1"[REDACTED]"');
  if (s.length > maxLen) {
    let cut = maxLen;
    const lastCode = s.charCodeAt(cut - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) cut -= 1;
    s = s.slice(0, Math.max(0, cut)) + "…";
  }
  return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "");
}

function sanitizeJsonDetails(raw: any, depth = 0): any {
  if (depth > 3 || raw == null) return raw ?? null;
  if (typeof raw === "string") return redactSensitiveText(raw, 400);
  if (typeof raw === "number" || typeof raw === "boolean") return raw;
  if (Array.isArray(raw)) return raw.slice(0, 12).map((x) => sanitizeJsonDetails(x, depth + 1));
  if (typeof raw === "object") {
    const out: Record<string, any> = {};
    let count = 0;
    for (const [k, v] of Object.entries(raw)) {
      if (count++ >= 20) break;
      const lk = k.toLowerCase();
      if (/(password|secret|token|apikey|databaseurl|admincode|authcode|initdata)/.test(lk)) {
        out[k] = "[REDACTED]";
      } else if (lk === "code") {
        const isDiagErrCode = typeof v === "string" && /^[A-Z0-9_]{2,32}$/.test(v) && !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(v);
        out[k] = isDiagErrCode ? v : "[REDACTED]";
      } else {
        out[k] = sanitizeJsonDetails(v, depth + 1);
      }
    }
    return out;
  }
  return redactSensitiveText(String(raw), 200);
}

function parseChatIdsList(raw: string): string[] {
  const parts = String(raw || "")
    .split(/[\n,;\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const p of parts) {
    let clean = p.replace(/^tg_/, "");
    if (!clean) continue;
    if (!/^-?\d{4,20}$/.test(clean) && !/^@[A-Za-z0-9_]{4,64}$/.test(clean)) continue;
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function safeResolveWithinDir(baseDir: string, fileName: string): string | null {
  if (!fileName || fileName.includes("\0") || fileName.includes("/") || fileName.includes("\\")) return null;
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, fileName);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) return null;
  return resolvedTarget;
}

export function createStabilityController(ctx: StabilityContext) {
  const dataDir = ctx.getDataDir();
  const backupsDir = path.join(dataDir, "backups");
  const backupsIndexFile = path.join(backupsDir, "index.json");
  const incidentsFile = path.join(dataDir, "monitor_incidents.json");

  try {
    fs.mkdirSync(backupsDir, { recursive: true });
  } catch (err: any) {
    console.warn("[Stability] Failed to create backupsDir:", err?.message || err);
  }

  let incidents: StabilityIncident[] = [];
  let backupsIndex: BackupRecord[] = [];
  const tourDedupMap = new Map<string, number>();
  const updateDedupMap = new Map<string, number>();
  const clientRateMap = new Map<string, { count: number; resetAt: number }>();
  const alertQueue: StabilityIncident[] = [];
  let alertWorkerRunning = false;
  let backupInFlight: Promise<BackupRecord | null> | null = null;
  let lastStartupVersionChecked = "";
  const incidentPersistInFlight = new Set<string>();
  const incidentPersistLastAt = new Map<string, number>();
  let incidentPersistActive = 0;
  const INCIDENT_PG_COOLDOWN_MS = 10_000;
  const INCIDENT_PG_MAX_CONCURRENT = 1;
  const INCIDENT_PG_FORCE_MAX_CONCURRENT = 2;

  let lastLoopTickAt = Date.now();
  let lastLoopLagMs = 0;
  let maxRecentLoopLagMs = 0;
  let maxRecentLoopLagAt = 0;
  let loopMonitorTimer: ReturnType<typeof setInterval> | null = null;

  let _opSeq = 1;
  const activeOps = new Map<number, { label: string; startedAt: number }>();
  let lastOp: { label: string; durationMs: number; endedAt: number } = { label: "", durationMs: 0, endedAt: 0 };
  let lastSlowOp: { label: string; durationMs: number; endedAt: number } = { label: "", durationMs: 0, endedAt: 0 };
  let lastLagSnapshot: { lagMs: number; at: number; activeLabel: string; lastLabel: string } = {
    lagMs: 0,
    at: 0,
    activeLabel: "",
    lastLabel: "",
  };
  let lastLagWarnAt = 0;

  function formatActiveOpsSummary(now = Date.now()): string {
    if (!activeOps.size) return "";
    const list: Array<{ label: string; age: number }> = [];
    for (const op of activeOps.values()) {
      list.push({ label: op.label, age: Math.max(0, now - op.startedAt) });
    }
    list.sort((a, b) => b.age - a.age);
    return list
      .slice(0, 3)
      .map((x) => `${x.label}(${x.age}мс)`)
      .join(", ");
  }

  function beginTrackedOp(label: string): number {
    if (!label) return 0;
    const id = _opSeq++;
    if (activeOps.size >= 40) {
      const oldestKey = activeOps.keys().next().value;
      if (oldestKey !== undefined) activeOps.delete(oldestKey);
    }
    activeOps.set(id, { label: String(label).slice(0, 64), startedAt: Date.now() });
    return id;
  }

  function endTrackedOp(token: number): void {
    if (!token) return;
    const op = activeOps.get(token);
    if (!op) return;
    activeOps.delete(token);
    const now = Date.now();
    const durationMs = Math.max(0, now - op.startedAt);
    lastOp = { label: op.label, durationMs, endedAt: now };
    if (durationMs >= 250 || op.label.startsWith("syncState") || op.label.startsWith("backup:")) {
      lastSlowOp = { label: op.label, durationMs, endedAt: now };
    }
  }

  function trackOp<T>(label: string, fn: () => T): T {
    const tok = beginTrackedOp(label);
    try {
      const res: any = fn();
      if (res && typeof res.then === "function") {
        return res.finally(() => endTrackedOp(tok)) as T;
      }
      endTrackedOp(tok);
      return res;
    } catch (e) {
      endTrackedOp(tok);
      throw e;
    }
  }

  let _prevCpuUsage = process.cpuUsage();
  let _prevCpuUsageAt = Date.now();
  let _lastProcCpuPct = 0;
  let _lastSysCpuPct = 0;
  let _prevSysCpuTimes = (() => {
    const cpus = os.cpus() || [];
    let idle = 0;
    let total = 0;
    for (const c of cpus) {
      const t = c.times;
      idle += t.idle;
      total += t.user + t.nice + t.sys + t.idle + t.irq;
    }
    return { idle, total };
  })();
  let _loopTickCount = 0;
  const _serverHistory: Array<{ at: number; sysCpu: number; procCpu: number; heapMb: number; rssMb: number; lagMs: number }> = [];
  const SERVER_HISTORY_MAX = 36;

  function sampleCpuMetrics(now = Date.now()) {
    const elapsedUs = Math.max(1000, (now - _prevCpuUsageAt) * 1000);
    const curProc = process.cpuUsage(_prevCpuUsage);
    _prevCpuUsage = process.cpuUsage();
    _prevCpuUsageAt = now;
    const cpuCount = Math.max(1, (os.cpus() || []).length || 1);
    const procTotalUs = curProc.user + curProc.system;
    _lastProcCpuPct = Math.min(100, Math.round((procTotalUs / (elapsedUs * cpuCount)) * 1000) / 10);

    const cpus = os.cpus() || [];
    let idle = 0;
    let total = 0;
    for (const c of cpus) {
      const t = c.times;
      idle += t.idle;
      total += t.user + t.nice + t.sys + t.idle + t.irq;
    }
    const dIdle = idle - _prevSysCpuTimes.idle;
    const dTotal = total - _prevSysCpuTimes.total;
    _prevSysCpuTimes = { idle, total };
    if (dTotal > 0) {
      _lastSysCpuPct = Math.max(0, Math.min(100, Math.round(((dTotal - dIdle) / dTotal) * 1000) / 10));
    }
    return { sysCpuPct: _lastSysCpuPct, procCpuPct: _lastProcCpuPct, procSingleCorePct: Math.round((procTotalUs / elapsedUs) * 1000) / 10 };
  }

  async function readContainerMemLimit(): Promise<number | null> {
    const hostTotal = os.totalmem();
    const candidates = ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"];
    for (const fp of candidates) {
      try {
        const raw = (await fs.promises.readFile(fp, "utf8")).trim();
        if (!raw || raw === "max") continue;
        const val = Number(raw);
        if (Number.isFinite(val) && val > 64 * 1048576 && val < hostTotal * 0.99) {
          return val;
        }
      } catch {}
    }
    return null;
  }

  async function collectDetailedServerMetrics() {
    const now = Date.now();
    const cpuSample = now - _prevCpuUsageAt >= 400
      ? sampleCpuMetrics(now)
      : { sysCpuPct: _lastSysCpuPct, procCpuPct: _lastProcCpuPct, procSingleCorePct: _lastProcCpuPct * Math.max(1, (os.cpus() || []).length || 1) };

    const cpus = os.cpus() || [];
    const cpuCount = Math.max(1, cpus.length || 1);
    const loadAvg = os.loadavg();
    const mem = process.memoryUsage();
    const heapStats = v8.getHeapStatistics();
    const sysTotal = os.totalmem();
    const sysFree = os.freemem();
    const sysUsed = Math.max(0, sysTotal - sysFree);
    const cgroupLimit = await readContainerMemLimit();

    let disk: { total: number; used: number; free: number; usedPct: number; path: string } | null = null;
    try {
      const targetPath = fs.existsSync(dataDir) ? dataDir : process.cwd();
      const stfs = await fs.promises.statfs(targetPath);
      const bSize = Number(stfs.bsize || 0);
      const total = Number(stfs.blocks || 0) * bSize;
      const free = Number(stfs.bavail || stfs.bfree || 0) * bSize;
      const used = Math.max(0, total - free);
      if (total > 0) {
        disk = {
          total,
          used,
          free,
          usedPct: Math.round((used / total) * 1000) / 10,
          path: targetPath,
        };
      }
    } catch {}

    const db = ctx.getDb() || {};
    const fixtures: any[] = Array.isArray(db.fixtures) ? db.fixtures : [];
    let doneFixtures = 0;
    let liveFixtures = 0;
    for (let i = 0; i < fixtures.length; i++) {
      const st = fixtures[i]?.status;
      if (st === "done") doneFixtures++;
      else if (st === "live") liveFixtures++;
    }
    const backupsBytes = backupsIndex.reduce((acc, b) => acc + Number(b?.sizeBytes || 0), 0);

    const poolStats = ctx.getPgPoolStats?.() || null;
    let pgDbSizeBytes: number | null = null;
    let pgActiveConns: number | null = null;
    if (ctx.getPgActive()) {
      try {
        const pgInfo = await Promise.race([
          ctx.pgQuery(
            `SELECT pg_database_size(current_database()) AS db_bytes, (SELECT count(*)::int FROM pg_stat_activity WHERE datname = current_database()) AS conns`
          ),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 1800)),
        ]);
        const row = pgInfo?.rows?.[0];
        if (row) {
          pgDbSizeBytes = Number(row.db_bytes || 0);
          pgActiveConns = Number(row.conns || 0);
        }
      } catch {}
    }

    const activeOpsList: Array<{ label: string; ageMs: number }> = [];
    for (const op of activeOps.values()) {
      activeOpsList.push({ label: op.label, ageMs: Math.max(0, now - op.startedAt) });
    }
    activeOpsList.sort((a, b) => b.ageMs - a.ageMs);

    const liveLag = loopMonitorTimer ? Math.max(0, now - lastLoopTickAt - 1000) : 0;
    const recentLag = now - maxRecentLoopLagAt <= 30_000 ? maxRecentLoopLagMs : 0;

    return {
      ok: 1,
      now,
      host: {
        hostname: os.hostname(),
        platform: os.platform(),
        type: os.type(),
        release: os.release(),
        arch: os.arch(),
        nodeVersion: process.version,
        pid: process.pid,
        appVersion: ctx.getAppVersion(),
        processUptimeSec: Math.round(process.uptime()),
        systemUptimeSec: Math.round(os.uptime()),
      },
      cpu: {
        model: String(cpus[0]?.model || "Unknown CPU").trim(),
        cores: cpuCount,
        speedMhz: Number(cpus[0]?.speed || 0),
        systemUsedPct: cpuSample.sysCpuPct,
        processUsedPct: cpuSample.procCpuPct,
        processSingleCorePct: cpuSample.procSingleCorePct,
        loadAvg: {
          m1: Math.round(loadAvg[0] * 100) / 100,
          m5: Math.round(loadAvg[1] * 100) / 100,
          m15: Math.round(loadAvg[2] * 100) / 100,
          m1Pct: Math.min(999, Math.round((loadAvg[0] / cpuCount) * 100)),
        },
      },
      memory: {
        system: {
          total: sysTotal,
          used: sysUsed,
          free: sysFree,
          usedPct: Math.round((sysUsed / Math.max(1, sysTotal)) * 1000) / 10,
        },
        container: cgroupLimit
          ? {
              limit: cgroupLimit,
              used: mem.rss,
              free: Math.max(0, cgroupLimit - mem.rss),
              usedPct: Math.round((mem.rss / cgroupLimit) * 1000) / 10,
            }
          : null,
        process: {
          rss: mem.rss,
          heapTotal: mem.heapTotal,
          heapUsed: mem.heapUsed,
          heapLimit: heapStats.heap_size_limit,
          heapUsedPct: Math.round((mem.heapUsed / Math.max(1, heapStats.heap_size_limit)) * 1000) / 10,
          heapFree: Math.max(0, heapStats.heap_size_limit - mem.heapUsed),
          external: mem.external,
          arrayBuffers: mem.arrayBuffers,
        },
      },
      disk,
      eventLoop: {
        lastLagMs: Math.round(lastLoopLagMs),
        maxRecentLagMs: Math.round(Math.max(lastLoopLagMs, recentLag, liveLag)),
        lastLagSnapshot: lastLagSnapshot.at ? lastLagSnapshot : null,
        lastSlowOp: lastSlowOp.label ? lastSlowOp : null,
        lastOp: lastOp.label ? lastOp : null,
        activeOps: activeOpsList.slice(0, 12),
      },
      app: {
        storage: ctx.getPgActive() ? "postgres" : "memory",
        runningMatches: ctx.getRunningCount?.() || 0,
        queuedMatches: ctx.getQueueLength?.() || 0,
        providersAuthBlocked: !!ctx.areAllProvidersAuthBlocked?.(now),
        teams: Array.isArray(db.teams) ? db.teams.length : 0,
        players: Array.isArray(db.players) ? db.players.length : 0,
        fixtures: fixtures.length,
        doneFixtures,
        liveFixtures,
        sessions: db.sessions && typeof db.sessions === "object" ? Object.keys(db.sessions).length : 0,
        incidentsOpen: getOpenCounts().open,
        incidentsTotal: incidents.length,
        backupsCount: backupsIndex.length,
        backupsBytes,
      },
      postgres: {
        active: ctx.getPgActive(),
        pool: poolStats ? { ...poolStats, max: 13 } : null,
        dbSizeBytes: pgDbSizeBytes,
        activeConnections: pgActiveConns,
      },
      history: _serverHistory.slice(-SERVER_HISTORY_MAX),
    };
  }

  function sampleLoopLag() {
    const now = Date.now();
    const lag = Math.max(0, now - lastLoopTickAt - 1000);
    lastLoopTickAt = now;
    lastLoopLagMs = lag;
    _loopTickCount++;
    if (_loopTickCount % 5 === 0) {
      const cpuS = sampleCpuMetrics(now);
      const mem = process.memoryUsage();
      _serverHistory.push({
        at: now,
        sysCpu: cpuS.sysCpuPct,
        procCpu: cpuS.procCpuPct,
        heapMb: Math.round(mem.heapUsed / 1048576),
        rssMb: Math.round(mem.rss / 1048576),
        lagMs: Math.round(lag),
      });
      if (_serverHistory.length > SERVER_HISTORY_MAX) {
        _serverHistory.shift();
      }
    }
    if (lag >= 500) {
      const act = formatActiveOpsSummary(now);
      const recent = lastSlowOp.label && now - lastSlowOp.endedAt <= 15_000
        ? `${lastSlowOp.label}(${lastSlowOp.durationMs}мс)`
        : (lastOp.label && now - lastOp.endedAt <= 15_000 ? `${lastOp.label}(${lastOp.durationMs}мс)` : "");
      if (lag >= lastLagSnapshot.lagMs || now - lastLagSnapshot.at > 30_000) {
        lastLagSnapshot = { lagMs: Math.round(lag), at: now, activeLabel: act, lastLabel: recent };
      }
      if (lag >= 2000 && now - lastLagWarnAt >= 5000) {
        lastLagWarnAt = now;
        const mem = process.memoryUsage();
        console.warn(
          `[EventLoopLag] ${Math.round(lag)}ms heap=${Math.round(mem.heapUsed / 1048576)}MB rss=${Math.round(mem.rss / 1048576)}MB active=${act || "-"} last=${recent || "-"}`
        );
      }
    }
    if (lag >= maxRecentLoopLagMs || now - maxRecentLoopLagAt > 30_000) {
      maxRecentLoopLagMs = lag;
      maxRecentLoopLagAt = now;
    }
  }

  function getRuntimeDiag(): Record<string, any> {
    const mem = process.memoryUsage();
    const now = Date.now();
    const liveLag = loopMonitorTimer ? Math.max(0, now - lastLoopTickAt - 1000) : 0;
    const recentLag = now - maxRecentLoopLagAt <= 30_000 ? maxRecentLoopLagMs : 0;
    const loopLagMs = Math.max(lastLoopLagMs, recentLag, liveLag);
    const poolStats = ctx.getPgPoolStats?.();
    const out: Record<string, any> = {
      evLoopLagMs: Math.round(loopLagMs),
      heapMb: Math.round(mem.heapUsed / 1048576),
      rssMb: Math.round(mem.rss / 1048576),
      ...(poolStats ? { pgTotal: poolStats.total, pgIdle: poolStats.idle, pgWaiting: poolStats.waiting } : {}),
    };
    const act = formatActiveOpsSummary(now) || (now - lastLagSnapshot.at <= 30_000 ? lastLagSnapshot.activeLabel : "");
    const recent = (lastSlowOp.label && now - lastSlowOp.endedAt <= 30_000)
      ? `${lastSlowOp.label}(${lastSlowOp.durationMs}мс)`
      : (now - lastLagSnapshot.at <= 30_000 ? lastLagSnapshot.lastLabel : "");
    if (act && (loopLagMs >= 200 || activeOps.size > 0)) out.activeOp = act;
    if (recent && loopLagMs >= 200) out.lastOp = recent;
    return out;
  }

  const metrics = {
    startedAt: Date.now(),
    login: {
      attempts: 0,
      success: 0,
      errors: 0,
      hangs: 0,
      tgAuthAttempts: 0,
      tgAuthErrors: 0,
      tgAuthHangs: 0,
      totalMs: 0,
      lastErrorAt: 0,
      lastHangAt: 0,
    },
    api: {
      requests: 0,
      errors5xx: 0,
      slowRequests: 0,
    },
    boot: {
      watchdogs: 0,
      scriptErrors: 0,
      jsErrors: 0,
    },
  };

  let _settingsCache: { at: number; val: StabilitySettings } | null = null;
  function invalidateSettingsCache() {
    _settingsCache = null;
  }

  function getSettings(): StabilitySettings {
    const now = Date.now();
    if (_settingsCache && now - _settingsCache.at < 2000) return _settingsCache.val;
    const db = ctx.getDb();
    const raw = (db?.settings?.stability && typeof db.settings.stability === "object") ? db.settings.stability : {};
    const sec = ctx.readSecretsFile?.() || {};
    const envChat = String(process.env.ADMIN_TG_CHAT_ID || "").trim();
    const secChat = String(sec.alertChatIds || sec.adminTgChatId || "").trim();
    const minSev: IncidentSeverity = ["warn", "error", "critical"].includes(raw.minSeverity) ? raw.minSeverity : "error";
    const val: StabilitySettings = {
      alertsEnabled: raw.alertsEnabled !== false,
      alertChatIds: String(raw.alertChatIds ?? (secChat || envChat || "")).trim(),
      minSeverity: minSev,
      cooldownSec: Math.max(30, Math.min(86400, Number(raw.cooldownSec) || DEFAULT_STABILITY_SETTINGS.cooldownSec)),
      hangThresholdMs: Math.max(3000, Math.min(60000, Number(raw.hangThresholdMs) || DEFAULT_STABILITY_SETTINGS.hangThresholdMs)),
      fallbackToChannel: !!raw.fallbackToChannel,
      autoBackupPreTour: raw.autoBackupPreTour !== false,
      autoBackupPreUpdate: raw.autoBackupPreUpdate !== false,
      maxBackupsKeep: Math.max(5, Math.min(100, Math.round(Number(raw.maxBackupsKeep) || DEFAULT_STABILITY_SETTINGS.maxBackupsKeep))),
    };
    _settingsCache = { at: now, val };
    return val;
  }

  function resolveAlertTargets(preloadedSettings?: StabilitySettings): { token: string; chatIds: string[] } {
    const st = preloadedSettings || getSettings();
    const sec = ctx.readSecretsFile?.() || {};
    const envChat = String(process.env.ADMIN_TG_CHAT_ID || "").trim();
    const secChat = String(sec.alertChatIds || sec.adminTgChatId || "").trim();
    let chatIds = parseChatIdsList(st.alertChatIds || secChat || envChat);
    if (!chatIds.length && st.fallbackToChannel) {
      const ch = String(ctx.getTgChat?.() || "").trim();
      if (ch) chatIds = [ch];
    }
    const token = String(ctx.getPersonalBotToken?.() || ctx.getTgToken?.() || "").trim();
    return { token, chatIds };
  }

  const LEGACY_GEN_CATEGORIES = new Set(["stuck_generating", "queue_stalled", "all_ai_keys_blocked", "generation_failed", "generation_fallback", "ai_temporary_cooldown", "ai_quota_or_auth", "squad_missing_players"]);

  function isLegacyGenerationIncident(inc: any): boolean {
    if (!inc) return false;
    if (inc.source === "generation") return true;
    const fp = String(inc.fingerprint || "");
    if (fp.startsWith("gen:") || fp.startsWith("wd:stuck_gen:") || fp === "wd:queue_stalled") return true;
    if (LEGACY_GEN_CATEGORIES.has(String(inc.category || ""))) return true;
    return false;
  }

  function loadDiskIncidents() {
    if (ctx.disableDiskIO) return;
    try {
      if (!fs.existsSync(incidentsFile)) return;
      const parsed = JSON.parse(fs.readFileSync(incidentsFile, "utf8"));
      if (Array.isArray(parsed?.incidents)) {
        const filtered: StabilityIncident[] = [];
        for (const inc of parsed.incidents.slice(0, MAX_INCIDENTS)) {
          if (isLegacyGenerationIncident(inc)) continue;
          filtered.push(inc);
        }
        incidents = filtered;
      }
    } catch (err: any) {
      console.warn("[Stability] Failed to load monitor_incidents.json:", err?.message || err);
    }
  }

  let diskIncidentsTimer: ReturnType<typeof setTimeout> | null = null;
  let diskIncidentsWriteChain: Promise<void> = Promise.resolve();
  function saveDiskIncidentsSoon() {
    if (ctx.disableDiskIO || process.env.NODE_ENV === "test") return;
    if (diskIncidentsTimer) return;
    diskIncidentsTimer = setTimeout(() => {
      diskIncidentsTimer = null;
      const payload = JSON.stringify({ updatedAt: Date.now(), incidents: incidents.slice(0, MAX_INCIDENTS) });
      diskIncidentsWriteChain = diskIncidentsWriteChain.then(async () => {
        try {
          await fs.promises.mkdir(dataDir, { recursive: true });
          await fs.promises.writeFile(incidentsFile + ".tmp", payload);
          await fs.promises.rename(incidentsFile + ".tmp", incidentsFile);
        } catch (err: any) {
          console.warn("[Stability] Failed to persist monitor_incidents.json:", err?.message || err);
        }
      });
    }, 350);
    diskIncidentsTimer.unref?.();
  }

  function loadDiskBackupsIndex() {
    if (ctx.disableDiskIO) return;
    try {
      if (!fs.existsSync(backupsIndexFile)) return;
      const parsed = JSON.parse(fs.readFileSync(backupsIndexFile, "utf8"));
      if (Array.isArray(parsed)) {
        backupsIndex = parsed.filter((b) => b && SAFE_BACKUP_ID_RE.test(String(b.id || "")));
      }
    } catch (err: any) {
      console.warn("[Stability] Failed to load backups index:", err?.message || err);
    }
  }

  let diskIndexWriteChain: Promise<void> = Promise.resolve();
  function saveDiskBackupsIndex() {
    if (ctx.disableDiskIO || process.env.NODE_ENV === "test") return;
    const payload = JSON.stringify(backupsIndex, null, 2);
    diskIndexWriteChain = diskIndexWriteChain.then(async () => {
      try {
        await fs.promises.mkdir(backupsDir, { recursive: true });
        await fs.promises.writeFile(backupsIndexFile + ".tmp", payload);
        await fs.promises.rename(backupsIndexFile + ".tmp", backupsIndexFile);
      } catch (e: any) {
        console.error("[Stability] save index failed:", e?.message || e);
      }
    });
  }

  loadDiskIncidents();
  loadDiskBackupsIndex();

  async function ensureStabilityTables() {
    if (!ctx.getPgActive()) return;
    try {
      await ctx.pgQuery(`
        CREATE TABLE IF NOT EXISTS monitor_incidents (
          id text PRIMARY KEY,
          fingerprint text UNIQUE NOT NULL,
          severity text NOT NULL,
          source text NOT NULL,
          category text NOT NULL,
          last_at bigint NOT NULL,
          status text NOT NULL,
          data jsonb NOT NULL
        )
      `);
      await ctx.pgQuery(`CREATE INDEX IF NOT EXISTS monitor_incidents_last_idx ON monitor_incidents (last_at DESC)`);
      await ctx.pgQuery(`
        CREATE TABLE IF NOT EXISTS db_backups (
          id text PRIMARY KEY,
          created_at bigint NOT NULL,
          trigger_type text NOT NULL,
          reason text NOT NULL,
          meta jsonb NOT NULL,
          size_bytes integer NOT NULL,
          payload bytea NOT NULL
        )
      `);
      await ctx.pgQuery(`CREATE INDEX IF NOT EXISTS db_backups_created_idx ON db_backups (created_at DESC)`);
    } catch (e: any) {
      console.error("[Stability] ensureStabilityTables error:", e?.message || e);
    }
  }

  function persistIncidentToPg(inc: StabilityIncident, force = false): Promise<void> | void {
    if (!ctx.getPgActive()) return;
    const fp = inc.fingerprint;
    const now = Date.now();
    if (!force) {
      if (incidentPersistActive >= INCIDENT_PG_MAX_CONCURRENT) return;
      if (incidentPersistInFlight.has(fp)) return;
      const poolStats = ctx.getPgPoolStats?.();
      if (poolStats && ((poolStats.total >= 10 && poolStats.idle === 0) || poolStats.waiting > 0)) return;
      const prevAt = incidentPersistLastAt.get(fp) || 0;
      if (prevAt && now - prevAt < INCIDENT_PG_COOLDOWN_MS) return;
    } else if (incidentPersistActive >= INCIDENT_PG_FORCE_MAX_CONCURRENT) {
      return;
    }

    if (incidentPersistLastAt.size > 500) {
      for (const [k, t] of incidentPersistLastAt) {
        if (now - t > 60_000) incidentPersistLastAt.delete(k);
      }
    }
    incidentPersistLastAt.set(fp, now);
    incidentPersistInFlight.add(fp);
    incidentPersistActive++;
    return ctx.pgQuery(
      `INSERT INTO monitor_incidents (id, fingerprint, severity, source, category, last_at, status, data)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
       ON CONFLICT (fingerprint) DO UPDATE SET
         id = EXCLUDED.id,
         severity = EXCLUDED.severity,
         source = EXCLUDED.source,
         category = EXCLUDED.category,
         last_at = EXCLUDED.last_at,
         status = EXCLUDED.status,
         data = EXCLUDED.data`,
      [inc.id, inc.fingerprint, inc.severity, inc.source, inc.category, inc.lastAt, inc.status, JSON.stringify(inc)]
    )
      .catch((e: any) => console.error("[Stability] pg save incident:", e?.message || e))
      .finally(() => {
        incidentPersistInFlight.delete(fp);
        incidentPersistActive = Math.max(0, incidentPersistActive - 1);
      });
  }

  async function syncFromPgOnReady() {
    if (!ctx.getPgActive()) return;
    await ensureStabilityTables();
    try {
      const rInc = await ctx.pgQuery(`SELECT data FROM monitor_incidents ORDER BY last_at DESC LIMIT $1`, [MAX_INCIDENTS]);
      if (Array.isArray(rInc?.rows) && rInc.rows.length > 0) {
        const byFp = new Map<string, StabilityIncident>();
        for (const item of rInc.rows.map((x: any) => x.data).filter(Boolean)) {
          if (item?.fingerprint && !isLegacyGenerationIncident(item)) byFp.set(item.fingerprint, item);
        }
        for (const localItem of incidents) {
          if (!localItem?.fingerprint || isLegacyGenerationIncident(localItem)) continue;
          const prev = byFp.get(localItem.fingerprint);
          if (!prev || localItem.lastAt > prev.lastAt) byFp.set(localItem.fingerprint, localItem);
        }
        incidents = Array.from(byFp.values())
          .sort((a, b) => b.lastAt - a.lastAt)
          .slice(0, MAX_INCIDENTS);
        saveDiskIncidentsSoon();
      } else if (incidents.length > 0) {
        for (const inc of incidents.slice(0, 60)) {
          await persistIncidentToPg(inc, true);
        }
      }
    } catch (e: any) {
      console.error("[Stability] pg load incidents:", e?.message || e);
    }

    try {
      const rBak = await ctx.pgQuery(`SELECT id, meta, size_bytes FROM db_backups ORDER BY created_at DESC LIMIT 120`);
      if (Array.isArray(rBak?.rows)) {
        const byId = new Map<string, BackupRecord>();
        for (const row of rBak.rows) {
          const m = row.meta;
          if (!m || !SAFE_BACKUP_ID_RE.test(String(row.id || ""))) continue;
          const fp = safeResolveWithinDir(backupsDir, m.filename || `${row.id}.json.gz`);
          byId.set(row.id, {
            ...m,
            id: row.id,
            sizeBytes: Number(row.size_bytes || m.sizeBytes || 0),
            storedInPg: true,
            storedOnDisk: !!(fp && fs.existsSync(fp)),
          });
        }
        for (const localBak of backupsIndex) {
          if (!localBak?.id) continue;
          const fp = safeResolveWithinDir(backupsDir, localBak.filename || `${localBak.id}.json.gz`);
          const existsDisk = !!(fp && fs.existsSync(fp));
          if (byId.has(localBak.id)) {
            byId.get(localBak.id)!.storedOnDisk = existsDisk;
          } else if (existsDisk) {
            byId.set(localBak.id, { ...localBak, storedOnDisk: true, storedInPg: false });
          }
        }
        backupsIndex = Array.from(byId.values()).sort((a, b) => b.createdAt - a.createdAt);
        saveDiskBackupsIndex();
      }
    } catch (e: any) {
      console.error("[Stability] pg load backups:", e?.message || e);
    }
  }

  function formatIncidentTelegramHtml(inc: StabilityIncident): string {
    const sevIcon = inc.severity === "critical" ? "🚨" : inc.severity === "error" ? "⚠️" : "🟡";
    const sevLabel = inc.severity === "critical" ? "КРИТИЧНО" : inc.severity === "error" ? "ОШИБКА" : "ПРЕДУПРЕЖДЕНИЕ";
    const srcMap: Record<IncidentSource, string> = {
      auth: "Вход / авторизация",
      frontend: "Фронтенд (браузер)",
      backend: "Бэкенд / API",
      database: "База данных",
      watchdog: "Сторожевой таймер",
    };
    const esc = ctx.esc;
    const lines: string[] = [
      `${sevIcon} <b>[${sevLabel}] ${esc(inc.title)}</b>`,
      `Источник: <b>${esc(srcMap[inc.source] || inc.source)}</b> · <code>${esc(inc.category)}</code>`,
    ];
    if (inc.message) lines.push(`Причина: <i>${esc(inc.message)}</i>`);
    if (inc.count > 1) lines.push(`Повторений: <b>${inc.count}</b>`);
    const det = inc.details || {};
    const metaBits: string[] = [];
    if (det.fixtureLabel) metaBits.push(`Матч: ${det.fixtureLabel}`);
    if (det.teamName) metaBits.push(`Клуб: ${det.teamName}`);
    if (det.endpoint) metaBits.push(`API: ${det.endpoint}`);
    if (det.page) metaBits.push(`Экран: ${det.page}`);
    if (det.actor) metaBits.push(`Пользователь: ${det.actor}`);
    if (det.ms) metaBits.push(`Задержка: ${det.ms} мс`);
    if (det.evLoopLagMs !== undefined && Number(det.evLoopLagMs) >= 200) metaBits.push(`Loop: ${det.evLoopLagMs} мс`);
    if (det.heapMb !== undefined || det.rssMb !== undefined) metaBits.push(`RAM: ${det.heapMb ?? "?"}/${det.rssMb ?? "?"} МБ`);
    if (det.pgTotal !== undefined) metaBits.push(`PG: ${det.pgTotal}/${det.pgIdle ?? 0}/${det.pgWaiting ?? 0}`);
    if (det.activeOp) metaBits.push(`Активно: ${det.activeOp}`);
    if (det.lastOp) metaBits.push(`Посл.: ${det.lastOp}`);
    if (metaBits.length) lines.push(esc(metaBits.join(" · ")));
    const site = ctx.getSiteUrl?.();
    if (site) lines.push(`🛠 Админка: ${esc(site)}/#/admin`);
    return lines.join("\n");
  }

  async function processAlertQueue() {
    if (alertWorkerRunning) return;
    alertWorkerRunning = true;
    try {
      while (alertQueue.length > 0) {
        const inc = alertQueue.shift()!;
        const { token, chatIds } = resolveAlertTargets();
        if (!token || !chatIds.length) continue;
        const msg = formatIncidentTelegramHtml(inc);
        for (const cid of chatIds) {
          try {
            await ctx.sendTelegramDirectMessage(token, cid, msg, "HTML");
          } catch (e: any) {
            console.warn("[Stability TG alert]", cid, e?.message || e);
          }
        }
      }
    } finally {
      alertWorkerRunning = false;
    }
  }

  function maybeScheduleAlert(inc: StabilityIncident) {
    const st = getSettings();
    if (!st.alertsEnabled) return;
    if (SEVERITY_RANK[inc.severity] < SEVERITY_RANK[st.minSeverity]) return;
    if (inc.status === "ack" || inc.status === "resolved") return;
    const { token, chatIds } = resolveAlertTargets();
    if (!token || !chatIds.length) return;
    const now = Date.now();
    if (inc.lastAlertAt && now - inc.lastAlertAt < st.cooldownSec * 1000) return;
    inc.lastAlertAt = now;
    if (!alertQueue.some((x) => x.fingerprint === inc.fingerprint)) {
      alertQueue.push(inc);
      void processAlertQueue();
    }
  }

  function recordIncident(input: {
    severity: IncidentSeverity;
    source: IncidentSource;
    category: string;
    title: string;
    message: string;
    fingerprint?: string;
    details?: Record<string, any>;
    actor?: string;
    page?: string;
    endpoint?: string;
    skipAlert?: boolean;
  }): StabilityIncident {
    const now = Date.now();
    const safeMsg = redactSensitiveText(input.message || input.title, 450);
    const safeTitle = redactSensitiveText(input.title || input.category, 140);
    const safeCategory = String(input.category || "error").replace(/[^a-zA-Z0-9_.:-]/g, "_").slice(0, 64);
    const fp = String(input.fingerprint || `${input.source}:${safeCategory}:${safeMsg.slice(0, 80)}`).slice(0, 180);
    const det = sanitizeJsonDetails(input.details || {});

    const occ: IncidentOccurrence = {
      at: now,
      message: safeMsg,
      ...(input.actor ? { actor: redactSensitiveText(input.actor, 80) } : {}),
      ...(input.page ? { page: redactSensitiveText(input.page, 80) } : {}),
      ...(input.endpoint ? { endpoint: redactSensitiveText(input.endpoint, 80) } : {}),
      ...(det?.detail ? { detail: redactSensitiveText(det.detail, 140) } : {}),
    };

    let existing = incidents.find((x) => x.fingerprint === fp);
    if (existing) {
      const wasResolved = existing.status === "resolved";
      if (existing.category !== safeCategory) {
        existing.category = safeCategory;
        existing.severity = input.severity;
      } else if (SEVERITY_RANK[input.severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = input.severity;
      }
      existing.title = safeTitle;
      existing.message = safeMsg;
      existing.details = { ...existing.details, ...det };
      existing.count = (existing.count || 1) + 1;
      existing.lastAt = now;
      if (wasResolved) {
        existing.status = "open";
        existing.resolvedAt = undefined;
      }
      existing.occurrences = [occ, ...(existing.occurrences || [])].slice(0, 10);
      incidents = [existing, ...incidents.filter((x) => x.fingerprint !== fp)];
    } else {
      existing = {
        id: "inc_" + ctx.uid(),
        fingerprint: fp,
        severity: input.severity,
        source: input.source,
        category: safeCategory,
        title: safeTitle,
        message: safeMsg,
        details: det,
        count: 1,
        status: "open",
        firstAt: now,
        lastAt: now,
        lastAlertAt: 0,
        occurrences: [occ],
      };
      incidents.unshift(existing);
      if (incidents.length > MAX_INCIDENTS) incidents.length = MAX_INCIDENTS;
    }

    saveDiskIncidentsSoon();
    persistIncidentToPg(existing);
    if (!input.skipAlert) {
      maybeScheduleAlert(existing);
    }
    return existing;
  }

  function resolveIncidentByFingerprint(fp: string): boolean {
    const inc = incidents.find((x) => x.fingerprint === fp && x.status !== "resolved");
    if (!inc) return false;
    inc.status = "resolved";
    inc.resolvedAt = Date.now();
    saveDiskIncidentsSoon();
    persistIncidentToPg(inc, true);
    return true;
  }

  function recordDatabaseError(contextLabel: string, err: any) {
    const msg = redactSensitiveText(err?.message || err || "Ошибка БД", 300);
    recordIncident({
      severity: "critical",
      source: "database",
      category: "db_error",
      title: `Ошибка базы данных (${contextLabel})`,
      message: msg,
      fingerprint: `db:${contextLabel}:${msg.slice(0, 60)}`,
      details: { context: contextLabel, ...getRuntimeDiag() },
    });
  }

  function recordProcessError(kind: "uncaughtException" | "unhandledRejection", err: any) {
    const msg = redactSensitiveText(err?.message || err || kind, 350);
    const stack = redactSensitiveText(err?.stack || "", 450);
    recordIncident({
      severity: "critical",
      source: "backend",
      category: kind,
      title: `Непойманная ошибка сервера (${kind})`,
      message: msg,
      fingerprint: `proc:${kind}:${msg.slice(0, 60)}`,
      details: { stack },
    });
  }

  function requestMonitorMiddleware(req: Request, res: Response, next: NextFunction) {
    if (!req.path.startsWith("/api/")) return next();
    if (req.path.startsWith("/api/live/") || req.path === "/api/client-error" || req.path === "/api/presence/ping" || req.path === "/api/health") {
      return next();
    }
    const start = Date.now();
    const isLoginPath = req.path === "/api/login";
    const isTgAuthPath = req.path === "/api/auth/telegram";
    if (isLoginPath) metrics.login.attempts++;
    if (isTgAuthPath) metrics.login.tgAuthAttempts++;
    metrics.api.requests++;

    const opTok = beginTrackedOp(`HTTP ${req.method} ${req.path}`);
    let opClosed = false;
    const closeOp = () => {
      if (opClosed) return;
      opClosed = true;
      endTrackedOp(opTok);
    };
    res.on("close", closeOp);

    res.on("finish", () => {
      closeOp();
      const ms = Date.now() - start;
      const status = res.statusCode || 200;
      const st = getSettings();
      const actorInfo = (req as any).me
        ? ((req as any).me.role === "admin" ? "admin" : ((req as any).me.teamName || (req as any).me.teamId || "club"))
        : ((req as any).__verifiedTgAuth?.verified && (req as any).__verifiedTgAuth?.tgId ? `tg:${(req as any).__verifiedTgAuth.tgId}` : "guest");

      if (isLoginPath) {
        metrics.login.totalMs += ms;
        if (status >= 200 && status < 400) metrics.login.success++;
        else if (status >= 500) metrics.login.errors++;
      } else if (isTgAuthPath && status >= 500) {
        metrics.login.tgAuthErrors++;
      }

      if (status >= 500) {
        metrics.api.errors5xx++;
        recordIncident({
          severity: isLoginPath || isTgAuthPath ? "critical" : "error",
          source: isLoginPath || isTgAuthPath ? "auth" : "backend",
          category: "http_5xx",
          title: `Ошибка сервера ${status} на ${req.method} ${req.path}`,
          message: `HTTP ${status} (${ms} мс)`,
          fingerprint: `http5xx:${req.method}:${req.path}:${status}`,
          endpoint: `${req.method} ${req.path}`,
          actor: String(actorInfo),
          details: { status, ms, endpoint: req.path, ...getRuntimeDiag() },
        });
        return;
      }

      const slowLimit = (isLoginPath || isTgAuthPath) ? Math.min(st.hangThresholdMs, 4500) : st.hangThresholdMs;
      if (ms >= slowLimit) {
        metrics.api.slowRequests++;
        if (isLoginPath) {
          metrics.login.hangs++;
          metrics.login.lastHangAt = Date.now();
        } else if (isTgAuthPath) {
          metrics.login.tgAuthHangs++;
        }
        recordIncident({
          severity: isLoginPath || isTgAuthPath ? "error" : "warn",
          source: isLoginPath || isTgAuthPath ? "auth" : "backend",
          category: isLoginPath || isTgAuthPath ? "login_slow_server" : "slow_api",
          title: isLoginPath || isTgAuthPath
            ? `Зависание входа на сервере (${req.path})`
            : `Медленный ответ API (${req.path})`,
          message: `Запрос выполнялся ${ms} мс (порог ${slowLimit} мс)`,
          fingerprint: `slow:${req.method}:${req.path}`,
          endpoint: `${req.method} ${req.path}`,
          actor: String(actorInfo),
          details: { status, ms, thresholdMs: slowLimit, endpoint: req.path, ...getRuntimeDiag() },
        });
      }
    });

    next();
  }

  function runWatchdogTick() {
    try {
      const now = Date.now();
      // Keep silent reclamation of orphaned/hung local match jobs without logging them into Stability.
      ctx.reclaimStaleMatches?.(now);
    } catch (e: any) {
      console.error("[Stability watchdog]", e?.message || e);
    }
  }

  let watchdogStartTimer: ReturnType<typeof setTimeout> | null = null;
  let watchdogIntervalTimer: ReturnType<typeof setInterval> | null = null;

  function startWatchdog() {
    if (!loopMonitorTimer) {
      lastLoopTickAt = Date.now();
      loopMonitorTimer = setInterval(sampleLoopLag, 1000);
      loopMonitorTimer.unref?.();
    }
    if (watchdogStartTimer || watchdogIntervalTimer) return;
    watchdogStartTimer = setTimeout(() => {
      watchdogStartTimer = null;
      runWatchdogTick();
    }, 60e3);
    watchdogStartTimer.unref?.();
    watchdogIntervalTimer = setInterval(runWatchdogTick, 120e3);
    watchdogIntervalTimer.unref?.();
  }

  function stopWatchdog() {
    if (loopMonitorTimer) {
      clearInterval(loopMonitorTimer);
      loopMonitorTimer = null;
    }
    if (watchdogStartTimer) {
      clearTimeout(watchdogStartTimer);
      watchdogStartTimer = null;
    }
    if (watchdogIntervalTimer) {
      clearInterval(watchdogIntervalTimer);
      watchdogIntervalTimer = null;
    }
  }

  async function buildSnapshotPayload(opts: {
    id: string;
    createdAt: number;
    triggerType: BackupTriggerType;
    reason: string;
    includeMatches: boolean;
  }) {
    const db = ctx.getDb();
    const rawDb = db && typeof db === "object" ? db : {};
    const dbCopy: any = {};
    for (const [k, v] of Object.entries(rawDb)) {
      if (k === "aiHistory" || k === "llmlog") {
        dbCopy[k] = Array.isArray(v) ? v.slice(-25) : v;
      } else {
        dbCopy[k] = v;
      }
    }

    const matchesObj: Record<string, any> = {};
    let matchesCount = 0;
    if (opts.includeMatches) {
      try {
        const mdir = ctx.getMatchesDir();
        if (mdir) {
          const files = (await fs.promises.readdir(mdir).catch(() => [] as string[])).filter((f) => f.endsWith(".json"));
          for (let i = 0; i < files.length; i++) {
            const file = files[i];
            const fp = safeResolveWithinDir(mdir, file);
            if (!fp) continue;
            try {
              const rawText = await fs.promises.readFile(fp, "utf8");
              const parsed = JSON.parse(rawText);
              const mid = file.slice(0, -5);
              matchesObj[mid] = parsed;
              matchesCount++;
            } catch (err: any) {
              console.warn("[Stability] Skipping unreadable match file during backup:", err?.message || err);
            }
            if ((i + 1) % 16 === 0) await new Promise<void>((r) => setImmediate(r));
          }
        }
      } catch (err: any) {
        console.warn("[Stability] Failed to scan matches directory during backup:", err?.message || err);
      }
    }

    const fixtures = Array.isArray(rawDb.fixtures) ? rawDb.fixtures : [];
    const payload = {
      formatVersion: 1,
      id: opts.id,
      createdAt: opts.createdAt,
      appVersion: ctx.getAppVersion(),
      season: ctx.S(),
      triggerType: opts.triggerType,
      reason: opts.reason,
      counts: {
        teams: Array.isArray(rawDb.teams) ? rawDb.teams.length : 0,
        players: Array.isArray(rawDb.players) ? rawDb.players.length : 0,
        fixtures: fixtures.length,
        doneFixtures: fixtures.filter((f: any) => f?.status === "done").length,
        matchesCount,
      },
      db: dbCopy,
      codeReg: ctx.getCodeReg?.() || { clubs: {} },
      ...(opts.includeMatches ? { matches: matchesObj } : {}),
    };
    return payload;
  }

  async function pruneBackupsIfNeeded() {
    const st = getSettings();
    const maxKeep = st.maxBackupsKeep || 30;
    const autoList = backupsIndex.filter((b) => b.triggerType === "pre_tour" || b.triggerType === "pre_update");
    if (autoList.length <= maxKeep) return;
    const toRemove = autoList.slice(maxKeep);
    for (const b of toRemove) {
      await deleteBackupById(b.id, { silent: true });
    }
  }

  async function createBackup(opts: {
    triggerType: BackupTriggerType;
    reason: string;
    dedupKey?: string;
    dedupWindowMs?: number;
    includeMatches?: boolean;
  }): Promise<BackupRecord | null> {
    const db = ctx.getDb();
    if (!db || db._wipedEmpty) {
      if (opts.triggerType !== "manual") return null;
    }
    const now = Date.now();
    if (opts.dedupKey && opts.dedupWindowMs && opts.dedupWindowMs > 0) {
      const existing = backupsIndex.find((b) => b.dedupKey === opts.dedupKey && now - b.createdAt < opts.dedupWindowMs!);
      if (existing) return existing;
    }

    if (backupInFlight) {
      try {
        await backupInFlight;
      } catch (err: any) {
        console.warn("[Stability] Previous backup task failed:", err?.message || err);
      }
    }

    const run = async (): Promise<BackupRecord | null> => {
      const opTok = beginTrackedOp(`backup:${opts.triggerType}`);
      try {
      const tBak0 = Date.now();
      const stamp = new Date(now).toISOString().replace(/[:.]/g, "-").slice(0, 19);
      const rand = crypto.randomBytes(3).toString("hex");
      const id = `bak_${stamp}_${opts.triggerType}_${rand}`;
      const filename = `${id}.json.gz`;

      const snapshotObj = await buildSnapshotPayload({
        id,
        createdAt: now,
        triggerType: opts.triggerType,
        reason: redactSensitiveText(opts.reason || opts.triggerType, 160),
        includeMatches: !!opts.includeMatches,
      });

      await new Promise<void>((resolve) => setImmediate(resolve));
      const tStr0 = Date.now();
      const jsonBuf = Buffer.from(JSON.stringify(snapshotObj), "utf8");
      const strMs = Date.now() - tStr0;
      if (strMs >= 300) {
        console.warn(`[Stability] Slow backup JSON.stringify (${opts.triggerType}): ${strMs}ms (${Math.round(jsonBuf.length / 1024)}KB)`);
      }
      const gzBuf = await new Promise<Buffer>((resolve, reject) => {
        zlib.gzip(jsonBuf, { level: 4 }, (err, out) => (err ? reject(err) : resolve(out)));
      });
      const totalPrepMs = Date.now() - tBak0;
      if (totalPrepMs >= 1000) {
        console.warn(`[Stability] Backup prep (${opts.triggerType}) took ${totalPrepMs}ms`);
      }

      let storedOnDisk = false;
      const targetPath = safeResolveWithinDir(backupsDir, filename);
      if (targetPath && process.env.NODE_ENV !== "test") {
        try {
          await fs.promises.mkdir(backupsDir, { recursive: true });
          await fs.promises.writeFile(targetPath + ".tmp", gzBuf);
          await fs.promises.rename(targetPath + ".tmp", targetPath);
          storedOnDisk = true;
        } catch (e: any) {
          console.error("[Stability] backup disk write failed:", e?.message || e);
        }
      }

      let storedInPg = false;
      const rec: BackupRecord = {
        id,
        createdAt: now,
        appVersion: snapshotObj.appVersion,
        season: snapshotObj.season,
        triggerType: opts.triggerType,
        reason: snapshotObj.reason,
        ...(opts.dedupKey ? { dedupKey: opts.dedupKey } : {}),
        sizeBytes: gzBuf.length,
        compressed: true,
        includesMatches: !!opts.includeMatches,
        counts: snapshotObj.counts,
        filename,
        storedOnDisk,
        storedInPg: false,
      };

      if (ctx.getPgActive()) {
        try {
          await ensureStabilityTables();
          await ctx.pgQuery(
            `INSERT INTO db_backups (id, created_at, trigger_type, reason, meta, size_bytes, payload)
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)
             ON CONFLICT (id) DO UPDATE SET meta = EXCLUDED.meta, size_bytes = EXCLUDED.size_bytes, payload = EXCLUDED.payload`,
            [id, now, opts.triggerType, rec.reason, JSON.stringify(rec), gzBuf.length, gzBuf]
          );
          storedInPg = true;
          rec.storedInPg = true;
        } catch (e: any) {
          console.error("[Stability] backup PG write failed:", e?.message || e);
        }
      }

      backupsIndex.unshift(rec);
      saveDiskBackupsIndex();
      await pruneBackupsIfNeeded();
      return rec;
      } finally {
        endTrackedOp(opTok);
      }
    };

    const p = run().finally(() => {
      if (backupInFlight === p) backupInFlight = null;
    });
    backupInFlight = p;
    return p;
  }

  async function ensurePreTourBackup(tourKey: string, label: string): Promise<BackupRecord | null> {
    const st = getSettings();
    if (!st.autoBackupPreTour) return null;
    const now = Date.now();
    const last = tourDedupMap.get(tourKey) || 0;
    const windowMs = 30 * 60 * 1000;
    if (last && now - last < windowMs) return null;
    tourDedupMap.set(tourKey, now);
    try {
      return await createBackup({
        triggerType: "pre_tour",
        reason: `Перед туром: ${label}`,
        dedupKey: `tour:${tourKey}`,
        dedupWindowMs: windowMs,
        includeMatches: false,
      });
    } catch (e: any) {
      console.error("[Stability] ensurePreTourBackup failed:", e?.message || e);
      return null;
    }
  }

  async function ensurePreUpdateBackup(updateKey: string, label: string, opts: { forceEvenIfDisabled?: boolean; includeMatches?: boolean; dedupWindowMs?: number } = {}): Promise<BackupRecord | null> {
    const st = getSettings();
    if (!opts.forceEvenIfDisabled && !st.autoBackupPreUpdate) return null;
    const now = Date.now();
    const dedupMs = opts.dedupWindowMs ?? 20_000;
    const last = updateDedupMap.get(updateKey) || 0;
    if (last && now - last < dedupMs) return null;
    updateDedupMap.set(updateKey, now);
    try {
      return await createBackup({
        triggerType: "pre_update",
        reason: `Перед обновлением: ${label}`,
        dedupKey: `upd:${updateKey}`,
        dedupWindowMs: dedupMs,
        includeMatches: !!opts.includeMatches,
      });
    } catch (e: any) {
      console.error("[Stability] ensurePreUpdateBackup failed:", e?.message || e);
      return null;
    }
  }

  async function checkStartupVersionBackup() {
    const curVer = String(ctx.getAppVersion() || "1.0.0").trim();
    if (!curVer || lastStartupVersionChecked === curVer) return;
    lastStartupVersionChecked = curVer;
    const db = ctx.getDb();
    if (!db || db._wipedEmpty) return;
    db.settings ||= {};
    const prevVer = String(db.settings._lastStabilityAppVersion || "").trim();
    if (prevVer && prevVer !== curVer) {
      await ensurePreUpdateBackup(`app_ver:${prevVer}->${curVer}`, `Обновление версии ${prevVer} → ${curVer}`, { dedupWindowMs: 24 * 3600 * 1000 });
    }
    if (prevVer !== curVer) {
      db.settings._lastStabilityAppVersion = curVer;
      ctx.save("settings");
    }
  }

  async function loadBackupBuffer(id: string): Promise<{ rec: BackupRecord; gzBuf: Buffer } | null> {
    if (!SAFE_BACKUP_ID_RE.test(id)) return null;
    const rec = backupsIndex.find((b) => b.id === id);
    const fileName = rec?.filename || `${id}.json.gz`;
    const diskPath = safeResolveWithinDir(backupsDir, fileName);
    if (diskPath) {
      try {
        const st = await fs.promises.stat(diskPath);
        const gzBuf = await fs.promises.readFile(diskPath);
        return {
          rec: rec || {
            id,
            createdAt: st.mtimeMs,
            appVersion: "unknown",
            season: ctx.S(),
            triggerType: "manual",
            reason: "Локальный бэкап",
            sizeBytes: gzBuf.length,
            compressed: true,
            includesMatches: false,
            counts: { teams: 0, players: 0, fixtures: 0, doneFixtures: 0, matchesCount: 0 },
            filename: fileName,
            storedOnDisk: true,
            storedInPg: false,
          },
          gzBuf,
        };
      } catch (err: any) {
        console.warn("[Stability] Failed to read backup archive metadata:", err?.message || err);
      }
    }
    if (ctx.getPgActive()) {
      try {
        const r = await ctx.pgQuery(`SELECT meta, size_bytes, payload FROM db_backups WHERE id = $1`, [id]);
        if (r?.rowCount && r.rows[0]?.payload) {
          const gzBuf = Buffer.isBuffer(r.rows[0].payload) ? r.rows[0].payload : Buffer.from(r.rows[0].payload);
          const meta = r.rows[0].meta || rec;
          return {
            rec: {
              ...meta,
              id,
              sizeBytes: Number(r.rows[0].size_bytes || gzBuf.length),
              storedInPg: true,
              storedOnDisk: false,
            },
            gzBuf,
          };
        }
      } catch (e: any) {
        console.error("[Stability] loadBackupBuffer PG error:", e?.message || e);
      }
    }
    return null;
  }

  async function restoreBackupById(id: string, preserveSession?: { token?: string; session?: any }) {
    const loaded = await loadBackupBuffer(id);
    if (!loaded) throw new Error("Бэкап не найден");
    const rawJson = (await new Promise<Buffer>((resolve, reject) => {
      zlib.gunzip(loaded.gzBuf, (err, out) => (err ? reject(err) : resolve(out)));
    })).toString("utf8");
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== "object" || !parsed.db || typeof parsed.db !== "object") {
      throw new Error("Некорректный формат файла бэкапа");
    }
    if (!Array.isArray(parsed.db.teams) || !Array.isArray(parsed.db.fixtures)) {
      throw new Error("В бэкапе отсутствуют базовые таблицы teams/fixtures");
    }

    const currentDb = ctx.getDb();
    if (currentDb && !currentDb._wipedEmpty) {
      await createBackup({
        triggerType: "pre_restore",
        reason: `Перед восстановлением из ${loaded.rec.id}`,
        includeMatches: false,
      });
    }

    const restoredDb = parsed.db;
    delete restoredDb._wipedEmpty;
    restoredDb._savedAt = Date.now();
    if (preserveSession?.token && preserveSession?.session && typeof preserveSession.token === "string") {
      restoredDb.sessions ||= {};
      if (!restoredDb.sessions[preserveSession.token]) {
        restoredDb.sessions[preserveSession.token] = preserveSession.session;
      }
    }
    ctx.setDb(restoredDb);

    if (parsed.codeReg && typeof parsed.codeReg === "object") {
      ctx.setCodeReg({
        admin: parsed.codeReg.admin,
        clubs: parsed.codeReg.clubs && typeof parsed.codeReg.clubs === "object" ? parsed.codeReg.clubs : {},
      });
    }

    ctx.clearMatchCaches();

    const matchesMap = new Map<string, any>();
    if (parsed.matches && typeof parsed.matches === "object") {
      const mdir = ctx.getMatchesDir();
      try {
        await fs.promises.mkdir(mdir, { recursive: true });
      } catch (err: any) {
        console.warn("[Stability] Failed to ensure matches dir during restore:", err?.message || err);
      }
      for (const [mid, mData] of Object.entries(parsed.matches)) {
        if (!/^[a-zA-Z0-9_-]{1,80}$/.test(mid)) continue;
        matchesMap.set(mid, mData);
        const mPath = safeResolveWithinDir(mdir, `${mid}.json`);
        if (mPath && process.env.NODE_ENV !== "test") {
          try {
            await fs.promises.writeFile(mPath + ".tmp", JSON.stringify(mData));
            await fs.promises.rename(mPath + ".tmp", mPath);
          } catch (err: any) {
            console.warn(`[Stability] Failed to restore match file ${mid}:`, err?.message || err);
          }
        }
      }
    }

    if (ctx.getPgActive()) {
      let matchesForPg = matchesMap;
      if (!matchesForPg.size) {
        try {
          const rM = await ctx.pgQuery(`SELECT id, data FROM matches`);
          if (Array.isArray(rM?.rows)) {
            matchesForPg = new Map(rM.rows.map((row: any) => [row.id, row.data]));
          }
        } catch (err: any) {
          console.warn("[Stability] Failed to load PG matches before restore:", err?.message || err);
        }
      }
      await ctx.pgImportAll({
        db: restoredDb,
        matches: matchesForPg,
        codes: ctx.getCodeReg(),
        sessions: restoredDb.sessions || {},
        source: `backup:${loaded.rec.id}`,
      });
    } else if (process.env.NODE_ENV !== "test") {
      const dbFile = ctx.getDbFile();
      await fs.promises.writeFile(dbFile + ".tmp", JSON.stringify(restoredDb));
      await fs.promises.rename(dbFile + ".tmp", dbFile);
      ctx.saveCodeRegistry();
    }

    ctx.invalidateAgg();
    return {
      restoredId: loaded.rec.id,
      reason: loaded.rec.reason,
      createdAt: loaded.rec.createdAt,
      counts: loaded.rec.counts,
    };
  }

  async function deleteBackupById(id: string, opts: { silent?: boolean } = {}) {
    if (!SAFE_BACKUP_ID_RE.test(id)) return false;
    const rec = backupsIndex.find((b) => b.id === id);
    const fileName = rec?.filename || `${id}.json.gz`;
    const diskPath = safeResolveWithinDir(backupsDir, fileName);
    if (diskPath && fs.existsSync(diskPath)) {
      try {
        fs.unlinkSync(diskPath);
      } catch (err: any) {
        console.warn("[Stability] Failed to remove old backup file:", err?.message || err);
      }
    }
    if (ctx.getPgActive()) {
      try {
        await ctx.pgQuery(`DELETE FROM db_backups WHERE id = $1`, [id]);
      } catch (e: any) {
        if (!opts.silent) console.error("[Stability] deleteBackup PG:", e?.message || e);
      }
    }
    backupsIndex = backupsIndex.filter((b) => b.id !== id);
    saveDiskBackupsIndex();
    return true;
  }

  function getOpenCounts() {
    let open = 0;
    let critical = 0;
    for (const x of incidents) {
      if (x.status === "open") {
        open++;
        if (x.severity === "critical") critical++;
      }
    }
    return { open, critical };
  }

  function registerRoutes(app: Express) {
    app.get("/api/health", (_req: Request, res: Response) => {
      res.setHeader("Cache-Control", "no-store");
      const db = ctx.getDb();
      const dbReady = Boolean(db && !db._wipedEmpty && Array.isArray(db.teams) && db.teams.length > 0);
      const pgActive = ctx.getPgActive();
      res.status(dbReady ? 200 : 503).json({
        ok: dbReady,
        status: dbReady ? "ok" : "degraded",
        ready: dbReady,
        storage: pgActive ? "postgres" : "memory",
        uptimeSec: Math.round(process.uptime()),
        version: ctx.getAppVersion(),
        timestamp: new Date().toISOString(),
      });
    });

    app.post("/api/client-error", (req: any, res: Response) => {
      try {
        const ip = String(req.ip || req.headers["x-forwarded-for"] || "unknown").split(",")[0].trim();
        const clientId = String(req.headers["x-client-id"] || "").trim();
        const rateKey = `${ip}|${clientId || "anon"}`;
        const now = Date.now();
        const rl = clientRateMap.get(rateKey);
        if (!rl || now > rl.resetAt) {
          clientRateMap.set(rateKey, { count: 1, resetAt: now + 60_000 });
        } else {
          rl.count++;
          if (rl.count > 30) {
            return res.status(429).json({ ok: 0, error: "Too many error reports" });
          }
        }
        if (clientRateMap.size > 2000) {
          for (const [k, v] of clientRateMap) {
            if (now > v.resetAt) clientRateMap.delete(k);
          }
        }

        let body: any = req.body;
        if (typeof body === "string") {
          try {
            body = JSON.parse(body);
          } catch {
            body = { message: body };
          }
        }
        if (!body || typeof body !== "object") body = {};

        const rawType = String(body.type || body.category || "js_error").trim().slice(0, 48);
        const code = String(body.code || "").trim().slice(0, 40);
        const msg = redactSensitiveText(body.message || "Неизвестная ошибка на клиенте", 350);
        const endpoint = redactSensitiveText(body.endpoint || "", 80);
        const page = redactSensitiveText(body.page || body.hash || "", 80);
        const ms = Number.isFinite(Number(body.ms)) ? Math.max(0, Math.round(Number(body.ms))) : 0;

        const isOffline = code === "OFFLINE" || rawType === "offline";
        const rawStack = String(body.stack || "");
        const isBenignNoise =
          /ResizeObserver loop/i.test(msg) ||
          /chrome-extension:\/\/|moz-extension:\/\/|safari-extension:\/\//i.test(rawStack);
        if (isBenignNoise) {
          return res.json({ ok: 1, ignored: true });
        }
        let source: IncidentSource = "frontend";
        let severity: IncidentSeverity = "error";
        let title = "Ошибка на клиенте";

        if (rawType === "login_hang" || rawType === "tg_auth_hang") {
          source = "auth";
          severity = "critical";
          if (rawType === "tg_auth_hang") metrics.login.tgAuthHangs++;
          else metrics.login.hangs++;
          metrics.login.lastHangAt = now;
          title = rawType === "tg_auth_hang" ? "Зависание входа через Telegram" : "Зависание входа по коду";
        } else if (rawType === "login_error" || rawType === "tg_auth_error") {
          source = "auth";
          const status = Number(body.status || 0);
          if (status === 401 || status === 400) {
            severity = "warn";
          } else {
            severity = "critical";
            if (rawType === "tg_auth_error") metrics.login.tgAuthErrors++;
            else metrics.login.errors++;
            metrics.login.lastErrorAt = now;
          }
          title = rawType === "tg_auth_error" ? "Сбой входа через Telegram" : "Ошибка авторизации";
        } else if (rawType === "boot_watchdog" || code === "SCRIPT_LOAD" || code === "MODULE_LOAD") {
          source = "frontend";
          severity = isOffline ? "warn" : "critical";
          metrics.boot.watchdogs++;
          if (code === "SCRIPT_LOAD" || code === "MODULE_LOAD") metrics.boot.scriptErrors++;
          title = code === "SCRIPT_LOAD" || code === "MODULE_LOAD"
            ? "Не загрузился скрипт/модуль приложения"
            : "Зависание загрузки приложения (Boot Watchdog)";
        } else if (rawType === "api_hang" || rawType === "api_timeout" || code === "TIMEOUT") {
          source = endpoint.includes("/login") || endpoint.includes("/auth/") ? "auth" : "frontend";
          severity = source === "auth" ? "critical" : "error";
          title = `Таймаут / зависание запроса ${endpoint || "/api"}`;
        } else if (rawType === "api_bad_response" || rawType === "api_5xx") {
          source = endpoint.includes("/login") || endpoint.includes("/auth/") ? "auth" : "frontend";
          severity = "error";
          title = `Сбой ответа сервера (${code || rawType}) на ${endpoint || "/api"}`;
        } else if (rawType === "page_crash") {
          metrics.boot.jsErrors++;
          severity = isOffline ? "warn" : "error";
          title = `Сбой открытия вкладки/раздела${page ? ` (${page})` : ""}`;
        } else {
          metrics.boot.jsErrors++;
          severity = isOffline ? "warn" : "error";
          title = rawType === "unhandled_rejection" ? "Необработанная ошибка Promise на фронте" : "JS-ошибка в браузере игрока";
        }

        const actorParts: string[] = [];
        if (req.me?.role === "admin") actorParts.push("admin");
        else if (req.me?.teamName) actorParts.push(req.me.teamName);
        const verifiedTg = (req as any).__verifiedTgAuth?.verified ? (req as any).__verifiedTgAuth : null;
        const tgUserHeader = verifiedTg?.username ? `@${String(verifiedTg.username).replace(/[^a-zA-Z0-9_]/g, "")}` : "";
        const tgIdHeader = verifiedTg?.tgId ? `tg:${String(verifiedTg.tgId)}` : "";
        const bodyClientId = typeof body.clientId === "string" ? body.clientId.trim().slice(0, 40) : "";
        if (tgUserHeader) actorParts.push(tgUserHeader);
        else if (tgIdHeader) actorParts.push(tgIdHeader);
        else if (clientId || bodyClientId) actorParts.push(clientId || bodyClientId);

        const fp = `fe:${rawType}:${code || "none"}:${endpoint || page || msg.slice(0, 60)}`;
        const skipAlert = isOffline || (rawType === "login_error" && (Number(body.status) === 401 || Number(body.status) === 400));

        const inc = recordIncident({
          severity,
          source,
          category: rawType,
          title,
          message: msg,
          fingerprint: fp,
          actor: actorParts.join(" · ") || "guest",
          page,
          endpoint,
          skipAlert,
          details: {
            code,
            status: Number(body.status || 0) || undefined,
            ms: ms || undefined,
            endpoint: endpoint || undefined,
            page: page || undefined,
            teamName: req.me?.teamName || undefined,
            detail: body.detail ? redactSensitiveText(body.detail, 260) : undefined,
            stack: body.stack ? redactSensitiveText(body.stack, 380) : undefined,
            ver: body.version ? String(body.version).slice(0, 24) : undefined,
            online: body.online !== undefined ? !!body.online : undefined,
          },
        });

        res.json({ ok: 1, id: inc.id });
      } catch (e: any) {
        res.status(200).json({ ok: 0 });
      }
    });

    app.get("/api/admin/stability/overview", ctx.admin, (req: any, res: Response) => {
      const st = getSettings();
      const counts = getOpenCounts();
      const { token, chatIds } = resolveAlertTargets(st);
      const loginAvgMs = metrics.login.attempts ? Math.round(metrics.login.totalMs / metrics.login.attempts) : 0;
      const sysTotal = os.totalmem();
      const sysFree = os.freemem();
      const sysUsed = Math.max(0, sysTotal - sysFree);
      const mem = process.memoryUsage();
      const liveLag = loopMonitorTimer ? Math.max(0, Date.now() - lastLoopTickAt - 1000) : 0;
      const recentLag = Date.now() - maxRecentLoopLagAt <= 30_000 ? maxRecentLoopLagMs : 0;

      res.json({
        ok: 1,
        now: Date.now(),
        appVersion: ctx.getAppVersion(),
        pgActive: ctx.getPgActive(),
        counts,
        serverSummary: {
          sysCpuPct: _lastSysCpuPct,
          procCpuPct: _lastProcCpuPct,
          cores: Math.max(1, (os.cpus() || []).length || 1),
          sysRamUsed: sysUsed,
          sysRamTotal: sysTotal,
          sysRamUsedPct: Math.round((sysUsed / Math.max(1, sysTotal)) * 1000) / 10,
          heapMb: Math.round(mem.heapUsed / 1048576),
          rssMb: Math.round(mem.rss / 1048576),
          loopLagMs: Math.round(Math.max(lastLoopLagMs, recentLag, liveLag)),
        },
        metrics: {
          uptimeSec: Math.round((Date.now() - metrics.startedAt) / 1000),
          login: { ...metrics.login, avgMs: loginAvgMs },
          api: metrics.api,
          boot: metrics.boot,
        },
        settings: st,
        alertDelivery: {
          hasToken: !!token,
          targetsCount: chatIds.length,
          targets: chatIds,
        },
        incidents: incidents.slice(0, 120).map((inc) => ({
          ...inc,
          occurrences: Array.isArray(inc.occurrences) ? inc.occurrences.slice(0, 1) : [],
        })),
        backups: backupsIndex.slice(0, 60),
        tgRecipients: (ctx.buildTelegramRecipientsList?.() || []).slice(0, 40),
      });
    });

    app.get("/api/admin/stability/server-metrics", ctx.admin, async (_req: any, res: Response) => {
      try {
        const payload = await collectDetailedServerMetrics();
        res.json(payload);
      } catch (e: any) {
        ctx.fail(res, e?.message || "Не удалось собрать метрики сервера", 500);
      }
    });

    app.post("/api/admin/stability/incident/status", ctx.admin, (req: any, res: Response) => {
      const id = String(req.body?.id || "").trim();
      const status = String(req.body?.status || "").trim() as IncidentStatus;
      if (!["open", "ack", "resolved"].includes(status)) {
        return ctx.fail(res, "Некорректный статус инцидента");
      }
      const inc = incidents.find((x) => x.id === id);
      if (!inc) return ctx.fail(res, "Инцидент не найден", 404);
      inc.status = status;
      if (status === "ack") inc.ackAt = Date.now();
      if (status === "resolved") inc.resolvedAt = Date.now();
      saveDiskIncidentsSoon();
      persistIncidentToPg(inc, true);
      res.json({ ok: 1, incident: inc, counts: getOpenCounts() });
    });

    app.post("/api/admin/stability/incidents/clear", ctx.admin, async (req: any, res: Response) => {
      const scope = String(req.body?.scope || "resolved");
      if (scope === "all") {
        incidents = [];
        if (ctx.getPgActive()) {
          await ctx.pgQuery(`DELETE FROM monitor_incidents`).catch(() => {});
        }
      } else {
        incidents = incidents.filter((x) => x.status !== "resolved");
        if (ctx.getPgActive()) {
          await ctx.pgQuery(`DELETE FROM monitor_incidents WHERE status = 'resolved'`).catch(() => {});
        }
      }
      saveDiskIncidentsSoon();
      res.json({ ok: 1, remaining: incidents.length, counts: getOpenCounts() });
    });

    app.post("/api/admin/stability/settings", ctx.admin, (req: any, res: Response) => {
      const db = ctx.getDb();
      const b = req.body || {};
      db.settings ||= {};
      const prev = getSettings();
      const next: StabilitySettings = {
        alertsEnabled: b.alertsEnabled !== undefined ? !!b.alertsEnabled : prev.alertsEnabled,
        alertChatIds: b.alertChatIds !== undefined ? String(b.alertChatIds || "").trim() : prev.alertChatIds,
        minSeverity: ["warn", "error", "critical"].includes(b.minSeverity) ? b.minSeverity : prev.minSeverity,
        cooldownSec: b.cooldownSec !== undefined ? Math.max(30, Math.min(86400, Number(b.cooldownSec) || 300)) : prev.cooldownSec,
        hangThresholdMs: b.hangThresholdMs !== undefined ? Math.max(3000, Math.min(60000, Number(b.hangThresholdMs) || 8000)) : prev.hangThresholdMs,
        fallbackToChannel: b.fallbackToChannel !== undefined ? !!b.fallbackToChannel : prev.fallbackToChannel,
        autoBackupPreTour: b.autoBackupPreTour !== undefined ? !!b.autoBackupPreTour : prev.autoBackupPreTour,
        autoBackupPreUpdate: b.autoBackupPreUpdate !== undefined ? !!b.autoBackupPreUpdate : prev.autoBackupPreUpdate,
        maxBackupsKeep: b.maxBackupsKeep !== undefined ? Math.max(5, Math.min(100, Math.round(Number(b.maxBackupsKeep) || 30))) : prev.maxBackupsKeep,
      };
      db.settings.stability = next;
      invalidateSettingsCache();
      ctx.saveNow(false, "settings");
      if (b.saveToSecrets !== false && next.alertChatIds) {
        ctx.saveSecretsFile?.({ alertChatIds: next.alertChatIds });
      }
      res.json({ ok: 1, settings: next, alertDelivery: resolveAlertTargets(next) });
    });

    app.post("/api/admin/stability/test-alert", ctx.admin, async (req: any, res: Response) => {
      const overrideChat = typeof req.body?.alertChatIds === "string" ? req.body.alertChatIds.trim() : "";
      const { token, chatIds: defaultTargets } = resolveAlertTargets();
      const chatIds = overrideChat ? parseChatIdsList(overrideChat) : defaultTargets;
      if (!token) {
        return ctx.fail(res, "Токен Telegram-бота не настроен (укажите в Настройках или Канале личных уведомлений)");
      }
      if (!chatIds.length) {
        return ctx.fail(res, "Не указан ни один Telegram ID администратора для уведомлений об ошибках");
      }
      const msg = [
        `🛡️ <b>VRPL · Тест мониторинга стабильности</b>`,
        `Уведомления о зависаниях входа, ошибках на фронте/бэке и сбоях БД работают исправно.`,
        `Версия: <code>${ctx.esc(ctx.getAppVersion())}</code> · БД: <b>${ctx.getPgActive() ? "PostgreSQL" : "локальное хранилище"}</b>`,
      ].join("\n");
      const results: any[] = [];
      for (const cid of chatIds) {
        try {
          const r = await ctx.sendTelegramDirectMessage(token, cid, msg, "HTML");
          results.push({ chatId: cid, ok: r?.ok !== false, error: r?.error || "" });
        } catch (e: any) {
          results.push({ chatId: cid, ok: false, error: e?.message || "Ошибка отправки" });
        }
      }
      const sentCount = results.filter((x) => x.ok).length;
      if (!sentCount) {
        return ctx.fail(res, results[0]?.error || "Не удалось отправить тестовое уведомление в Telegram");
      }
      res.json({ ok: 1, sentCount, results });
    });

    app.post("/api/admin/stability/backups/create", ctx.admin, async (req: any, res: Response) => {
      try {
        const reason = String(req.body?.reason || "Ручной снимок администратора").trim() || "Ручной снимок администратора";
        const includeMatches = !!req.body?.includeMatches;
        const rec = await createBackup({
          triggerType: "manual",
          reason,
          includeMatches,
        });
        res.json({ ok: 1, backup: rec });
      } catch (e: any) {
        ctx.fail(res, e?.message || "Не удалось создать бэкап", 500);
      }
    });

    app.get("/api/admin/stability/backups/:id/download", ctx.admin, async (req: any, res: Response) => {
      try {
        const id = String(req.params.id || "").trim();
        if (!SAFE_BACKUP_ID_RE.test(id)) return ctx.fail(res, "Некорректный ID бэкапа", 400);
        const loaded = await loadBackupBuffer(id);
        if (!loaded) return ctx.fail(res, "Бэкап не найден", 404);
        const safeName = `${id}.json.gz`;
        res.setHeader("Content-Type", "application/gzip");
        res.setHeader("Content-Disposition", `attachment; filename="${safeName}"`);
        res.setHeader("Content-Length", String(loaded.gzBuf.length));
        res.send(loaded.gzBuf);
      } catch (e: any) {
        ctx.fail(res, e?.message || "Ошибка скачивания бэкапа", 500);
      }
    });

    app.post("/api/admin/stability/backups/:id/restore", ctx.admin, async (req: any, res: Response) => {
      try {
        const id = String(req.params.id || "").trim();
        if (!SAFE_BACKUP_ID_RE.test(id)) return ctx.fail(res, "Некорректный ID бэкапа", 400);
        const tok = String(req.tok || (typeof req.headers["x-token"] === "string" ? req.headers["x-token"] : "")).trim();
        const sess = tok ? ctx.getDb()?.sessions?.[tok] : null;
        const info = await restoreBackupById(id, tok && sess ? { token: tok, session: sess } : undefined);
        res.json({ ok: 1, ...info, message: `База восстановлена из бэкапа ${info.restoredId}` });
      } catch (e: any) {
        ctx.fail(res, e?.message || "Не удалось восстановить базу из бэкапа", 500);
      }
    });

    app.delete("/api/admin/stability/backups/:id", ctx.admin, async (req: any, res: Response) => {
      try {
        const id = String(req.params.id || "").trim();
        if (!SAFE_BACKUP_ID_RE.test(id)) return ctx.fail(res, "Некорректный ID бэкапа", 400);
        const ok = await deleteBackupById(id);
        if (!ok) return ctx.fail(res, "Не удалось удалить бэкап", 404);
        res.json({ ok: 1 });
      } catch (e: any) {
        ctx.fail(res, e?.message || "Ошибка удаления бэкапа", 500);
      }
    });
  }

  return {
    registerRoutes,
    requestMonitorMiddleware,
    recordIncident,
    recordDatabaseError,
    recordProcessError,
    ensurePreTourBackup,
    ensurePreUpdateBackup,
    createBackup,
    checkStartupVersionBackup,
    syncFromPgOnReady,
    startWatchdog,
    stopWatchdog,
    getOpenCounts,
    getLastBackupAt: () => backupsIndex[0]?.createdAt || 0,
    beginTrackedOp,
    endTrackedOp,
    trackOp,
  };
}
