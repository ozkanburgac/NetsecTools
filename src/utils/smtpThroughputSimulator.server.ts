import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import Database from 'better-sqlite3';
import { recordSmtpEventLog } from './smtpEventLogService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type ThroughputRunMode = 'live_mta' | 'policy_simulator';
export type LiveProbeDepth = 'banner' | 'ehlo_tls' | 'envelope_rset';
export type TrafficPattern = 'steady' | 'ramp_up' | 'spike_burst' | 'wave_blast' | 'high_volume_stress';
export type SmtpSecurityMode = 'starttls' | 'implicit' | 'none';

export interface MtaCapacityProfile {
  id: string;
  name: string;
  vendor: string;
  description: string;
  maxConcurrentSessions: number;
  maxConnPerMin: number;
  maxMsgPerMin: number;
  maxMsgsPerConn: number;
  baseLatencyMs: number;
  tlsOverheadMs: number;
  tarpitPenaltyMs: number;
}

export interface ThroughputTimelinePoint {
  bucket: number; // second index (1..N)
  label: string;
  attemptedConns: number;
  acceptedConns: number;
  attemptedMsgs: number;
  deliveredMsgs: number;
  throttled4xx: number;
  rejected5xx: number;
  activeConcurrency: number;
  queueDepth: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  tlsLatencyMs?: number;
  utilizationPct: number;
}

export interface LiveConnectionAttempt {
  attemptNumber: number;
  workerId: number;
  status: 'accepted' | 'throttled' | 'rejected' | 'timeout' | 'error';
  smtpCode: number | null;
  response: string;
  connectMs: number;
  tlsMs: number;
  totalLatencyMs: number;
  tlsNegotiated: boolean;
  messagesAccepted: number;
  messagesThrottled: number;
  startedAt: number;
  finishedAt: number;
}

export interface TlsHandshakeImpactSummary {
  enabled: boolean;
  mode: 'starttls_simulated' | 'live_measured' | 'plaintext';
  sessionResumptionEnabled: boolean;
  avgTlsOverheadMs: number;
  peakTlsOverheadMs: number;
  baselineAvgLatencyMs: number;
  baselineP95LatencyMs: number;
  latencyDeltaMs: number;
  latencyDeltaPct: number;
  highConcurrencyTlsMs: number;
  lowConcurrencyTlsMs: number;
  concurrencyAmplificationFactor: number;
  throughputPenaltyPct: number;
}

export interface PacketLossImpactSummary {
  packetLossPct: number;
  tcpEfficiencyPct: number;
  connectionsDropped: number;
  messagesLostOrRetried: number;
  avgRetransmitDelayMs: number;
  peakRetransmitDelayMs: number;
  resilienceGrade: 'Resilient' | 'Degraded' | 'Fragile' | 'Severe Loss';
}

export interface ThroughputRunSummary {
  capacityGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  bottleneck:
    | 'none'
    | 'concurrency_cap'
    | 'connection_rate_limit'
    | 'message_quota'
    | 'tls_overhead'
    | 'tarpit_throttling'
    | 'network_packet_loss'
    | 'gateway_unreachable';
  bottleneckLabel: string;
  totalDurationMs: number;
  totalConnectionsAttempted: number;
  connectionsAccepted: number;
  connectionsThrottled: number;
  connectionsFailed: number;
  totalMessagesAttempted: number;
  messagesDelivered: number;
  messagesThrottled: number;
  acceptanceRatePct: number;
  throttleRatePct: number;
  achievedConnPerSec: number;
  peakConnPerSec?: number;
  targetConnPerSec?: number;
  achievedMsgPerSec: number;
  sustainableMsgPerSec: number;
  estimatedHourlyCapacity: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  avgLatencyMs: number;
  peakQueueDepth: number;
  firstThrottleAt: number | null;
  tarpitDetected: boolean;
  tlsImpact?: TlsHandshakeImpactSummary;
  packetLossImpact?: PacketLossImpactSummary;
  recommendations: string[];
  configSnippet: string;
}

export interface ThroughputRunRecord {
  id: string;
  mode: ThroughputRunMode;
  targetLabel: string;
  profileId: string;
  config: Record<string, any>;
  summary: ThroughputRunSummary;
  timeline: ThroughputTimelinePoint[];
  attempts: LiveConnectionAttempt[];
  createdAt: number;
}

export interface ThroughputOverview {
  profiles: MtaCapacityProfile[];
  recentRuns: Array<Omit<ThroughputRunRecord, 'timeline' | 'attempts'> & { timelineCount: number; attemptCount: number }>;
  stats: {
    totalRuns: number;
    liveRuns: number;
    simulatedRuns: number;
    bestSustainableMsgPerSec: number;
    avgThrottleRatePct: number;
  };
}

// ============================================================================
// BUILT-IN MTA PROFILES
// ============================================================================

export const MTA_CAPACITY_PROFILES: MtaCapacityProfile[] = [
  {
    id: 'postfix_anvil',
    name: 'Postfix Standard (Anvil Protected)',
    vendor: 'Postfix',
    description: 'Default corporate Postfix outbound relay with anvil connection & message rate limits.',
    maxConcurrentSessions: 20,
    maxConnPerMin: 60,
    maxMsgPerMin: 180,
    maxMsgsPerConn: 20,
    baseLatencyMs: 28,
    tlsOverheadMs: 36,
    tarpitPenaltyMs: 450,
  },
  {
    id: 'exim_enterprise',
    name: 'Exim High-Throughput Gateway',
    vendor: 'Exim',
    description: 'Tuned enterprise Exim cluster with connection multiplexing and high ratelimit ceiling.',
    maxConcurrentSessions: 40,
    maxConnPerMin: 180,
    maxMsgPerMin: 600,
    maxMsgsPerConn: 50,
    baseLatencyMs: 22,
    tlsOverheadMs: 26,
    tarpitPenaltyMs: 300,
  },
  {
    id: 'm365_exo',
    name: 'Microsoft 365 / Exchange Online',
    vendor: 'Microsoft',
    description: 'Strict 30 msg/min per mailbox and 3 concurrent SMTP AUTH session limits.',
    maxConcurrentSessions: 3,
    maxConnPerMin: 30,
    maxMsgPerMin: 30,
    maxMsgsPerConn: 10,
    baseLatencyMs: 65,
    tlsOverheadMs: 55,
    tarpitPenaltyMs: 1200,
  },
  {
    id: 'google_workspace',
    name: 'Google Workspace SMTP Relay',
    vendor: 'Google',
    description: 'Balanced cloud SMTP relay with adaptive burst throttling and mandatory TLS.',
    maxConcurrentSessions: 15,
    maxConnPerMin: 90,
    maxMsgPerMin: 240,
    maxMsgsPerConn: 25,
    baseLatencyMs: 46,
    tlsOverheadMs: 40,
    tarpitPenaltyMs: 900,
  },
  {
    id: 'aws_ses',
    name: 'Amazon SES Production Pool',
    vendor: 'AWS',
    description: 'High-volume cloud outbound MTA supporting sustained multi-thread pooling.',
    maxConcurrentSessions: 50,
    maxConnPerMin: 600,
    maxMsgPerMin: 1200,
    maxMsgsPerConn: 100,
    baseLatencyMs: 32,
    tlsOverheadMs: 28,
    tarpitPenaltyMs: 500,
  },
  {
    id: 'hyperscale_stress_10k',
    name: 'Hyperscale MTA Cluster (10k conn/s)',
    vendor: 'Cluster',
    description: 'High-volume multi-node outbound cluster preset modeled for burst stress tests up to 10,000 connections/sec.',
    maxConcurrentSessions: 12000,
    maxConnPerMin: 540000,
    maxMsgPerMin: 900000,
    maxMsgsPerConn: 2,
    baseLatencyMs: 14,
    tlsOverheadMs: 22,
    tarpitPenaltyMs: 320,
  },
  {
    id: 'custom',
    name: 'Custom Outbound MTA Policy',
    vendor: 'Custom',
    description: 'Define exact concurrency caps, per-minute quotas, TLS overhead, and tarpit penalties.',
    maxConcurrentSessions: 12,
    maxConnPerMin: 60,
    maxMsgPerMin: 150,
    maxMsgsPerConn: 15,
    baseLatencyMs: 35,
    tlsOverheadMs: 40,
    tarpitPenaltyMs: 600,
  },
];

// ============================================================================
// SQLITE PERSISTENCE
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp_throughput_sim.db');

let dbInstance: InstanceType<typeof Database> | null = null;

function getDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_throughput_runs (
      id TEXT PRIMARY KEY,
      mode TEXT NOT NULL,
      target_label TEXT NOT NULL,
      profile_id TEXT NOT NULL,
      config_json TEXT NOT NULL,
      summary_json TEXT NOT NULL,
      timeline_json TEXT NOT NULL,
      attempts_json TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_throughput_created ON smtp_throughput_runs(created_at DESC);
  `);

  dbInstance = db;
  return db;
}

// ============================================================================
// MATH & PERCENTILE HELPERS
// ============================================================================

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 10) / 10;
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function computeCapacityGrade(acceptanceRatePct: number, throttleRatePct: number, p95LatencyMs: number): ThroughputRunSummary['capacityGrade'] {
  if (acceptanceRatePct === 0) return 'F';
  if (acceptanceRatePct >= 98 && throttleRatePct <= 2 && p95LatencyMs <= 250) return 'A+';
  if (acceptanceRatePct >= 92 && throttleRatePct <= 8 && p95LatencyMs <= 500) return 'A';
  if (acceptanceRatePct >= 80 && throttleRatePct <= 20) return 'B';
  if (acceptanceRatePct >= 60) return 'C';
  if (acceptanceRatePct >= 35) return 'D';
  return 'F';
}

// ============================================================================
// ENGINE 1: LIVE CONCURRENT MTA RATE-LIMIT & THROUGHPUT BENCHMARK
// ============================================================================

async function executeSingleLiveProbe(params: {
  attemptNumber: number;
  workerId: number;
  host: string;
  port: number;
  security: SmtpSecurityMode;
  probeDepth: LiveProbeDepth;
  messagesPerConnection: number;
  sender: string;
  recipient: string;
  timeoutMs: number;
}): Promise<LiveConnectionAttempt> {
  const startedAt = Date.now();
  let connectMs = 0;
  let tlsMs = 0;
  let tlsNegotiated = params.security === 'implicit';
  let messagesAccepted = 0;
  let messagesThrottled = 0;

  return new Promise((resolve) => {
    let settled = false;
    let activeSock: net.Socket | tls.TLSSocket | null = null;

    const finish = (
      status: LiveConnectionAttempt['status'],
      smtpCode: number | null,
      response: string
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const finishedAt = Date.now();
      try {
        activeSock?.destroy();
      } catch {
        // ignore
      }
      resolve({
        attemptNumber: params.attemptNumber,
        workerId: params.workerId,
        status,
        smtpCode,
        response: response.trim().slice(0, 220),
        connectMs,
        tlsMs,
        totalLatencyMs: finishedAt - startedAt,
        tlsNegotiated,
        messagesAccepted,
        messagesThrottled,
        startedAt,
        finishedAt,
      });
    };

    const timer = setTimeout(() => {
      finish('timeout', null, `Timed out after ${params.timeoutMs}ms`);
    }, params.timeoutMs);

    const readReply = (sock: net.Socket | tls.TLSSocket): Promise<{ code: number; text: string }> =>
      new Promise((resR, rejR) => {
        let buf = '';
        const lines: string[] = [];
        const onData = (chunk: Buffer) => {
          buf += chunk.toString('utf8');
          const parts = buf.split(/\r?\n/);
          buf = parts.pop() || '';
          for (const line of parts) {
            if (!line) continue;
            lines.push(line);
            const m = line.match(/^(\d{3})([ -])/);
            if (m && m[2] === ' ') {
              cleanup();
              resR({ code: Number(m[1]), text: lines.join(' | ') });
              return;
            }
          }
        };
        const onErr = (e: Error) => {
          cleanup();
          rejR(e);
        };
        const onClose = () => {
          cleanup();
          rejR(new Error('Connection closed by peer'));
        };
        const cleanup = () => {
          sock.off('data', onData);
          sock.off('error', onErr);
          sock.off('close', onClose);
        };
        sock.on('data', onData);
        sock.on('error', onErr);
        sock.on('close', onClose);
      });

    const sendCmd = async (sock: net.Socket | tls.TLSSocket, cmd: string) => {
      sock.write(`${cmd}\r\n`);
      return readReply(sock);
    };

    const classifyCode = (code: number): LiveConnectionAttempt['status'] => {
      if (code >= 200 && code < 300) return 'accepted';
      if (code === 421 || code === 450 || code === 451 || code === 452) return 'throttled';
      return 'rejected';
    };

    const runSession = async (initialSock: net.Socket | tls.TLSSocket) => {
      let sock: net.Socket | tls.TLSSocket = initialSock;
      connectMs = Date.now() - startedAt;
      try {
        const banner = await readReply(sock);
        if (banner.code >= 400) {
          finish(classifyCode(banner.code), banner.code, banner.text);
          return;
        }

        if (params.probeDepth === 'banner') {
          messagesAccepted = 1;
          try {
            sock.write('QUIT\r\n');
          } catch {
            // ignore
          }
          finish('accepted', banner.code, banner.text);
          return;
        }

        const ehlo1 = await sendCmd(sock, 'EHLO mta-capacity-probe.local');
        if (ehlo1.code >= 400) {
          finish(classifyCode(ehlo1.code), ehlo1.code, ehlo1.text);
          return;
        }

        const supportsStarttls = /STARTTLS/i.test(ehlo1.text);
        if (params.security === 'starttls' && supportsStarttls && !tlsNegotiated) {
          const tlsStart = Date.now();
          const stls = await sendCmd(sock, 'STARTTLS');
          if (stls.code === 220) {
            const upgraded = await new Promise<tls.TLSSocket>((resT, rejT) => {
              const t = tls.connect(
                {
                  socket: sock as net.Socket,
                  servername: net.isIP(params.host) ? undefined : params.host,
                  rejectUnauthorized: false,
                },
                () => resT(t)
              );
              t.once('error', rejT);
            });
            sock = upgraded;
            activeSock = upgraded;
            tlsNegotiated = true;
            tlsMs = Date.now() - tlsStart;
            const ehlo2 = await sendCmd(sock, 'EHLO mta-capacity-probe.local');
            if (ehlo2.code >= 400) {
              finish(classifyCode(ehlo2.code), ehlo2.code, ehlo2.text);
              return;
            }
          }
        }

        if (params.probeDepth === 'ehlo_tls') {
          messagesAccepted = 1;
          try {
            await sendCmd(sock, 'QUIT');
          } catch {
            // ignore
          }
          finish('accepted', 250, tlsNegotiated ? 'EHLO + TLS verified' : 'EHLO verified');
          return;
        }

        // envelope_rset depth: test N message envelopes over the pooled connection
        let lastCode = 250;
        let lastText = '250 OK';
        const safeSender = params.sender.replace(/[\r\n<>]/g, '');
        const safeRcpt = params.recipient.replace(/[\r\n<>]/g, '');

        for (let m = 0; m < params.messagesPerConnection; m++) {
          const mailResp = await sendCmd(sock, `MAIL FROM:<${safeSender}>`);
          lastCode = mailResp.code;
          lastText = mailResp.text;
          if (mailResp.code >= 400) {
            messagesThrottled += params.messagesPerConnection - m;
            break;
          }
          const rcptResp = await sendCmd(sock, `RCPT TO:<${safeRcpt}>`);
          lastCode = rcptResp.code;
          lastText = rcptResp.text;
          if (rcptResp.code >= 200 && rcptResp.code < 300) {
            messagesAccepted += 1;
          } else {
            messagesThrottled += 1;
            if (rcptResp.code === 421) {
              messagesThrottled += params.messagesPerConnection - m - 1;
              break;
            }
          }
          await sendCmd(sock, 'RSET');
        }

        try {
          await sendCmd(sock, 'QUIT');
        } catch {
          // ignore
        }

        const finalStatus: LiveConnectionAttempt['status'] =
          messagesThrottled > 0 && messagesAccepted === 0
            ? classifyCode(lastCode)
            : messagesThrottled > 0
            ? 'throttled'
            : 'accepted';
        finish(finalStatus, lastCode, lastText);
      } catch (err: any) {
        const msg = err?.code || err?.message || 'Socket error';
        finish(
          msg.includes('ECONNRESET') || msg.includes('ECONNREFUSED') ? 'rejected' : 'error',
          null,
          msg
        );
      }
    };

    try {
      if (params.security === 'implicit') {
        activeSock = tls.connect(
          {
            host: params.host,
            port: params.port,
            servername: net.isIP(params.host) ? undefined : params.host,
            rejectUnauthorized: false,
          },
          () => {
            tlsMs = Date.now() - startedAt;
            if (activeSock) runSession(activeSock);
          }
        );
      } else {
        activeSock = net.createConnection({ host: params.host, port: params.port }, () => {
          if (activeSock) runSession(activeSock);
        });
      }
      activeSock.on('error', (err: any) => {
        const msg = err?.code || err?.message || 'Connection error';
        finish(msg.includes('ECONNREFUSED') || msg.includes('ECONNRESET') ? 'rejected' : 'error', null, msg);
      });
    } catch (err: any) {
      finish('error', null, err?.message || 'Failed to open SMTP socket');
    }
  });
}

export async function runLiveMtaThroughputTest(input: {
  host: string;
  port?: number;
  security?: SmtpSecurityMode;
  probeDepth?: LiveProbeDepth;
  concurrency?: number;
  minConcurrency?: number;
  maxConcurrency?: number;
  totalConnections?: number;
  messagesPerConnection?: number;
  rampUpMs?: number;
  timeoutMs?: number;
  sender?: string;
  recipient?: string;
}): Promise<ThroughputRunRecord> {
  const host = String(input.host || '').trim();
  if (!host || /[\s/\\@;]/.test(host) || host.length > 253) {
    throw new Error('Provide a valid target SMTP hostname or IP address.');
  }
  const port = Math.min(65535, Math.max(1, Math.round(Number(input.port) || 25)));
  const security: SmtpSecurityMode =
    input.security === 'implicit' || input.security === 'none' ? input.security : 'starttls';
  const probeDepth: LiveProbeDepth =
    input.probeDepth === 'banner' || input.probeDepth === 'envelope_rset' ? input.probeDepth : 'ehlo_tls';

  // Safety caps so tool evaluates MTA capacity responsibly without DoS abuse
  const rawMaxConc = Number(input.maxConcurrency ?? input.concurrency) || 4;
  const maxConcurrency = Math.min(16, Math.max(1, Math.round(rawMaxConc)));
  const rawMinConc = Number(input.minConcurrency ?? 1);
  const minConcurrency = Math.min(maxConcurrency, Math.max(1, Math.round(Number.isFinite(rawMinConc) ? rawMinConc : 1)));
  const concurrency = maxConcurrency;
  const totalConnections = Math.min(60, Math.max(3, Math.round(Number(input.totalConnections) || 12)));
  const messagesPerConnection =
    probeDepth === 'envelope_rset'
      ? Math.min(10, Math.max(1, Math.round(Number(input.messagesPerConnection) || 3)))
      : 1;
  const rampUpMs = Math.min(4000, Math.max(0, Math.round(Number(input.rampUpMs) || 300)));
  const timeoutMs = Math.min(8000, Math.max(1500, Math.round(Number(input.timeoutMs) || 4000)));
  const sender = (input.sender || 'mta-probe@local.test').trim();
  const recipient = (input.recipient || 'secops@local.test').trim();

  const startedAt = Date.now();
  const attempts: LiveConnectionAttempt[] = [];
  let nextAttempt = 1;

  const worker = async (workerId: number) => {
    // Workers within the minConcurrency floor start immediately; extra workers ramp up to maxConcurrency
    const rampSpan = Math.max(0, maxConcurrency - minConcurrency);
    if (rampUpMs > 0 && workerId > minConcurrency && rampSpan > 0) {
      const stagger = Math.round(((workerId - minConcurrency) / rampSpan) * rampUpMs);
      if (stagger > 0) await new Promise((r) => setTimeout(r, stagger));
    }

    while (true) {
      const currentNum = nextAttempt++;
      if (currentNum > totalConnections) break;
      const result = await executeSingleLiveProbe({
        attemptNumber: currentNum,
        workerId,
        host,
        port,
        security,
        probeDepth,
        messagesPerConnection,
        sender,
        recipient,
        timeoutMs,
      });
      attempts.push(result);
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, totalConnections) }, (_, i) => worker(i + 1)));

  attempts.sort((a, b) => a.attemptNumber - b.attemptNumber);
  const totalDurationMs = Math.max(1, Date.now() - startedAt);
  const durationSec = totalDurationMs / 1000;

  // Build second-by-second timeline buckets
  const totalBuckets = Math.max(1, Math.ceil(durationSec));
  const timeline: ThroughputTimelinePoint[] = [];

  for (let sec = 1; sec <= totalBuckets; sec++) {
    const winStart = startedAt + (sec - 1) * 1000;
    const winEnd = startedAt + sec * 1000;
    const inBucket = attempts.filter((a) => a.finishedAt >= winStart && a.finishedAt < winEnd);
    const activeInBucket = attempts.filter((a) => a.startedAt < winEnd && a.finishedAt >= winStart);
    const lats = inBucket.map((a) => a.totalLatencyMs);

    const acceptedConns = inBucket.filter((a) => a.status === 'accepted').length;
    const throttled4xx = inBucket.filter((a) => a.status === 'throttled').length;
    const rejected5xx = inBucket.filter((a) => a.status === 'rejected' || a.status === 'error' || a.status === 'timeout').length;
    const deliveredMsgs = inBucket.reduce((acc, a) => acc + a.messagesAccepted, 0);
    const attemptedMsgs = inBucket.length * messagesPerConnection;

    const tlsVals = inBucket.filter((a) => a.tlsNegotiated).map((a) => a.tlsMs);
    const avgBucketTlsMs = tlsVals.length ? round1(tlsVals.reduce((a, b) => a + b, 0) / tlsVals.length) : 0;

    timeline.push({
      bucket: sec,
      label: `${sec}s`,
      attemptedConns: inBucket.length,
      acceptedConns,
      attemptedMsgs,
      deliveredMsgs,
      throttled4xx,
      rejected5xx,
      activeConcurrency: activeInBucket.length,
      queueDepth: Math.max(0, totalConnections - attempts.filter((a) => a.finishedAt < winEnd).length),
      avgLatencyMs: lats.length ? round1(lats.reduce((a, b) => a + b, 0) / lats.length) : 0,
      p95LatencyMs: percentile(lats, 95),
      tlsLatencyMs: avgBucketTlsMs,
      utilizationPct: Math.min(100, Math.round((activeInBucket.length / concurrency) * 100)),
    });
  }

  const connectionsAccepted = attempts.filter((a) => a.status === 'accepted').length;
  const connectionsThrottled = attempts.filter((a) => a.status === 'throttled').length;
  const connectionsFailed = attempts.filter((a) => a.status === 'rejected' || a.status === 'timeout' || a.status === 'error').length;

  const totalMessagesAttempted = totalConnections * messagesPerConnection;
  const messagesDelivered = attempts.reduce((sum, a) => sum + a.messagesAccepted, 0);
  const messagesThrottled = Math.max(0, totalMessagesAttempted - messagesDelivered);

  const acceptanceRatePct = round1((connectionsAccepted / totalConnections) * 100);
  const throttleRatePct = round1(((connectionsThrottled + connectionsFailed) / totalConnections) * 100);
  const allLatencies = attempts.map((a) => a.totalLatencyMs);
  const avgLatencyMs = allLatencies.length ? round1(allLatencies.reduce((a, b) => a + b, 0) / allLatencies.length) : 0;
  const p50LatencyMs = percentile(allLatencies, 50);
  const p95LatencyMs = percentile(allLatencies, 95);
  const p99LatencyMs = percentile(allLatencies, 99);

  // Detect tarpit slowdown (second half average latency > 2.5x first quarter latency & > 400ms)
  const q1 = attempts.slice(0, Math.max(1, Math.floor(attempts.length / 4))).map((a) => a.totalLatencyMs);
  const q4 = attempts.slice(Math.floor((attempts.length * 3) / 4)).map((a) => a.totalLatencyMs);
  const q1Avg = q1.reduce((a, b) => a + b, 0) / Math.max(1, q1.length);
  const q4Avg = q4.reduce((a, b) => a + b, 0) / Math.max(1, q4.length);
  const tarpitDetected = connectionsAccepted > 0 && q4Avg > Math.max(400, q1Avg * 2.5);

  const firstThrottleAttempt = attempts.find((a) => a.status === 'throttled' || a.status === 'rejected');
  const firstThrottleAt = firstThrottleAttempt ? firstThrottleAttempt.attemptNumber : null;

  const achievedConnPerSec = round2(connectionsAccepted / durationSec);
  const achievedMsgPerSec = round2(messagesDelivered / durationSec);
  const sustainableMsgPerSec = round2(
    connectionsAccepted === 0
      ? 0
      : throttleRatePct > 10
      ? achievedMsgPerSec * Math.max(0.4, 1 - throttleRatePct / 100)
      : achievedMsgPerSec
  );

  let bottleneck: ThroughputRunSummary['bottleneck'] = 'none';
  let bottleneckLabel = 'No Saturation Detected';
  const recommendations: string[] = [];

  if (connectionsAccepted === 0) {
    bottleneck = 'gateway_unreachable';
    bottleneckLabel = 'Target MTA Unreachable / Blocked';
    recommendations.push(`Verify firewall egress/ingress and SMTP listener on ${host}:${port}.`);
    recommendations.push('Check IP allowlisting or fail2ban/anvil bans if all probes returned connection refused/timeout.');
  } else if (connectionsThrottled > 0) {
    bottleneck = 'connection_rate_limit';
    bottleneckLabel = `4xx Rate-Limiting Engaged (Attempt #${firstThrottleAt})`;
    recommendations.push(
      `MTA actively throttled burst traffic starting at connection #${firstThrottleAt}. Cap outbound worker concurrency below ${Math.max(1, concurrency - 1)} and reuse persistent SMTP connections (PIPELINING / connection caching).`
    );
    recommendations.push('Enable exponential backoff on 421/450/451 deferrals to prevent cascading queue spikes.');
  } else if (tarpitDetected) {
    bottleneck = 'tarpit_throttling';
    bottleneckLabel = 'Adaptive Tarpit Latency Degradation';
    recommendations.push(
      `Tail latency degraded from ${round1(q1Avg)}ms to ${round1(q4Avg)}ms — target gateway appears to be applying progressive tarpit delays.`
    );
  } else if (p95LatencyMs > 800 && security !== 'none') {
    bottleneck = 'tls_overhead';
    bottleneckLabel = 'TLS Handshake Overhead';
    recommendations.push('Enable SMTP TLS session resumption & persistent connection caching to amortize handshake latency across multiple messages.');
  } else {
    recommendations.push(
      `Gateway sustained ${achievedConnPerSec} conn/s (${achievedMsgPerSec} msg/s) at concurrency ${concurrency} with ${p95LatencyMs}ms p95 latency.`
    );
    if (throttleRatePct === 0) {
      recommendations.push('No rate-limiting triggered at this burst size — confirm inbound anvil/ratelimit protections are active if this is a public MX.');
    }
  }

  const configSnippet = [
    `# Recommended Outbound Postfix Tuning for ${host}:${port}`,
    `default_destination_concurrency_limit = ${Math.max(2, Math.min(20, connectionsThrottled > 0 ? Math.max(2, Math.floor(concurrency * 0.7)) : concurrency))}`,
    `default_destination_rate_delay = ${connectionsThrottled > 0 ? '1s' : '0s'}`,
    `smtp_connection_cache_on_demand = yes`,
    `smtp_connection_reuse_count_limit = ${Math.max(10, messagesPerConnection * 5)}`,
    `smtp_tls_session_cache_database = btree:\${data_directory}/smtp_scache`,
  ].join('\n');

  // Measure real TLS handshake latency impact across overlapping concurrency levels
  const tlsNegotiatedAttempts = attempts.filter((a) => a.tlsNegotiated);
  const liveTlsEnabled = security !== 'none' && tlsNegotiatedAttempts.length > 0;
  const nonTlsLatencies = attempts.map((a) => Math.max(0, a.totalLatencyMs - (a.tlsNegotiated ? a.tlsMs : 0)));
  const baselineAvgLatencyMs = nonTlsLatencies.length
    ? round1(nonTlsLatencies.reduce((s, v) => s + v, 0) / nonTlsLatencies.length)
    : 0;
  const baselineP95LatencyMs = percentile(nonTlsLatencies, 95);
  const avgTlsOverheadMs = tlsNegotiatedAttempts.length
    ? round1(tlsNegotiatedAttempts.reduce((s, a) => s + a.tlsMs, 0) / tlsNegotiatedAttempts.length)
    : 0;
  const peakTlsOverheadMs = tlsNegotiatedAttempts.length
    ? round1(Math.max(...tlsNegotiatedAttempts.map((a) => a.tlsMs)))
    : 0;

  let lowConcurrencyTlsMs = avgTlsOverheadMs;
  let highConcurrencyTlsMs = avgTlsOverheadMs;
  if (tlsNegotiatedAttempts.length >= 2) {
    const scored = tlsNegotiatedAttempts
      .map((a) => {
        let overlap = 0;
        for (const b of attempts) {
          if (b.startedAt <= a.finishedAt && b.finishedAt >= a.startedAt) overlap += 1;
        }
        return { overlap, tlsMs: a.tlsMs };
      })
      .sort((x, y) => x.overlap - y.overlap);
    const sliceLen = Math.max(1, Math.ceil(scored.length / 4));
    const lowSlice = scored.slice(0, sliceLen);
    const highSlice = scored.slice(scored.length - sliceLen);
    lowConcurrencyTlsMs = round1(lowSlice.reduce((s, x) => s + x.tlsMs, 0) / lowSlice.length);
    highConcurrencyTlsMs = round1(highSlice.reduce((s, x) => s + x.tlsMs, 0) / highSlice.length);
  }
  const liveDeltaMs = round1(Math.max(0, avgLatencyMs - baselineAvgLatencyMs));
  const liveDeltaPct = baselineAvgLatencyMs > 0 ? round1((liveDeltaMs / baselineAvgLatencyMs) * 100) : 0;
  const liveAmpFactor =
    lowConcurrencyTlsMs > 0 ? round2(Math.max(1, highConcurrencyTlsMs / lowConcurrencyTlsMs)) : 1;
  const liveThroughputPenaltyPct =
    avgLatencyMs > 0 ? round1((liveDeltaMs / avgLatencyMs) * 100) : 0;

  const tlsImpact: TlsHandshakeImpactSummary = {
    enabled: liveTlsEnabled,
    mode: liveTlsEnabled ? 'live_measured' : 'plaintext',
    sessionResumptionEnabled: false,
    avgTlsOverheadMs,
    peakTlsOverheadMs,
    baselineAvgLatencyMs,
    baselineP95LatencyMs,
    latencyDeltaMs: liveDeltaMs,
    latencyDeltaPct: liveDeltaPct,
    highConcurrencyTlsMs,
    lowConcurrencyTlsMs,
    concurrencyAmplificationFactor: liveAmpFactor,
    throughputPenaltyPct: liveThroughputPenaltyPct,
  };

  const summary: ThroughputRunSummary = {
    capacityGrade: computeCapacityGrade(acceptanceRatePct, throttleRatePct, p95LatencyMs),
    bottleneck,
    bottleneckLabel,
    totalDurationMs,
    totalConnectionsAttempted: totalConnections,
    connectionsAccepted,
    connectionsThrottled,
    connectionsFailed,
    totalMessagesAttempted,
    messagesDelivered,
    messagesThrottled,
    acceptanceRatePct,
    throttleRatePct,
    achievedConnPerSec,
    achievedMsgPerSec,
    sustainableMsgPerSec,
    estimatedHourlyCapacity: Math.round(sustainableMsgPerSec * 3600),
    p50LatencyMs,
    p95LatencyMs,
    p99LatencyMs,
    avgLatencyMs,
    peakQueueDepth: Math.max(...timeline.map((t) => t.queueDepth), 0),
    firstThrottleAt,
    tarpitDetected,
    tlsImpact,
    recommendations,
    configSnippet,
  };

  const runRecord: ThroughputRunRecord = {
    id: `mta_live_${crypto.randomBytes(6).toString('hex')}`,
    mode: 'live_mta',
    targetLabel: `${host}:${port} (${probeDepth})`,
    profileId: 'live_probe',
    config: {
      host,
      port,
      security,
      probeDepth,
      concurrency,
      minConcurrency,
      maxConcurrency,
      totalConnections,
      messagesPerConnection,
      rampUpMs,
      timeoutMs,
    },
    summary,
    timeline,
    attempts,
    createdAt: Date.now(),
  };

  persistRun(runRecord);
  return runRecord;
}

// ============================================================================
// ENGINE 2: OUTBOUND MTA CAPACITY & RATE-LIMIT POLICY SIMULATOR
// ============================================================================

export function runMtaCapacityPolicySimulation(input: {
  profileId?: string;
  customLimits?: Partial<MtaCapacityProfile>;
  trafficPattern?: TrafficPattern;
  durationSec?: number;
  targetMsgPerSec?: number;
  targetConnPerSec?: number;
  outboundConcurrency?: number;
  minConcurrency?: number;
  maxConcurrency?: number;
  msgsPerConnection?: number;
  enableStarttls?: boolean;
  enableTlsSessionResumption?: boolean;
  enablePipelining?: boolean;
  retryDeferredQueue?: boolean;
  packetLossPct?: number;
}): ThroughputRunRecord {
  const baseProfile =
    MTA_CAPACITY_PROFILES.find((p) => p.id === input.profileId) || MTA_CAPACITY_PROFILES[0];

  const limits: MtaCapacityProfile = {
    ...baseProfile,
    maxConcurrentSessions: Math.min(25000, Math.max(1, Math.round(Number(input.customLimits?.maxConcurrentSessions ?? baseProfile.maxConcurrentSessions)))),
    maxConnPerMin: Math.min(720000, Math.max(1, Math.round(Number(input.customLimits?.maxConnPerMin ?? baseProfile.maxConnPerMin)))),
    maxMsgPerMin: Math.min(3000000, Math.max(1, Math.round(Number(input.customLimits?.maxMsgPerMin ?? baseProfile.maxMsgPerMin)))),
    maxMsgsPerConn: Math.min(500, Math.max(1, Math.round(Number(input.customLimits?.maxMsgsPerConn ?? baseProfile.maxMsgsPerConn)))),
    baseLatencyMs: Math.min(2000, Math.max(5, Math.round(Number(input.customLimits?.baseLatencyMs ?? baseProfile.baseLatencyMs)))),
    tlsOverheadMs: Math.min(2000, Math.max(0, Math.round(Number(input.customLimits?.tlsOverheadMs ?? baseProfile.tlsOverheadMs)))),
    tarpitPenaltyMs: Math.min(5000, Math.max(0, Math.round(Number(input.customLimits?.tarpitPenaltyMs ?? baseProfile.tarpitPenaltyMs)))),
  };

  const trafficPattern: TrafficPattern =
    input.trafficPattern === 'ramp_up' ||
    input.trafficPattern === 'spike_burst' ||
    input.trafficPattern === 'wave_blast' ||
    input.trafficPattern === 'high_volume_stress'
      ? input.trafficPattern
      : 'steady';
  const durationSec = Math.min(120, Math.max(10, Math.round(Number(input.durationSec) || 30)));
  const isStressTest = trafficPattern === 'high_volume_stress';
  const targetConnPerSec = isStressTest
    ? Math.min(10000, Math.max(10, Math.round(Number(input.targetConnPerSec) || 10000)))
    : Math.min(10000, Math.max(0, Math.round(Number(input.targetConnPerSec) || 0)));
  const targetMsgPerSec = Math.min(50000, Math.max(1, Number(input.targetMsgPerSec) || 12));
  const rawMaxConcurrency = Number(
    input.maxConcurrency ?? input.outboundConcurrency ?? (isStressTest ? targetConnPerSec : 10)
  );
  const maxConcurrency = Math.min(
    15000,
    Math.max(1, Math.round(Number.isFinite(rawMaxConcurrency) ? rawMaxConcurrency : 10))
  );
  const rawMinConcurrency = Number(input.minConcurrency ?? 1);
  const minConcurrency = Math.min(
    maxConcurrency,
    Math.max(1, Math.round(Number.isFinite(rawMinConcurrency) ? rawMinConcurrency : 1))
  );
  const outboundConcurrency = maxConcurrency;
  const msgsPerConnection = Math.min(200, Math.max(1, Math.round(Number(input.msgsPerConnection) || 10)));
  const enableStarttls = input.enableStarttls !== false;
  const enableTlsSessionResumption = Boolean(input.enableTlsSessionResumption);
  const enablePipelining = input.enablePipelining !== false;
  const retryDeferredQueue = input.retryDeferredQueue !== false;
  const rawPacketLoss = Number(input.packetLossPct ?? 0);
  const packetLossPct = round1(Math.min(50, Math.max(0, Number.isFinite(rawPacketLoss) ? rawPacketLoss : 0)));
  const lossFraction = packetLossPct / 100;
  // Mathis-inspired TCP congestion efficiency factor under sustained packet loss
  const tcpEfficiency = packetLossPct === 0 ? 1 : Math.max(0.12, 1 / (1 + Math.sqrt(lossFraction) * 1.9));
  const connDropFraction = packetLossPct === 0 ? 0 : Math.min(0.85, lossFraction * 0.9);

  // Token-bucket simulation with 1-second ticks
  const connRatePerSec = limits.maxConnPerMin / 60;
  const msgRatePerSec = limits.maxMsgPerMin / 60;
  // Tighter burst allowance at high throughput so 10k conn/s stress bursts reveal saturation realistically
  const burstMultiplier = connRatePerSec >= 500 || isStressTest ? 1.25 : 5;
  const bucketCapMultiplier = connRatePerSec >= 500 || isStressTest ? 1.5 : 6;
  let connTokens = Math.max(2, Math.min(limits.maxConnPerMin, connRatePerSec * burstMultiplier));
  let msgTokens = Math.max(2, Math.min(limits.maxMsgPerMin, msgRatePerSec * burstMultiplier));
  const maxConnBucket = Math.max(2, Math.min(limits.maxConnPerMin, connRatePerSec * bucketCapMultiplier));
  const maxMsgBucket = Math.max(2, Math.min(limits.maxMsgPerMin, msgRatePerSec * bucketCapMultiplier));

  let queuedMsgs = 0;
  let totalConnectionsAttempted = 0;
  let connectionsAccepted = 0;
  let connectionsThrottled = 0;
  let connectionsDroppedByLoss = 0;
  let totalMessagesLostByLoss = 0;
  let totalMessagesAttempted = 0;
  let messagesDelivered = 0;
  let messagesThrottled = 0;
  let firstThrottleAt: number | null = null;
  let peakQueueDepth = 0;
  let peakConnPerSec = 0;
  const retransmitDelaySamples: number[] = [];

  let concurrencyHits = 0;
  let connRateHits = 0;
  let msgQuotaHits = 0;

  const timeline: ThroughputTimelinePoint[] = [];
  const latencySamples: number[] = [];
  const baselineLatencySamples: number[] = [];
  const tlsTickStats: Array<{ concurrency: number; tlsMs: number }> = [];

  const effectiveMsgsPerConn = Math.min(msgsPerConnection, limits.maxMsgsPerConn);
  const effectiveTlsHandshakeMs = enableStarttls
    ? limits.tlsOverheadMs * (enableTlsSessionResumption ? 0.35 : 1.0)
    : 0;
  const basePerMsgServiceMs = limits.baseLatencyMs * (enablePipelining ? 0.65 : 1.0);
  const perMsgServiceMs = basePerMsgServiceMs + effectiveTlsHandshakeMs / effectiveMsgsPerConn;

  for (let sec = 1; sec <= durationSec; sec++) {
    // Refill token buckets
    connTokens = Math.min(maxConnBucket, connTokens + connRatePerSec);
    msgTokens = Math.min(maxMsgBucket, msgTokens + msgRatePerSec);

    // Workload demand multiplier by traffic pattern
    let multiplier = 1.0;
    const progress = sec / durationSec;
    if (trafficPattern === 'ramp_up') {
      multiplier = 0.25 + progress * 1.5;
    } else if (trafficPattern === 'spike_burst') {
      const burstStart = Math.floor(durationSec * 0.3);
      const burstEnd = Math.floor(durationSec * 0.55);
      multiplier = sec >= burstStart && sec <= burstEnd ? 2.6 : 0.65;
    } else if (trafficPattern === 'wave_blast') {
      multiplier = 0.55 + 0.95 * (0.5 + 0.5 * Math.sin(progress * Math.PI * 4));
    } else if (trafficPattern === 'high_volume_stress') {
      // Multi-stage burst envelope: rapid warmup -> peak stress plateau (100%) -> brief shock wave -> drain recovery
      if (progress < 0.15) {
        multiplier = 0.12 + (progress / 0.15) * 0.43; // 12% -> 55%
      } else if (progress < 0.3) {
        multiplier = 0.55 + ((progress - 0.15) / 0.15) * 0.45; // 55% -> 100%
      } else if (progress < 0.6) {
        // Peak burst plateau oscillating 92%–100% of targetConnPerSec (up to 10,000 conn/s)
        multiplier = 0.96 + 0.04 * Math.sin(((progress - 0.3) / 0.3) * Math.PI * 4);
      } else if (progress < 0.78) {
        // Secondary relief/surge pulse
        multiplier = 0.72 + 0.28 * Math.max(0, Math.sin(((progress - 0.6) / 0.18) * Math.PI));
      } else {
        // Cooldown / queue drain phase
        multiplier = Math.max(0.08, 0.45 * (1 - (progress - 0.78) / 0.22));
      }
    }

    let demandMsgs: number;
    let neededConns: number;
    let attemptedConns: number;

    if (isStressTest && targetConnPerSec > 0) {
      const burstConns = Math.max(1, Math.min(10000, Math.round(targetConnPerSec * multiplier)));
      const burstNewMsgs = burstConns * effectiveMsgsPerConn;
      const retrySlice = retryDeferredQueue ? Math.min(queuedMsgs, Math.ceil(burstNewMsgs * 0.35)) : 0;
      if (retryDeferredQueue) {
        queuedMsgs = Math.max(0, queuedMsgs - retrySlice);
      }
      demandMsgs = burstNewMsgs + retrySlice;
      neededConns = burstConns;
      attemptedConns = Math.min(maxConcurrency, Math.max(minConcurrency, burstConns));
    } else {
      const newArrivalMsgs = Math.max(1, Math.round(targetMsgPerSec * multiplier));
      demandMsgs = newArrivalMsgs + (retryDeferredQueue ? Math.min(queuedMsgs, Math.ceil(targetMsgPerSec * 0.8)) : 0);
      if (retryDeferredQueue) {
        queuedMsgs = Math.max(0, queuedMsgs - (demandMsgs - newArrivalMsgs));
      }
      neededConns = Math.max(1, Math.ceil(demandMsgs / effectiveMsgsPerConn));
      attemptedConns = Math.min(maxConcurrency, Math.max(minConcurrency, neededConns));
    }

    if (attemptedConns > peakConnPerSec) peakConnPerSec = attemptedConns;

    // 1. Concurrency cap check
    const allowedByConcurrency = Math.min(attemptedConns, limits.maxConcurrentSessions);
    if (attemptedConns > limits.maxConcurrentSessions) concurrencyHits += 1;

    // 2. Connection rate token bucket check
    const rawAcceptedConns = Math.min(allowedByConcurrency, Math.floor(connTokens));
    const throttledConns = Math.max(0, attemptedConns - rawAcceptedConns);
    connTokens = Math.max(0, connTokens - rawAcceptedConns);
    if (allowedByConcurrency > rawAcceptedConns) connRateHits += 1;

    // 2b. Packet-loss connection drops / SYN timeouts
    const droppedByLoss =
      packetLossPct > 0
        ? Math.min(rawAcceptedConns, Math.round(rawAcceptedConns * connDropFraction))
        : 0;
    const acceptedConns = Math.max(0, rawAcceptedConns - droppedByLoss);

    // 3. Throughput capacity bounded by accepted connections + service time (scaled by TCP loss efficiency) + message quota
    const effectiveServiceMs = perMsgServiceMs / tcpEfficiency;
    const serviceCapacityPerConn = Math.max(1, Math.floor(1000 / Math.max(5, effectiveServiceMs)));
    const maxMsgsFromConns = acceptedConns * Math.min(effectiveMsgsPerConn, serviceCapacityPerConn);
    const desiredMsgsOnAccepted = Math.min(demandMsgs, maxMsgsFromConns);
    const preLossDelivered = Math.min(desiredMsgsOnAccepted, Math.floor(msgTokens));
    const msgsLostToPacketLoss =
      packetLossPct > 0
        ? Math.max(
            droppedByLoss * effectiveMsgsPerConn,
            Math.round(preLossDelivered * Math.min(0.75, lossFraction * 0.65))
          )
        : 0;
    const deliveredMsgs = Math.max(
      0,
      Math.min(preLossDelivered, preLossDelivered - Math.round(preLossDelivered * Math.min(0.75, lossFraction * 0.65)))
    );
    msgTokens = Math.max(0, msgTokens - deliveredMsgs);
    if (desiredMsgsOnAccepted > preLossDelivered) msgQuotaHits += 1;

    const throttledMsgs = Math.max(0, demandMsgs - deliveredMsgs);
    if (throttledMsgs > 0 && retryDeferredQueue) {
      queuedMsgs += throttledMsgs;
    }
    if (queuedMsgs > peakQueueDepth) peakQueueDepth = queuedMsgs;

    if ((throttledConns > 0 || throttledMsgs > 0 || droppedByLoss > 0) && firstThrottleAt === null) {
      firstThrottleAt = sec;
    }

    const loadRatio = Math.min(
      isStressTest ? 3.0 : 1.5,
      Math.max(
        demandMsgs / Math.max(1, msgRatePerSec),
        neededConns / Math.max(1, connRatePerSec)
      )
    );
    const tarpitExtra = throttledMsgs > 0 ? Math.round(limits.tarpitPenaltyMs * Math.min(1, throttledMsgs / Math.max(1, demandMsgs))) : 0;
    const baseRttCore = limits.baseLatencyMs + loadRatio * 24 + tarpitExtra;
    // TCP retransmission / RTO delay inflation from packet loss
    const retransmitDelayMs =
      packetLossPct > 0
        ? round1(baseRttCore * (lossFraction * 3.8 + Math.pow(lossFraction, 2) * 14))
        : 0;
    retransmitDelaySamples.push(retransmitDelayMs);
    const baseAvgLatencyMs = round1(baseRttCore + retransmitDelayMs);
    // Nonlinear CPU contention factor for asymmetric TLS handshakes under high connection concurrency
    const concurrencyRatio = Math.min(2.0, attemptedConns / Math.max(1, Math.min(limits.maxConcurrentSessions, maxConcurrency)));
    const scalePenalty = attemptedConns >= 100 ? Math.min(0.6, Math.log10(attemptedConns / 50) * 0.25) : 0;
    const tlsContentionFactor =
      1 +
      (Math.pow(concurrencyRatio, 1.35) + scalePenalty) *
        (enableTlsSessionResumption ? 0.45 : 1.85);
    const tickTlsLatencyMs = enableStarttls
      ? round1((effectiveTlsHandshakeMs / Math.max(1, effectiveMsgsPerConn * 0.5)) * tlsContentionFactor)
      : 0;
    const avgLatencyMs = round1(baseAvgLatencyMs + tickTlsLatencyMs);
    const p95Spread = (throttledMsgs > 0 ? 1.55 : 1.28) + lossFraction * 2.2;
    const baseP95Ms = round1(baseAvgLatencyMs * p95Spread);
    const p95LatencyMs = round1(avgLatencyMs * p95Spread);
    latencySamples.push(avgLatencyMs, p95LatencyMs);
    baselineLatencySamples.push(baseAvgLatencyMs, baseP95Ms);
    tlsTickStats.push({ concurrency: acceptedConns, tlsMs: tickTlsLatencyMs });

    totalConnectionsAttempted += attemptedConns;
    connectionsAccepted += acceptedConns;
    connectionsThrottled += throttledConns;
    connectionsDroppedByLoss += droppedByLoss;
    totalMessagesLostByLoss += Math.min(demandMsgs, msgsLostToPacketLoss);
    totalMessagesAttempted += demandMsgs;
    messagesDelivered += deliveredMsgs;
    messagesThrottled += throttledMsgs;

    const utilizationPct = Math.min(
      100,
      Math.round(
        Math.max(
          (acceptedConns / Math.max(1, limits.maxConcurrentSessions)) * 100,
          (acceptedConns / Math.max(1, connRatePerSec)) * 100,
          (deliveredMsgs / Math.max(1, msgRatePerSec)) * 100
        )
      )
    );

    timeline.push({
      bucket: sec,
      label: `${sec}s`,
      attemptedConns,
      acceptedConns,
      attemptedMsgs: demandMsgs,
      deliveredMsgs,
      throttled4xx: throttledMsgs,
      rejected5xx: droppedByLoss,
      activeConcurrency: acceptedConns,
      queueDepth: queuedMsgs,
      avgLatencyMs,
      p95LatencyMs,
      tlsLatencyMs: tickTlsLatencyMs,
      utilizationPct,
    });
  }

  const acceptanceRatePct = round1((messagesDelivered / Math.max(1, totalMessagesAttempted)) * 100);
  const throttleRatePct = round1((messagesThrottled / Math.max(1, totalMessagesAttempted)) * 100);
  const achievedConnPerSec = round2(connectionsAccepted / durationSec);
  const achievedMsgPerSec = round2(messagesDelivered / durationSec);

  // Theoretical sustainable outbound rate under these exact limits, pooling settings & packet loss
  const connLimitedMsgPerSec = (limits.maxConnPerMin / 60) * effectiveMsgsPerConn * (1 - connDropFraction);
  const concurrencyLimitedMsgPerSec =
    limits.maxConcurrentSessions * (1000 / Math.max(10, perMsgServiceMs / tcpEfficiency));
  const sustainableMsgPerSec = round2(
    Math.min(limits.maxMsgPerMin / 60, connLimitedMsgPerSec, concurrencyLimitedMsgPerSec) * tcpEfficiency
  );
  const baselineConcurrencyMsgPerSec =
    limits.maxConcurrentSessions * (1000 / Math.max(10, basePerMsgServiceMs));
  const baselineSustainableMsgPerSec = round2(
    Math.min(limits.maxMsgPerMin / 60, (limits.maxConnPerMin / 60) * effectiveMsgsPerConn, baselineConcurrencyMsgPerSec)
  );

  const avgLatencyMs = round1(latencySamples.reduce((a, b) => a + b, 0) / Math.max(1, latencySamples.length));
  const p50LatencyMs = percentile(latencySamples, 50);
  const p95LatencyMs = percentile(latencySamples, 95);
  const p99LatencyMs = percentile(latencySamples, 99);

  const baselineAvgLatencyMs = round1(
    baselineLatencySamples.reduce((a, b) => a + b, 0) / Math.max(1, baselineLatencySamples.length)
  );
  const baselineP95LatencyMs = percentile(baselineLatencySamples, 95);
  const tlsValues = tlsTickStats.map((t) => t.tlsMs);
  const avgTlsOverheadMs = tlsValues.length
    ? round1(tlsValues.reduce((s, v) => s + v, 0) / tlsValues.length)
    : 0;
  const peakTlsOverheadMs = tlsValues.length ? round1(Math.max(...tlsValues)) : 0;
  const sortedTlsByConc = [...tlsTickStats].sort((a, b) => a.concurrency - b.concurrency);
  const qLen = Math.max(1, Math.ceil(sortedTlsByConc.length / 4));
  const lowTlsSlice = sortedTlsByConc.slice(0, qLen);
  const highTlsSlice = sortedTlsByConc.slice(sortedTlsByConc.length - qLen);
  const lowConcurrencyTlsMs = lowTlsSlice.length
    ? round1(lowTlsSlice.reduce((s, x) => s + x.tlsMs, 0) / lowTlsSlice.length)
    : 0;
  const highConcurrencyTlsMs = highTlsSlice.length
    ? round1(highTlsSlice.reduce((s, x) => s + x.tlsMs, 0) / highTlsSlice.length)
    : 0;
  const latencyDeltaMs = round1(Math.max(0, avgLatencyMs - baselineAvgLatencyMs));
  const latencyDeltaPct = baselineAvgLatencyMs > 0 ? round1((latencyDeltaMs / baselineAvgLatencyMs) * 100) : 0;
  const concurrencyAmplificationFactor =
    lowConcurrencyTlsMs > 0 ? round2(Math.max(1, highConcurrencyTlsMs / lowConcurrencyTlsMs)) : 1;
  const throughputPenaltyPct =
    baselineSustainableMsgPerSec > 0
      ? round1(Math.max(0, ((baselineSustainableMsgPerSec - sustainableMsgPerSec) / baselineSustainableMsgPerSec) * 100))
      : 0;

  const tlsImpact: TlsHandshakeImpactSummary = {
    enabled: enableStarttls,
    mode: enableStarttls ? 'starttls_simulated' : 'plaintext',
    sessionResumptionEnabled: enableStarttls && enableTlsSessionResumption,
    avgTlsOverheadMs,
    peakTlsOverheadMs,
    baselineAvgLatencyMs,
    baselineP95LatencyMs,
    latencyDeltaMs,
    latencyDeltaPct,
    highConcurrencyTlsMs,
    lowConcurrencyTlsMs,
    concurrencyAmplificationFactor,
    throughputPenaltyPct,
  };

  const avgRetransmitDelayMs = retransmitDelaySamples.length
    ? round1(retransmitDelaySamples.reduce((s, v) => s + v, 0) / retransmitDelaySamples.length)
    : 0;
  const peakRetransmitDelayMs = retransmitDelaySamples.length
    ? round1(Math.max(...retransmitDelaySamples))
    : 0;
  const resilienceGrade: PacketLossImpactSummary['resilienceGrade'] =
    packetLossPct === 0 || (packetLossPct <= 2 && acceptanceRatePct >= 85)
      ? 'Resilient'
      : packetLossPct <= 8 && acceptanceRatePct >= 65
      ? 'Degraded'
      : packetLossPct <= 20
      ? 'Fragile'
      : 'Severe Loss';

  const packetLossImpact: PacketLossImpactSummary = {
    packetLossPct,
    tcpEfficiencyPct: round1(tcpEfficiency * 100),
    connectionsDropped: connectionsDroppedByLoss,
    messagesLostOrRetried: totalMessagesLostByLoss,
    avgRetransmitDelayMs,
    peakRetransmitDelayMs,
    resilienceGrade,
  };

  let bottleneck: ThroughputRunSummary['bottleneck'] = 'none';
  let bottleneckLabel = 'Within Safe MTA Headroom';
  const recommendations: string[] = [];

  if (packetLossPct >= 5 && connectionsDroppedByLoss >= connectionsThrottled) {
    bottleneck = 'network_packet_loss';
    bottleneckLabel = `Network Packet Loss (${packetLossPct}% loss · ${resilienceGrade})`;
    recommendations.push(
      `Simulated ${packetLossPct}% packet loss dropped ${connectionsDroppedByLoss.toLocaleString()} connections and reduced effective TCP efficiency to ${packetLossImpact.tcpEfficiencyPct}% (+${avgRetransmitDelayMs}ms avg retransmit delay).`
    );
    recommendations.push(
      'Use BBR congestion control, lower smtp_connect_timeout / retry backoff jitter, and route outbound SMTP over multi-path redundant egress links to improve degraded-network resilience.'
    );
  } else if (messagesThrottled === 0) {
    recommendations.push(
      `Profile "${limits.name}" absorbed ${messagesDelivered} messages over ${durationSec}s with 0% throttling (headroom up to ~${sustainableMsgPerSec} msg/s).`
    );
  } else if (msgQuotaHits >= connRateHits && msgQuotaHits >= concurrencyHits) {
    bottleneck = 'message_quota';
    bottleneckLabel = `Message Rate Quota Ceiling (${limits.maxMsgPerMin} msg/min)`;
    recommendations.push(
      `Outbound demand (${targetMsgPerSec} msg/s) exceeded the ${limits.maxMsgPerMin} msg/min (${round2(msgRatePerSec)} msg/s) MTA quota at t=${firstThrottleAt}s, peaking at ${peakQueueDepth} queued messages.`
    );
    recommendations.push(
      `Shard outbound campaigns across multiple dedicated sending IPs/MTA pools or pace queue dispatch to ≤ ${Math.max(1, Math.floor(msgRatePerSec * 0.85))} msg/s.`
    );
  } else if (connRateHits >= concurrencyHits) {
    bottleneck = 'connection_rate_limit';
    bottleneckLabel = `Connection Rate Limit (${limits.maxConnPerMin} conn/min)`;
    recommendations.push(
      `New TCP/SMTP connection rate hit ${limits.maxConnPerMin} conn/min. Increase messages-per-connection multiplexing from ${msgsPerConnection} toward ${limits.maxMsgsPerConn} using persistent connection caching.`
    );
  } else {
    bottleneck = 'concurrency_cap';
    bottleneckLabel = `Max Concurrent Sessions (${limits.maxConcurrentSessions})`;
    recommendations.push(
      `Outbound worker pool (${outboundConcurrency}) exceeded the MTA's ${limits.maxConcurrentSessions} concurrent session limit. Clamp client concurrency to ${limits.maxConcurrentSessions} and enable PIPELINING.`
    );
  }

  if (enableStarttls && (msgsPerConnection < 5 || tlsImpact.latencyDeltaPct >= 20)) {
    recommendations.push(
      `TLS handshake contention added +${tlsImpact.avgTlsOverheadMs}ms avg (+${tlsImpact.latencyDeltaPct}% over plaintext baseline; peak ${tlsImpact.peakTlsOverheadMs}ms at high concurrency, ${tlsImpact.concurrencyAmplificationFactor}x amplification). ${
        enableTlsSessionResumption
          ? 'Increase connection pooling (messages per session) or offload TLS termination to ECDSA-capable frontends.'
          : 'Enable TLS 1.3 session resumption / tickets (smtp_tls_session_cache_database) and raise messages-per-connection reuse.'
      }`
    );
  }

  if (peakConnPerSec >= 1000) {
    const recommendedNodes = Math.max(2, Math.ceil(peakConnPerSec / 1500));
    recommendations.push(
      `High-volume stress burst peaked at ${peakConnPerSec.toLocaleString()} conn/s — shard outbound relay load across ≥${recommendedNodes} MTA nodes with SO_REUSEPORT, expanded ephemeral port range (1024–65535), and ulimit -n ≥ ${Math.max(65536, peakConnPerSec * 4)}.`
    );
  }

  const safeConcurrency = Math.min(outboundConcurrency, limits.maxConcurrentSessions);
  const configSnippet = [
    `# Tuned Outbound MTA Configuration for ${limits.name}`,
    `default_destination_concurrency_limit = ${safeConcurrency}`,
    `smtp_connection_cache_on_demand = yes`,
    `smtp_connection_reuse_count_limit = ${limits.maxMsgsPerConn}`,
    `default_destination_rate_delay = ${sustainableMsgPerSec < 2 ? '1s' : '0s'}`,
    ...(peakConnPerSec >= 1000
      ? [
          `# High-Volume Stress Tuning (Peak ${peakConnPerSec.toLocaleString()} conn/s)`,
          `default_process_limit = ${Math.min(1000, Math.max(200, Math.ceil(peakConnPerSec / 10)))}`,
          `anvil_rate_time_unit = 1s`,
          `smtpd_client_connection_rate_limit = ${Math.ceil(limits.maxConnPerMin / 60)}`,
          `# sysctl: net.ipv4.ip_local_port_range="1024 65535" net.core.somaxconn=65535`,
        ]
      : []),
    `# Sustainable Throughput Target: ~${sustainableMsgPerSec.toLocaleString()} msg/s (${Math.round(sustainableMsgPerSec * 3600).toLocaleString()} msg/hr)`,
  ].join('\n');

  const summary: ThroughputRunSummary = {
    capacityGrade: computeCapacityGrade(acceptanceRatePct, throttleRatePct, p95LatencyMs),
    bottleneck,
    bottleneckLabel,
    totalDurationMs: durationSec * 1000,
    totalConnectionsAttempted,
    connectionsAccepted,
    connectionsThrottled,
    connectionsFailed: connectionsDroppedByLoss,
    totalMessagesAttempted,
    messagesDelivered,
    messagesThrottled,
    acceptanceRatePct,
    throttleRatePct,
    achievedConnPerSec,
    peakConnPerSec,
    targetConnPerSec: isStressTest ? targetConnPerSec : undefined,
    achievedMsgPerSec,
    sustainableMsgPerSec,
    estimatedHourlyCapacity: Math.round(sustainableMsgPerSec * 3600),
    p50LatencyMs,
    p95LatencyMs,
    p99LatencyMs,
    avgLatencyMs,
    peakQueueDepth,
    firstThrottleAt,
    tarpitDetected: messagesThrottled > 0 && limits.tarpitPenaltyMs >= 400,
    tlsImpact,
    packetLossImpact,
    recommendations,
    configSnippet,
  };

  const runRecord: ThroughputRunRecord = {
    id: `mta_sim_${crypto.randomBytes(6).toString('hex')}`,
    mode: 'policy_simulator',
    targetLabel: isStressTest
      ? `${limits.name} · Stress ${targetConnPerSec.toLocaleString()} conn/s${packetLossPct > 0 ? ` (${packetLossPct}% loss)` : ''}`
      : `${limits.name} · ${trafficPattern.replace(/_/g, ' ')}${packetLossPct > 0 ? ` (${packetLossPct}% loss)` : ''}`,
    profileId: limits.id,
    config: {
      profileId: limits.id,
      limits,
      trafficPattern,
      durationSec,
      targetMsgPerSec,
      targetConnPerSec: isStressTest ? targetConnPerSec : undefined,
      outboundConcurrency,
      minConcurrency,
      maxConcurrency,
      msgsPerConnection,
      enableStarttls,
      enableTlsSessionResumption: enableStarttls && enableTlsSessionResumption,
      enablePipelining,
      retryDeferredQueue,
      packetLossPct,
      isStressTest,
    },
    summary,
    timeline,
    attempts: [],
    createdAt: Date.now(),
  };

  persistRun(runRecord);
  return runRecord;
}

// ============================================================================
// PERSISTENCE & QUERIES
// ============================================================================

function persistRun(run: ThroughputRunRecord) {
  const db = getDb();
  db.prepare(`
    INSERT INTO smtp_throughput_runs (
      id, mode, target_label, profile_id, config_json, summary_json,
      timeline_json, attempts_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    run.id,
    run.mode,
    run.targetLabel,
    run.profileId,
    JSON.stringify(run.config),
    JSON.stringify(run.summary),
    JSON.stringify(run.timeline),
    JSON.stringify(run.attempts),
    run.createdAt
  );

  try {
    const isHealthy = run.summary.throttleRatePct <= 15 && run.summary.acceptanceRatePct >= 80;
    recordSmtpEventLog({
      eventType: run.mode === 'live_mta' ? 'mta_throughput_live' : 'mta_throughput_sim',
      polarity: isHealthy ? 'positive' : 'negative',
      testClass: 'diagnostic',
      classification: 'MTA Capacity & Rate-Limiting',
      severity: isHealthy ? 'Info' : run.summary.acceptanceRatePct === 0 ? 'High' : 'Medium',
      outcome: isHealthy ? 'PASS' : run.summary.acceptanceRatePct === 0 ? 'FAIL' : 'WARN',
      source: 'smtp_throughput_simulator',
      targetHost: run.mode === 'live_mta' ? String(run.config.host || run.targetLabel) : run.profileId,
      targetPort: run.mode === 'live_mta' ? Number(run.config.port || 25) : 0,
      domain: '',
      templateName: run.mode === 'live_mta' ? 'Live MTA Throughput Probe' : 'MTA Capacity Policy Simulation',
      expectedAction: 'ALLOW',
      actualAction: run.summary.connectionsThrottled > 0 || run.summary.messagesThrottled > 0 ? 'THROTTLE' : 'ALLOW',
      latencyMs: Math.round(run.summary.p95LatencyMs),
      summary: `${run.targetLabel}: ${run.summary.sustainableMsgPerSec} msg/s sustainable (${run.summary.throttleRatePct}% throttled, Grade ${run.summary.capacityGrade})`,
      details: { runId: run.id, bottleneck: run.summary.bottleneckLabel, summary: run.summary },
    });
  } catch {
    // non-fatal
  }
}

function mapRunRow(row: any): ThroughputRunRecord {
  return {
    id: String(row.id),
    mode: (row.mode === 'live_mta' ? 'live_mta' : 'policy_simulator') as ThroughputRunMode,
    targetLabel: String(row.target_label),
    profileId: String(row.profile_id),
    config: JSON.parse(String(row.config_json || '{}')),
    summary: JSON.parse(String(row.summary_json || '{}')),
    timeline: JSON.parse(String(row.timeline_json || '[]')),
    attempts: JSON.parse(String(row.attempts_json || '[]')),
    createdAt: Number(row.created_at),
  };
}

export function getThroughputOverview(): ThroughputOverview {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM smtp_throughput_runs ORDER BY created_at DESC LIMIT 30').all();
  const parsed = rows.map(mapRunRow);

  const recentRuns = parsed.map((r) => ({
    id: r.id,
    mode: r.mode,
    targetLabel: r.targetLabel,
    profileId: r.profileId,
    config: r.config,
    summary: r.summary,
    createdAt: r.createdAt,
    timelineCount: r.timeline.length,
    attemptCount: r.attempts.length,
  }));

  const liveRuns = parsed.filter((r) => r.mode === 'live_mta').length;
  const simulatedRuns = parsed.filter((r) => r.mode === 'policy_simulator').length;
  const bestSustainableMsgPerSec = parsed.length
    ? round2(Math.max(...parsed.map((r) => r.summary.sustainableMsgPerSec || 0)))
    : 0;
  const avgThrottleRatePct = parsed.length
    ? round1(parsed.reduce((acc, r) => acc + (r.summary.throttleRatePct || 0), 0) / parsed.length)
    : 0;

  return {
    profiles: MTA_CAPACITY_PROFILES,
    recentRuns,
    stats: {
      totalRuns: parsed.length,
      liveRuns,
      simulatedRuns,
      bestSustainableMsgPerSec,
      avgThrottleRatePct,
    },
  };
}

export function getThroughputRunById(id: string): ThroughputRunRecord | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_throughput_runs WHERE id = ?').get(id);
  return row ? mapRunRow(row) : null;
}

export function deleteThroughputRun(id: string): { deleted: boolean } {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_throughput_runs WHERE id = ?').run(id);
  return { deleted: info.changes > 0 };
}

export function clearThroughputRuns(): { deleted: number } {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_throughput_runs').run();
  return { deleted: info.changes };
}
