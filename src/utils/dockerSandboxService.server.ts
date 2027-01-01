import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import axios from 'axios';
import Database from 'better-sqlite3';

const execFileAsync = promisify(execFile);

export type DockerSandboxProfile = 'strict-airgap' | 'standard-cdr' | 'deep-yara';
export type DockerSandboxRuntimeMode =
  | 'docker_compose_sidecars'
  | 'docker_cli_ephemeral'
  | 'host_fallback_static';

export interface DockerIsolationPolicy {
  networkMode: string;
  readOnlyRootfs: boolean;
  capDropAll: boolean;
  noNewPrivileges: boolean;
  nonRootUser: string;
  memoryLimitMb: number;
  cpuLimit: number;
  pidsLimit: number;
  timeoutMs: number;
  executedSample: false;
}

export interface DockerSandboxStatus {
  enabled: boolean;
  activeRuntimeMode: DockerSandboxRuntimeMode;
  activeRuntimeLabel: string;
  clamav: {
    host: string;
    port: number;
    reachable: boolean;
    version: string | null;
    latencyMs: number | null;
    error: string | null;
  };
  cdrWorker: {
    url: string;
    reachable: boolean;
    yaraEngine: string | null;
    rulesLoaded: boolean;
    nonRootUid: number | null;
    readOnlyRootfs: boolean | null;
    latencyMs: number | null;
    error: string | null;
  };
  dockerEngine: {
    cliModeEnabled: boolean;
    reachable: boolean;
    socketPresent: boolean;
    serverVersion: string | null;
    image: string;
    error: string | null;
  };
  isolationPolicy: DockerIsolationPolicy;
  stats: {
    totalRuns: number;
    maliciousCount: number;
    suspiciousCount: number;
    cleanCount: number;
    disarmedCount: number;
    lastRunAt: string | null;
  };
  checkedAt: string;
}

export interface DockerYaraHit {
  rule: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  mitre: string[];
  author: string;
}

export interface DockerChunkEntropy {
  offset: number;
  length: number;
  entropy: number;
}

export interface DockerSandboxAnalysisResult {
  id: string;
  createdAt: string;
  fileName: string;
  fileSize: number;
  sha256: string;
  md5: string;
  runtimeMode: DockerSandboxRuntimeMode;
  runtimeLabel: string;
  sandboxProfile: DockerSandboxProfile;
  verdict: 'Malicious' | 'Suspicious' | 'Clean';
  threatScore: number;
  magicType: string;
  extensionMismatch: boolean;
  entropy: number;
  highEntropyPacked: boolean;
  chunkEntropy: DockerChunkEntropy[];
  clamav: {
    scanned: boolean;
    infected: boolean;
    signature: string | null;
    status: 'infected' | 'clean' | 'offline' | 'error';
    detail: string;
    durationMs: number;
  };
  worker: {
    executedInContainer: boolean;
    engine: string;
    yaraEngine: string;
    durationMs: number;
  };
  archive: {
    isArchive: boolean;
    entryCount: number;
    hasVbaProjectBin: boolean;
    hasEncryptedEntries: boolean;
    suspiciousEntries: string[];
  };
  yaraMatches: DockerYaraHit[];
  mitreTechniques: string[];
  suspiciousStrings: string[];
  extractedUrls: string[];
  extractedIps: string[];
  cdr: {
    enabled: boolean;
    removedElementsCount: number;
    actions: string[];
    sanitizedPreview: string | null;
    sanitizedFileName: string | null;
  };
  isolationPolicy: DockerIsolationPolicy;
  durationMs: number;
}

export interface DockerSandboxHistoryRow {
  id: string;
  createdAt: string;
  fileName: string;
  fileSize: number;
  sha256: string;
  runtimeMode: DockerSandboxRuntimeMode;
  sandboxProfile: DockerSandboxProfile;
  verdict: 'Malicious' | 'Suspicious' | 'Clean';
  threatScore: number;
  clamavStatus: string;
  clamavSignature: string | null;
  yaraCount: number;
  entropy: number;
  extensionMismatch: boolean;
  cdrRemovedCount: number;
  durationMs: number;
  result?: DockerSandboxAnalysisResult;
}

const EICAR_SIGNATURE = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const MAX_HISTORY_ROWS = 200;

let sandboxDb: InstanceType<typeof Database> | null = null;

function getSandboxDb(): InstanceType<typeof Database> {
  if (sandboxDb) return sandboxDb;
  const dataDir = path.join(process.cwd(), 'data');
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const dbPath = path.join(dataDir, 'docker-sandbox.db');
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS docker_sandbox_runs (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      file_name TEXT NOT NULL,
      file_size INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      md5 TEXT NOT NULL,
      runtime_mode TEXT NOT NULL,
      sandbox_profile TEXT NOT NULL,
      verdict TEXT NOT NULL,
      threat_score INTEGER NOT NULL,
      clamav_status TEXT NOT NULL,
      clamav_signature TEXT,
      yara_count INTEGER NOT NULL DEFAULT 0,
      entropy REAL NOT NULL DEFAULT 0,
      extension_mismatch INTEGER NOT NULL DEFAULT 0,
      cdr_removed_count INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      result_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_docker_sandbox_created_at
      ON docker_sandbox_runs(created_at DESC);
  `);
  sandboxDb = db;
  return db;
}

function getEnvConfig() {
  const enabled = (process.env.DOCKER_SANDBOX_ENABLED ?? 'true').toLowerCase() !== 'false';
  const clamavHost = (process.env.CLAMAV_HOST || 'clamav').trim();
  const clamavPort = Math.min(65535, Math.max(1, Number(process.env.CLAMAV_PORT || 3310) || 3310));
  const cdrWorkerUrl = (process.env.CDR_WORKER_URL || 'http://cdr-sandbox-worker:8090').trim().replace(/\/+$/, '');
  const cliModeEnabled = (process.env.DOCKER_SANDBOX_CLI_MODE || 'false').toLowerCase() === 'true';
  const dockerImage = (process.env.DOCKER_SANDBOX_IMAGE || 'netsec-cdr-sandbox:latest').trim();
  const timeoutMs = Math.min(60000, Math.max(3000, Number(process.env.DOCKER_SANDBOX_TIMEOUT_MS || 20000) || 20000));
  const memoryLimitMb = Math.min(2048, Math.max(128, Number(process.env.DOCKER_SANDBOX_MEMORY_MB || 512) || 512));
  const cpuLimit = Math.min(4, Math.max(0.25, Number(process.env.DOCKER_SANDBOX_CPUS || 1.0) || 1.0));
  const pidsLimit = Math.min(256, Math.max(16, Number(process.env.DOCKER_SANDBOX_PIDS_LIMIT || 64) || 64));

  return {
    enabled,
    clamavHost,
    clamavPort,
    cdrWorkerUrl,
    cliModeEnabled,
    dockerImage,
    timeoutMs,
    memoryLimitMb,
    cpuLimit,
    pidsLimit,
  };
}

function buildIsolationPolicy(profile: DockerSandboxProfile = 'strict-airgap'): DockerIsolationPolicy {
  const cfg = getEnvConfig();
  return {
    networkMode: profile === 'strict-airgap' ? 'none (air-gapped internal bridge)' : 'sandbox-net (internal: true)',
    readOnlyRootfs: true,
    capDropAll: true,
    noNewPrivileges: true,
    nonRootUser: '10001:10001 (sandbox)',
    memoryLimitMb: profile === 'deep-yara' ? Math.max(cfg.memoryLimitMb, 512) : cfg.memoryLimitMb,
    cpuLimit: cfg.cpuLimit,
    pidsLimit: cfg.pidsLimit,
    timeoutMs: cfg.timeoutMs,
    executedSample: false,
  };
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function sanitizeFileName(raw: string): string {
  const base = path.basename(String(raw || 'sample.bin')).replace(/[\r\n\0]/g, '');
  return (base || 'sample.bin').slice(0, 180);
}

async function clamavCommand(host: string, port: number, cmd: string, timeoutMs = 1200): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket();
    const chunks: Buffer[] = [];
    let settled = false;

    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve(Buffer.concat(chunks).toString('utf8').replace(/\0/g, '').trim());
    };

    socket.setTimeout(timeoutMs);
    socket.on('timeout', () => finish(new Error('ClamAV TCP timeout')));
    socket.on('error', (err) => finish(err));
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('end', () => finish());
    socket.connect(port, host, () => {
      socket.write(Buffer.from(`z${cmd}\0`, 'utf8'));
    });
  });
}

async function pingClamAv(host: string, port: number) {
  const started = Date.now();
  try {
    const pong = await clamavCommand(host, port, 'PING', 1100);
    if (!pong.toUpperCase().includes('PONG')) {
      return {
        host,
        port,
        reachable: false,
        version: null,
        latencyMs: Date.now() - started,
        error: `Unexpected ClamAV response: ${pong || 'empty'}`,
      };
    }
    let version: string | null = null;
    try {
      version = await clamavCommand(host, port, 'VERSION', 1100);
    } catch {
      version = 'ClamAV Daemon';
    }
    return {
      host,
      port,
      reachable: true,
      version,
      latencyMs: Date.now() - started,
      error: null,
    };
  } catch (err: any) {
    return {
      host,
      port,
      reachable: false,
      version: null,
      latencyMs: null,
      error: err?.code === 'ENOTFOUND' ? 'Sidecar host not running in this environment' : err?.message || 'Unreachable',
    };
  }
}

async function scanBufferWithClamAv(
  host: string,
  port: number,
  buffer: Buffer,
  timeoutMs = 15000
): Promise<DockerSandboxAnalysisResult['clamav']> {
  const started = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    const responseChunks: Buffer[] = [];
    let settled = false;

    const done = (result: Omit<DockerSandboxAnalysisResult['clamav'], 'durationMs'>) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ...result, durationMs: Date.now() - started });
    };

    socket.setTimeout(timeoutMs);
    socket.on('timeout', () => {
      done({
        scanned: false,
        infected: false,
        signature: null,
        status: 'error',
        detail: 'ClamAV INSTREAM scan timed out.',
      });
    });
    socket.on('error', (err: any) => {
      const offline = ['ECONNREFUSED', 'ENOTFOUND', 'EHOSTUNREACH', 'ETIMEDOUT'].includes(err?.code);
      done({
        scanned: false,
        infected: false,
        signature: null,
        status: offline ? 'offline' : 'error',
        detail: offline
          ? `ClamAV sidecar (${host}:${port}) is offline in this environment.`
          : `ClamAV scan error: ${err?.message || 'socket error'}`,
      });
    });
    socket.on('data', (chunk) => responseChunks.push(chunk));
    socket.on('end', () => {
      const text = Buffer.concat(responseChunks).toString('utf8').replace(/\0/g, '').trim();
      const foundMatch = text.match(/stream:\s*(.+?)\s+FOUND$/i);
      if (foundMatch) {
        done({
          scanned: true,
          infected: true,
          signature: foundMatch[1].trim(),
          status: 'infected',
          detail: `ClamAV detected signature: ${foundMatch[1].trim()}`,
        });
        return;
      }
      if (/stream:\s*OK$/i.test(text)) {
        done({
          scanned: true,
          infected: false,
          signature: null,
          status: 'clean',
          detail: 'ClamAV INSTREAM scan completed: no known virus signature matched.',
        });
        return;
      }
      done({
        scanned: false,
        infected: false,
        signature: null,
        status: 'error',
        detail: text || 'ClamAV returned empty response.',
      });
    });

    socket.connect(port, host, () => {
      socket.write(Buffer.from('zINSTREAM\0', 'utf8'));
      const chunkSize = 64 * 1024;
      for (let offset = 0; offset < buffer.length; offset += chunkSize) {
        const slice = buffer.subarray(offset, Math.min(offset + chunkSize, buffer.length));
        const lenBuf = Buffer.alloc(4);
        lenBuf.writeUInt32BE(slice.length, 0);
        socket.write(lenBuf);
        socket.write(slice);
      }
      socket.write(Buffer.alloc(4, 0));
    });
  });
}

async function checkCdrWorkerHealth(workerUrl: string) {
  const started = Date.now();
  if (!isSafeHttpUrl(workerUrl)) {
    return {
      url: workerUrl,
      reachable: false,
      yaraEngine: null,
      rulesLoaded: false,
      nonRootUid: null,
      readOnlyRootfs: null,
      latencyMs: null,
      error: 'Invalid CDR_WORKER_URL',
    };
  }
  try {
    const res = await axios.get(`${workerUrl}/health`, { timeout: 1200 });
    const data = res.data || {};
    return {
      url: workerUrl,
      reachable: res.status === 200 && data.status === 'ok',
      yaraEngine: typeof data.yaraEngine === 'string' ? data.yaraEngine : 'builtin-static',
      rulesLoaded: Boolean(data.rulesLoaded),
      nonRootUid: typeof data.nonRootUid === 'number' ? data.nonRootUid : null,
      readOnlyRootfs: typeof data.readOnlyRootfs === 'boolean' ? data.readOnlyRootfs : null,
      latencyMs: Date.now() - started,
      error: null,
    };
  } catch (err: any) {
    return {
      url: workerUrl,
      reachable: false,
      yaraEngine: null,
      rulesLoaded: false,
      nonRootUid: null,
      readOnlyRootfs: null,
      latencyMs: null,
      error: err?.code === 'ENOTFOUND' ? 'CDR worker sidecar not running in this environment' : err?.message || 'Unreachable',
    };
  }
}

async function checkDockerEngine(cliModeEnabled: boolean, dockerImage: string) {
  const socketPresent = fs.existsSync('/var/run/docker.sock');
  if (!socketPresent && !cliModeEnabled) {
    return {
      cliModeEnabled,
      reachable: false,
      socketPresent: false,
      serverVersion: null,
      image: dockerImage,
      error: 'Docker daemon socket not mounted in preview runtime',
    };
  }
  try {
    const { stdout } = await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      timeout: 1500,
    });
    const version = stdout.trim() || 'Docker Engine';
    return {
      cliModeEnabled,
      reachable: true,
      socketPresent,
      serverVersion: version,
      image: dockerImage,
      error: null,
    };
  } catch (err: any) {
    return {
      cliModeEnabled,
      reachable: false,
      socketPresent,
      serverVersion: null,
      image: dockerImage,
      error: err?.code === 'ENOENT' ? 'Docker CLI binary not installed in container' : err?.message || 'Docker daemon unreachable',
    };
  }
}

async function runEphemeralDockerContainer(
  buffer: Buffer,
  fileName: string,
  enableCdr: boolean,
  policy: DockerIsolationPolicy,
  dockerImage: string
): Promise<any | null> {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,120}$/.test(dockerImage)) {
    return null;
  }

  const tempBase = path.join(os.tmpdir(), `netsec-sandbox-${crypto.randomUUID()}`);
  const samplePath = path.join(tempBase, 'sample.bin');
  fs.mkdirSync(tempBase, { recursive: true, mode: 0o700 });

  try {
    fs.writeFileSync(samplePath, buffer, { mode: 0o400 });
    const inlineAnalyzer = [
      'import json, sys, worker',
      'with open("/sample/sample.bin", "rb") as f: data = f.read()',
      'res = worker.analyze_sample(sys.argv[1], data, enable_cdr=(sys.argv[2] == "1"))',
      'print(json.dumps(res))',
    ].join('; ');

    const args = [
      'run',
      '--rm',
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      `--pids-limit=${policy.pidsLimit}`,
      `--memory=${policy.memoryLimitMb}m`,
      `--cpus=${policy.cpuLimit}`,
      '--tmpfs',
      '/tmp:rw,noexec,nosuid,size=64m',
      '-v',
      `${tempBase}:/sample:ro`,
      '--entrypoint',
      'python3',
      dockerImage,
      '-c',
      inlineAnalyzer,
      sanitizeFileName(fileName),
      enableCdr ? '1' : '0',
    ];

    const { stdout } = await execFileAsync('docker', args, {
      timeout: policy.timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
    });
    return JSON.parse(stdout.trim());
  } catch {
    return null;
  } finally {
    try {
      fs.rmSync(tempBase, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  }
}

function calcEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function calcChunkedEntropy(buf: Buffer, maxChunks = 8): DockerChunkEntropy[] {
  if (buf.length === 0) return [];
  const chunkSize = Math.max(256, Math.ceil(buf.length / maxChunks));
  const chunks: DockerChunkEntropy[] = [];
  for (let offset = 0; offset < buf.length && chunks.length < maxChunks; offset += chunkSize) {
    const slice = buf.subarray(offset, Math.min(offset + chunkSize, buf.length));
    chunks.push({
      offset,
      length: slice.length,
      entropy: calcEntropy(slice),
    });
  }
  return chunks;
}

function detectMagicType(buf: Buffer): { label: string; ext: string } {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return { label: 'PE Executable (Windows MZ)', ext: 'exe' };
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return { label: 'ELF Executable (Linux/Unix)', ext: 'elf' };
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe) ||
      (buf[0] === 0xca && buf[1] === 0xfe && buf[2] === 0xba && buf[3] === 0xbe))
  ) {
    return { label: 'Mach-O Executable (macOS)', ext: 'macho' };
  }
  if (buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    return { label: 'PDF Document', ext: 'pdf' };
  }
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return { label: 'ZIP / OOXML Container', ext: 'zip' };
  }
  if (
    buf.length >= 8 &&
    buf[0] === 0xd0 &&
    buf[1] === 0xcf &&
    buf[2] === 0x11 &&
    buf[3] === 0xe0 &&
    buf[4] === 0xa1 &&
    buf[5] === 0xb1 &&
    buf[6] === 0x1a &&
    buf[7] === 0xe1
  ) {
    return { label: 'OLE2 Compound Document (Legacy Office)', ext: 'ole' };
  }
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return { label: 'PNG Image', ext: 'png' };
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { label: 'JPEG Image', ext: 'jpg' };
  }
  const head = buf.subarray(0, 64).toString('utf8').trimStart().toLowerCase();
  if (head.startsWith('<svg')) return { label: 'SVG Vector Document', ext: 'svg' };
  if (head.startsWith('<!doctype html') || head.startsWith('<html') || head.startsWith('<?php')) {
    return { label: 'HTML / Web Script', ext: 'html' };
  }
  if (head.startsWith('#!')) return { label: 'Unix Script (Shebang)', ext: 'sh' };

  let nonPrintable = 0;
  const sampleLen = Math.min(buf.length, 2048);
  for (let i = 0; i < sampleLen; i++) {
    const b = buf[i];
    if (b === 0 || b < 9 || (b > 13 && b < 32)) nonPrintable++;
  }
  if (sampleLen > 0 && nonPrintable / sampleLen < 0.08) {
    return { label: 'Plain Text / Script', ext: 'txt' };
  }
  return { label: 'Opaque Binary Data', ext: 'bin' };
}

function checkExtensionMismatch(fileName: string, magicExt: string): boolean {
  const ext = path.extname(fileName.toLowerCase()).replace(/^\./, '');
  if (!ext) return false;
  const compat: Record<string, string[]> = {
    exe: ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'bin'],
    elf: ['elf', 'so', 'bin', 'out'],
    macho: ['dylib', 'bin', 'macho'],
    pdf: ['pdf'],
    zip: ['zip', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'jar', 'apk', 'odt', 'ods'],
    ole: ['doc', 'xls', 'ppt', 'msi', 'msg'],
    png: ['png'],
    jpg: ['jpg', 'jpeg'],
    svg: ['svg', 'xml'],
    html: ['html', 'htm', 'php', 'phtml', 'jsp', 'asp', 'aspx'],
    sh: ['sh', 'bash', 'zsh', 'py', 'pl', 'rb', 'txt'],
    txt: [
      'txt', 'csv', 'json', 'xml', 'js', 'ts', 'ps1', 'bat', 'cmd', 'vbs', 'py',
      'sh', 'php', 'html', 'htm', 'svg', 'md', 'log', 'yml', 'yaml', 'conf', 'ini', 'doc', 'pdf',
    ],
  };
  const allowed = compat[magicExt];
  if (!allowed) return false;
  return !allowed.includes(ext);
}

function inspectZipArchiveLight(buf: Buffer): DockerSandboxAnalysisResult['archive'] {
  const info: DockerSandboxAnalysisResult['archive'] = {
    isArchive: false,
    entryCount: 0,
    hasVbaProjectBin: false,
    hasEncryptedEntries: false,
    suspiciousEntries: [],
  };
  if (buf.length < 30 || buf[0] !== 0x50 || buf[1] !== 0x4b || buf[2] !== 0x03 || buf[3] !== 0x04) {
    return info;
  }
  info.isArchive = true;
  let offset = 0;
  let guard = 0;
  while (offset + 30 <= buf.length && guard < 250) {
    if (
      buf[offset] !== 0x50 ||
      buf[offset + 1] !== 0x4b ||
      buf[offset + 2] !== 0x03 ||
      buf[offset + 3] !== 0x04
    ) {
      break;
    }
    const flags = buf.readUInt16LE(offset + 6);
    const compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const nameEnd = Math.min(buf.length, nameStart + nameLen);
    const entryName = buf.subarray(nameStart, nameEnd).toString('utf8');

    info.entryCount++;
    if ((flags & 0x1) !== 0) info.hasEncryptedEntries = true;
    const low = entryName.toLowerCase();
    if (low.includes('vbaproject.bin')) {
      info.hasVbaProjectBin = true;
      info.suspiciousEntries.push(entryName);
    } else if (/\.(exe|dll|bat|cmd|ps1|vbs|js|scr|hta)$/i.test(low)) {
      info.suspiciousEntries.push(entryName);
    }

    const nextOffset = nameStart + nameLen + extraLen + compSize;
    if (nextOffset <= offset || compSize === 0xffffffff) break;
    offset = nextOffset;
    guard++;
  }
  return info;
}

function runInProcessStaticFallback(buf: Buffer, fileName: string, enableCdr: boolean) {
  const started = Date.now();
  const preview = buf.subarray(0, 512 * 1024).toString('latin1');
  const entropy = calcEntropy(buf);
  const chunkEntropy = calcChunkedEntropy(buf);
  const magic = detectMagicType(buf);
  const extensionMismatch = checkExtensionMismatch(fileName, magic.ext);
  const archive = inspectZipArchiveLight(buf);

  const yaraMatches: DockerYaraHit[] = [];

  if (preview.includes(EICAR_SIGNATURE)) {
    yaraMatches.push({
      rule: 'EICAR_Standard_AV_Test',
      category: 'Test Signature',
      severity: 'high',
      mitre: ['T1204.002'],
      author: 'In-Process YARA Ruleset',
    });
  }

  if (
    /\b(AutoOpen|AutoExec|Document_Open|Workbook_Open)\b/i.test(preview) &&
    /(WScript\.Shell|CreateObject|Shell\(|URLDownloadToFile)/i.test(preview)
  ) {
    yaraMatches.push({
      rule: 'Office_VBA_AutoExec_Dropper',
      category: 'Macro Threat',
      severity: 'critical',
      mitre: ['T1566.001', 'T1059.005'],
      author: 'In-Process YARA Ruleset',
    });
  }

  if (preview.startsWith('%PDF-') && /\/(JavaScript|JS|Launch|OpenAction)\b/i.test(preview)) {
    yaraMatches.push({
      rule: 'PDF_Embedded_JavaScript_Action',
      category: 'Active Document',
      severity: 'high',
      mitre: ['T1204.002'],
      author: 'In-Process YARA Ruleset',
    });
  }

  const psIndicators = [
    /-EncodedCommand/i,
    /FromBase64String/i,
    /Invoke-Expression/i,
    /\bIEX\s*\(/i,
    /DownloadString/i,
    /DownloadFile/i,
    /Invoke-WebRequest/i,
    /-ExecutionPolicy\s+Bypass/i,
  ];
  if (psIndicators.filter((re) => re.test(preview)).length >= 2) {
    yaraMatches.push({
      rule: 'PowerShell_Obfuscated_Downloader',
      category: 'Execution / Script',
      severity: 'critical',
      mitre: ['T1059.001', 'T1027'],
      author: 'In-Process YARA Ruleset',
    });
  }

  if (
    /<\?php/i.test(preview) &&
    /(eval\s*\(\s*\$_(POST|GET|REQUEST)|eval\s*\(\s*base64_decode|shell_exec\s*\(\s*\$_|system\s*\(\s*\$_|passthru\s*\(\s*\$_)/i.test(
      preview
    )
  ) {
    yaraMatches.push({
      rule: 'Webshell_Suspicious_Eval_Exec',
      category: 'Webshell',
      severity: 'critical',
      mitre: ['T1505.003'],
      author: 'In-Process YARA Ruleset',
    });
  }

  if (/(\/dev\/tcp\/|nc\s+-e\s+\/bin\/|socket\.socket\(socket\.AF_INET|pty\.spawn\(["']\/bin\/)/i.test(preview)) {
    yaraMatches.push({
      rule: 'Reverse_Shell_Payload_Indicator',
      category: 'Command & Control',
      severity: 'critical',
      mitre: ['T1059.004'],
      author: 'In-Process YARA Ruleset',
    });
  }

  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const hasUpx = preview.includes('UPX0') && preview.includes('UPX1');
    const injHits = ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'].filter((s) =>
      preview.includes(s)
    ).length;
    if (hasUpx || injHits >= 2) {
      yaraMatches.push({
        rule: 'Packed_PE_UPX_Or_Suspicious_Import',
        category: 'Binary / Packer',
        severity: 'medium',
        mitre: ['T1027.002', 'T1055'],
        author: 'In-Process YARA Ruleset',
      });
    }
  }

  if (/<(svg|html)\b/i.test(preview) && /(<script\b|onload\s*=|URL\.createObjectURL)/i.test(preview)) {
    yaraMatches.push({
      rule: 'HTML_SVG_Script_Smuggling',
      category: 'Active Content',
      severity: 'high',
      mitre: ['T1027.006'],
      author: 'In-Process YARA Ruleset',
    });
  }

  const suspiciousCatalog = [
    'VirtualAllocEx',
    'WriteProcessMemory',
    'CreateRemoteThread',
    'NtUnmapViewOfSection',
    'LoadLibraryA',
    'URLDownloadToFile',
    'WScript.Shell',
    'Invoke-Expression',
    'FromBase64String',
    'cmd.exe /c',
    'powershell.exe',
    '/dev/tcp/',
    'eval($_POST',
    'shell_exec(',
  ];
  const lowPreview = preview.toLowerCase();
  const suspiciousStrings = suspiciousCatalog.filter((token) => lowPreview.includes(token.toLowerCase()));

  const extractedUrls = Array.from(
    new Set(preview.match(/https?:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,180}/g) || [])
  ).slice(0, 25);

  const extractedIps = Array.from(
    new Set(
      preview.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []
    )
  ).slice(0, 25);

  const cdrActions: string[] = [];
  let removedElementsCount = 0;
  let sanitizedPreview: string | null = null;

  if (!enableCdr) {
    cdrActions.push('CDR disarmament disabled by request profile.');
  } else {
    let working = preview;
    if (working.includes(EICAR_SIGNATURE)) {
      removedElementsCount++;
      cdrActions.push('Stripped EICAR antivirus test signature sequence.');
      working = working.split(EICAR_SIGNATURE).join('[CDR-DISARMED: EICAR-TEST-SIGNATURE-REMOVED]');
    }
    if (/\b(AutoOpen|AutoExec|Document_Open|Workbook_Open)\b/i.test(working)) {
      removedElementsCount++;
      cdrActions.push('Removed Office VBA AutoExec macro routines and shell invocation calls.');
      working = working
        .replace(/Sub\s+(AutoOpen|AutoExec|Document_Open|Workbook_Open)[\s\S]*?End\s+Sub/gi, '[CDR-DISARMED: VBA-MACRO-REMOVED]')
        .replace(/(WScript\.Shell|CreateObject\s*\(|URLDownloadToFile)/gi, '[CDR-DISARMED]');
    }
    if (working.startsWith('%PDF-') && /\/(JavaScript|JS|Launch|OpenAction)\b/i.test(working)) {
      removedElementsCount++;
      cdrActions.push('Neutralized PDF /JavaScript, /JS, /Launch, and /OpenAction stream triggers.');
      working = working.replace(/\/(JavaScript|JS|Launch|OpenAction)\b/gi, '/CDR_Disarmed_$1');
    }
    if (/<script[\s\S]*?<\/script>|\bon\w+\s*=/i.test(working)) {
      removedElementsCount++;
      cdrActions.push('Stripped embedded <script> blocks and inline event handlers from HTML/SVG.');
      working = working
        .replace(/<script[\s\S]*?<\/script>/gi, '<!-- CDR-DISARMED: SCRIPT REMOVED -->')
        .replace(/\bon\w+\s*=\s*(['"])[\s\S]*?\1/gi, 'data-cdr-stripped="true"');
    }
    if (/(-EncodedCommand|FromBase64String|Invoke-Expression|eval\s*\(\s*\$_(POST|GET))/i.test(working)) {
      removedElementsCount++;
      cdrActions.push('Neutralized active script execution and encoded payload loaders.');
      working = working.replace(
        /(-EncodedCommand|FromBase64String|Invoke-Expression|shell_exec|passthru|eval\s*\()/gi,
        '[CDR-DISARMED]'
      );
    }

    if (removedElementsCount > 0) {
      sanitizedPreview = working.slice(0, 200_000);
    } else {
      cdrActions.push(
        'Verified file structure; no active embedded scripts, macros, or signatures required stripping.'
      );
    }
  }

  let threatScore = 0;
  for (const hit of yaraMatches) {
    if (hit.severity === 'critical') threatScore = Math.max(threatScore, 92);
    else if (hit.severity === 'high') threatScore = Math.max(threatScore, 82);
    else threatScore = Math.max(threatScore, 56);
  }
  if (archive.hasVbaProjectBin) threatScore = Math.max(threatScore, 85);
  if (archive.suspiciousEntries.length > 0) threatScore = Math.max(threatScore, 74);
  if (extensionMismatch) threatScore = Math.max(threatScore, 60);
  if (entropy >= 7.2 && buf.length >= 1024) threatScore = Math.max(threatScore, 48);
  if (suspiciousStrings.length > 0) {
    threatScore = Math.max(threatScore, Math.min(86, 35 + suspiciousStrings.length * 12));
  }

  const verdict: 'Malicious' | 'Suspicious' | 'Clean' =
    threatScore >= 75 ? 'Malicious' : threatScore >= 40 ? 'Suspicious' : 'Clean';

  return {
    magicType: magic.label,
    extensionMismatch,
    entropy,
    highEntropyPacked: entropy >= 7.2 && buf.length >= 1024,
    chunkEntropy,
    archive,
    yaraMatches,
    suspiciousStrings,
    extractedUrls,
    extractedIps,
    verdict,
    threatScore,
    cdr: {
      enabled: enableCdr,
      removedElementsCount,
      actions: cdrActions,
      sanitizedPreview,
    },
    durationMs: Date.now() - started,
  };
}

export async function getDockerSandboxStatus(): Promise<DockerSandboxStatus> {
  const cfg = getEnvConfig();
  const [clamav, cdrWorker, dockerEngine] = await Promise.all([
    pingClamAv(cfg.clamavHost, cfg.clamavPort),
    checkCdrWorkerHealth(cfg.cdrWorkerUrl),
    checkDockerEngine(cfg.cliModeEnabled, cfg.dockerImage),
  ]);

  let activeRuntimeMode: DockerSandboxRuntimeMode = 'host_fallback_static';
  let activeRuntimeLabel = 'In-Process Static & CDR Fallback (Docker Sidecars Offline)';

  if (cdrWorker.reachable || clamav.reachable) {
    activeRuntimeMode = 'docker_compose_sidecars';
    activeRuntimeLabel =
      cdrWorker.reachable && clamav.reachable
        ? 'Self-Hosted Docker Compose Sandbox (ClamAV + CDR Worker Active)'
        : clamav.reachable
          ? 'Self-Hosted Docker Sandbox (ClamAV Active, Static CDR Fallback)'
          : 'Self-Hosted Docker Sandbox (CDR Worker Active, ClamAV Offline)';
  } else if (cfg.cliModeEnabled && dockerEngine.reachable) {
    activeRuntimeMode = 'docker_cli_ephemeral';
    activeRuntimeLabel = `Ephemeral Docker Container Mode (${cfg.dockerImage})`;
  }

  const db = getSandboxDb();
  const statsRow = db
    .prepare(
      `SELECT
        COUNT(*) AS totalRuns,
        SUM(CASE WHEN verdict = 'Malicious' THEN 1 ELSE 0 END) AS maliciousCount,
        SUM(CASE WHEN verdict = 'Suspicious' THEN 1 ELSE 0 END) AS suspiciousCount,
        SUM(CASE WHEN verdict = 'Clean' THEN 1 ELSE 0 END) AS cleanCount,
        SUM(CASE WHEN cdr_removed_count > 0 THEN 1 ELSE 0 END) AS disarmedCount,
        MAX(created_at) AS lastRunAt
      FROM docker_sandbox_runs`
    )
    .get() as any;

  return {
    enabled: cfg.enabled,
    activeRuntimeMode,
    activeRuntimeLabel,
    clamav,
    cdrWorker,
    dockerEngine,
    isolationPolicy: buildIsolationPolicy('strict-airgap'),
    stats: {
      totalRuns: Number(statsRow?.totalRuns || 0),
      maliciousCount: Number(statsRow?.maliciousCount || 0),
      suspiciousCount: Number(statsRow?.suspiciousCount || 0),
      cleanCount: Number(statsRow?.cleanCount || 0),
      disarmedCount: Number(statsRow?.disarmedCount || 0),
      lastRunAt: statsRow?.lastRunAt || null,
    },
    checkedAt: new Date().toISOString(),
  };
}

export async function runDockerSandboxAnalysis(options: {
  fileBuffer: Buffer;
  fileName: string;
  enableCdr?: boolean;
  profile?: DockerSandboxProfile;
  persistHistory?: boolean;
}): Promise<DockerSandboxAnalysisResult> {
  const started = Date.now();
  const cfg = getEnvConfig();
  const safeName = sanitizeFileName(options.fileName);
  const enableCdr = options.enableCdr !== false;
  const profile: DockerSandboxProfile =
    options.profile === 'standard-cdr' || options.profile === 'deep-yara'
      ? options.profile
      : 'strict-airgap';
  const policy = buildIsolationPolicy(profile);

  const sha256 = crypto.createHash('sha256').update(options.fileBuffer).digest('hex');
  const md5 = crypto.createHash('md5').update(options.fileBuffer).digest('hex');

  const clamavPromise = scanBufferWithClamAv(
    cfg.clamavHost,
    cfg.clamavPort,
    options.fileBuffer,
    Math.min(cfg.timeoutMs, 15000)
  );

  let workerData: any | null = null;
  let workerExecutedInContainer = false;
  let workerEngineLabel = 'In-Process Static & CDR Fallback';
  let workerYaraEngine = 'builtin-static';
  let workerDurationMs = 0;
  let runtimeMode: DockerSandboxRuntimeMode = 'host_fallback_static';

  if (isSafeHttpUrl(cfg.cdrWorkerUrl)) {
    const wStart = Date.now();
    try {
      const res = await axios.post(`${cfg.cdrWorkerUrl}/analyze`, options.fileBuffer, {
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-File-Name': safeName,
          'X-Enable-CDR': enableCdr ? 'true' : 'false',
        },
        timeout: cfg.timeoutMs,
        maxBodyLength: 55 * 1024 * 1024,
      });
      if (res.status === 200 && res.data && typeof res.data.verdict === 'string') {
        workerData = res.data;
        workerExecutedInContainer = true;
        workerEngineLabel = 'Docker CDR Sandbox Worker (HTTP Sidecar)';
        workerYaraEngine = String(res.data.yaraEngine || 'yara-python');
        workerDurationMs = Number(res.data.durationMs || Date.now() - wStart);
        runtimeMode = 'docker_compose_sidecars';
      }
    } catch {
      // Fall through cleanly
    }
  }

  if (!workerData && cfg.cliModeEnabled) {
    const cliStart = Date.now();
    const cliResult = await runEphemeralDockerContainer(
      options.fileBuffer,
      safeName,
      enableCdr,
      policy,
      cfg.dockerImage
    );
    if (cliResult && typeof cliResult.verdict === 'string') {
      workerData = cliResult;
      workerExecutedInContainer = true;
      workerEngineLabel = `Ephemeral Docker Container (${cfg.dockerImage})`;
      workerYaraEngine = String(cliResult.yaraEngine || 'yara-python');
      workerDurationMs = Number(cliResult.durationMs || Date.now() - cliStart);
      runtimeMode = 'docker_cli_ephemeral';
    }
  }

  if (!workerData) {
    const fallback = runInProcessStaticFallback(options.fileBuffer, safeName, enableCdr);
    workerData = fallback;
    workerExecutedInContainer = false;
    workerEngineLabel = 'In-Process Static & CDR Fallback (Docker Offline)';
    workerYaraEngine = 'builtin-static-fallback';
    workerDurationMs = fallback.durationMs;
  }

  const clamavResult = await clamavPromise;
  if (clamavResult.scanned && runtimeMode === 'host_fallback_static') {
    runtimeMode = 'docker_compose_sidecars';
  }

  let combinedScore = Number(workerData.threatScore || 0);
  if (clamavResult.infected) {
    combinedScore = Math.max(combinedScore, 96);
  }
  const combinedVerdict: 'Malicious' | 'Suspicious' | 'Clean' =
    clamavResult.infected || combinedScore >= 75
      ? 'Malicious'
      : combinedScore >= 40
        ? 'Suspicious'
        : 'Clean';

  const yaraMatches: DockerYaraHit[] = Array.isArray(workerData.yaraMatches)
    ? workerData.yaraMatches.map((m: any) => ({
        rule: String(m.rule || 'unknown_rule'),
        category: String(m.category || 'Malware Indicator'),
        severity:
          m.severity === 'critical' || m.severity === 'high' || m.severity === 'medium' || m.severity === 'low'
            ? m.severity
            : 'high',
        mitre: Array.isArray(m.mitre) ? m.mitre.map(String) : [],
        author: String(m.author || 'Docker CDR Worker'),
      }))
    : [];

  const mitreTechniques = Array.from(new Set(yaraMatches.flatMap((m) => m.mitre)));

  const runtimeLabel =
    runtimeMode === 'docker_compose_sidecars'
      ? 'Self-Hosted Docker Compose Sandbox'
      : runtimeMode === 'docker_cli_ephemeral'
        ? `Ephemeral Docker Container (${cfg.dockerImage})`
        : 'In-Process Static Fallback (Docker Offline)';

  const sanitizedPreview: string | null = workerData.cdr?.sanitizedPreview ?? null;
  const parsedName = path.parse(safeName);
  const sanitizedFileName = sanitizedPreview
    ? `${parsedName.name}.cdr-disarmed${parsedName.ext || '.txt'}`
    : null;

  const result: DockerSandboxAnalysisResult = {
    id: crypto.randomUUID(),
    createdAt: new Date().toISOString(),
    fileName: safeName,
    fileSize: options.fileBuffer.length,
    sha256,
    md5,
    runtimeMode,
    runtimeLabel,
    sandboxProfile: profile,
    verdict: combinedVerdict,
    threatScore: Math.min(100, Math.max(0, Math.round(combinedScore))),
    magicType: String(workerData.magicType || 'Unknown'),
    extensionMismatch: Boolean(workerData.extensionMismatch),
    entropy: Number(workerData.entropy || 0),
    highEntropyPacked: Boolean(workerData.highEntropyPacked),
    chunkEntropy: Array.isArray(workerData.chunkEntropy) ? workerData.chunkEntropy : [],
    clamav: clamavResult,
    worker: {
      executedInContainer: workerExecutedInContainer,
      engine: workerEngineLabel,
      yaraEngine: workerYaraEngine,
      durationMs: workerDurationMs,
    },
    archive: {
      isArchive: Boolean(workerData.archive?.isArchive),
      entryCount: Number(workerData.archive?.entryCount || 0),
      hasVbaProjectBin: Boolean(workerData.archive?.hasVbaProjectBin),
      hasEncryptedEntries: Boolean(workerData.archive?.hasEncryptedEntries),
      suspiciousEntries: Array.isArray(workerData.archive?.suspiciousEntries)
        ? workerData.archive.suspiciousEntries.slice(0, 30)
        : [],
    },
    yaraMatches,
    mitreTechniques,
    suspiciousStrings: Array.isArray(workerData.suspiciousStrings)
      ? workerData.suspiciousStrings.slice(0, 30)
      : [],
    extractedUrls: Array.isArray(workerData.extractedUrls) ? workerData.extractedUrls.slice(0, 25) : [],
    extractedIps: Array.isArray(workerData.extractedIps) ? workerData.extractedIps.slice(0, 25) : [],
    cdr: {
      enabled: enableCdr,
      removedElementsCount: Number(workerData.cdr?.removedElementsCount || 0),
      actions: Array.isArray(workerData.cdr?.actions) ? workerData.cdr.actions : [],
      sanitizedPreview,
      sanitizedFileName,
    },
    isolationPolicy: policy,
    durationMs: Date.now() - started,
  };

  if (options.persistHistory !== false) {
    saveDockerSandboxHistory(result);
  }

  return result;
}

function saveDockerSandboxHistory(result: DockerSandboxAnalysisResult): void {
  const db = getSandboxDb();
  const compactResult: DockerSandboxAnalysisResult = {
    ...result,
    cdr: {
      ...result.cdr,
      sanitizedPreview: result.cdr.sanitizedPreview
        ? result.cdr.sanitizedPreview.slice(0, 24000)
        : null,
    },
  };

  db.prepare(
    `INSERT INTO docker_sandbox_runs (
      id, created_at, file_name, file_size, sha256, md5, runtime_mode, sandbox_profile,
      verdict, threat_score, clamav_status, clamav_signature, yara_count, entropy,
      extension_mismatch, cdr_removed_count, duration_ms, result_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    result.id,
    result.createdAt,
    result.fileName,
    result.fileSize,
    result.sha256,
    result.md5,
    result.runtimeMode,
    result.sandboxProfile,
    result.verdict,
    result.threatScore,
    result.clamav.status,
    result.clamav.signature,
    result.yaraMatches.length,
    result.entropy,
    result.extensionMismatch ? 1 : 0,
    result.cdr.removedElementsCount,
    result.durationMs,
    JSON.stringify(compactResult)
  );

  db.prepare(
    `DELETE FROM docker_sandbox_runs
     WHERE id NOT IN (
       SELECT id FROM docker_sandbox_runs ORDER BY created_at DESC LIMIT ?
     )`
  ).run(MAX_HISTORY_ROWS);
}

export function listDockerSandboxHistory(limit = 50): DockerSandboxHistoryRow[] {
  const safeLimit = Math.min(200, Math.max(1, Number(limit) || 50));
  const db = getSandboxDb();
  const rows = db
    .prepare(
      `SELECT id, created_at, file_name, file_size, sha256, runtime_mode, sandbox_profile,
              verdict, threat_score, clamav_status, clamav_signature, yara_count,
              entropy, extension_mismatch, cdr_removed_count, duration_ms, result_json
       FROM docker_sandbox_runs
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(safeLimit) as any[];

  return rows.map((r) => {
    let parsedResult: DockerSandboxAnalysisResult | undefined;
    try {
      parsedResult = JSON.parse(r.result_json);
    } catch {
      parsedResult = undefined;
    }
    return {
      id: r.id,
      createdAt: r.created_at,
      fileName: r.file_name,
      fileSize: Number(r.file_size),
      sha256: r.sha256,
      runtimeMode: r.runtime_mode as DockerSandboxRuntimeMode,
      sandboxProfile: r.sandbox_profile as DockerSandboxProfile,
      verdict: r.verdict as 'Malicious' | 'Suspicious' | 'Clean',
      threatScore: Number(r.threat_score),
      clamavStatus: r.clamav_status,
      clamavSignature: r.clamav_signature || null,
      yaraCount: Number(r.yara_count),
      entropy: Number(r.entropy),
      extensionMismatch: Boolean(r.extension_mismatch),
      cdrRemovedCount: Number(r.cdr_removed_count),
      durationMs: Number(r.duration_ms),
      result: parsedResult,
    };
  });
}

export function deleteDockerSandboxHistoryEntry(id: string): boolean {
  const db = getSandboxDb();
  const info = db.prepare(`DELETE FROM docker_sandbox_runs WHERE id = ?`).run(id);
  return info.changes > 0;
}

export function getDockerSandboxDeploymentArtifacts() {
  const dockerfilePath = path.join(process.cwd(), 'docker', 'cdr-sandbox', 'Dockerfile');
  const yaraPath = path.join(process.cwd(), 'docker', 'cdr-sandbox', 'rules', 'core_malware.yar');
  const composePath = path.join(process.cwd(), 'docker-compose.yml');

  const safeRead = (filePath: string, fallback: string) => {
    try {
      return fs.readFileSync(filePath, 'utf8');
    } catch {
      return fallback;
    }
  };

  const standaloneSandboxCompose = `services:
  clamav:
    image: clamav/clamav:stable
    container_name: netsec-clamav-sandbox
    restart: unless-stopped
    environment:
      CLAMAV_NO_FRESHCLAMD: "false"
      CLAMAV_NO_MILTERD: "true"
    volumes:
      - clamav_db:/var/lib/clamav
    mem_limit: 2g
    pids_limit: 128
    security_opt:
      - no-new-privileges:true
    networks:
      - sandbox-net

  cdr-sandbox-worker:
    build:
      context: ./docker/cdr-sandbox
      dockerfile: Dockerfile
    container_name: netsec-cdr-sandbox-worker
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    cpus: "1.0"
    pids_limit: 64
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=64m
    environment:
      CDR_WORKER_PORT: "8090"
      CDR_MAX_FILE_BYTES: "52428800"
    networks:
      - sandbox-net

volumes:
  clamav_db:

networks:
  sandbox-net:
    driver: bridge
    internal: true
`;

  return {
    quickStartCommands: [
      'docker compose up -d --build clamav cdr-sandbox-worker netsec-siem',
      'docker compose logs -f clamav cdr-sandbox-worker',
      'curl -s http://localhost:3000/api/sandbox/docker/status | jq',
    ],
    envSnippet: [
      'DOCKER_SANDBOX_ENABLED=true',
      'CLAMAV_HOST=clamav',
      'CLAMAV_PORT=3310',
      'CDR_WORKER_URL=http://cdr-sandbox-worker:8090',
      'DOCKER_SANDBOX_CLI_MODE=false',
      'DOCKER_SANDBOX_TIMEOUT_MS=20000',
    ].join('\n'),
    standaloneComposeYaml: standaloneSandboxCompose,
    fullComposeYaml: safeRead(composePath, standaloneSandboxCompose),
    workerDockerfile: safeRead(dockerfilePath, '# Dockerfile not found'),
    yaraRules: safeRead(yaraPath, '// core_malware.yar not found'),
  };
}
