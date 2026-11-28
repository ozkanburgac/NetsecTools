import net from "net";
import tls from "tls";
import dns from "dns/promises";
import ping from "ping";
import { spawn } from "child_process";
import type { Request, Response } from "express";
import { isValidTarget, parseTargetInput, isValidIp } from "./validation.server.ts";

export interface NmapScanRequest {
  target: string;
  scanType?: string | string[];
  customFlags?: string;
  portSpec?: string;
  topPorts?: number | string;
  timingTemplate?: string;
  minRate?: number | string;
  maxRate?: number | string;
  maxRetries?: number | string;
  hostTimeout?: number | string;
  versionIntensity?: number | string;
  nseScripts?: string[];
  skipHostDiscovery?: boolean;
  noDnsResolution?: boolean;
  openOnly?: boolean;
  showReason?: boolean;
}

export interface NmapScanMeta {
  engine: "nmap-binary" | "node-tcp-probe";
  command: string;
  elapsedSeconds: number;
  hostsTotal: number;
  hostsUp: number;
  hostsDown: number;
  portsScannedPerHost: number;
  openPortsTotal: number;
  filteredPortsTotal: number;
  closedPortsTotal: number;
  notes: string[];
}

// Curated frequency-ordered common TCP ports (modeled on Nmap nmap-services frequency)
export const TOP_COMMON_TCP_PORTS: number[] = [
  80, 443, 22, 21, 25, 23, 53, 110, 143, 445,
  3389, 139, 135, 3306, 8080, 8443, 5900, 993, 995, 587,
  465, 111, 1723, 5432, 6379, 27017, 1433, 1521, 8000, 8008,
  8888, 3000, 5000, 9000, 9200, 5601, 2049, 873, 389, 636,
  161, 5060, 1194, 514, 548, 20, 69, 123, 179, 554,
  1080, 2222, 2375, 2376, 3128, 4443, 4444, 5001, 5672, 5984,
  5985, 5986, 6000, 6443, 7001, 7070, 8081, 8088, 8090, 8181,
  9090, 9092, 9443, 10000, 11211, 27018, 50000, 49152, 49153, 49154,
  102, 502, 1883, 8883, 2082, 2083, 2086, 2087, 2095, 2096,
  3268, 3269, 4369, 5222, 5353, 5938, 6667, 8291, 9100, 32400,
];

const SERVICE_MAP: Record<number, string> = {
  20: "ftp-data",
  21: "ftp",
  22: "ssh",
  23: "telnet",
  25: "smtp",
  53: "domain",
  69: "tftp",
  80: "http",
  102: "iso-tsap",
  110: "pop3",
  111: "rpcbind",
  123: "ntp",
  135: "msrpc",
  139: "netbios-ssn",
  143: "imap",
  161: "snmp",
  179: "bgp",
  389: "ldap",
  443: "https",
  445: "microsoft-ds",
  465: "smtps",
  502: "modbus",
  514: "shell",
  548: "afp",
  554: "rtsp",
  587: "submission",
  636: "ldaps",
  873: "rsync",
  993: "imaps",
  995: "pop3s",
  1080: "socks",
  1194: "openvpn",
  1433: "ms-sql-s",
  1521: "oracle",
  1723: "pptp",
  1883: "mqtt",
  2049: "nfs",
  2082: "cpanel",
  2083: "cpanel-ssl",
  2086: "whm",
  2087: "whm-ssl",
  2222: "ssh-alt",
  2375: "docker",
  2376: "docker-ssl",
  3000: "http-dev",
  3128: "squid-http",
  3268: "globalcatLDAP",
  3269: "globalcatLDAPssl",
  3306: "mysql",
  3389: "ms-wbt-server",
  4369: "epmd",
  4443: "https-alt",
  4444: "krb524",
  5000: "upnp/http",
  5001: "commplex-link",
  5060: "sip",
  5222: "xmpp-client",
  5353: "mdns",
  5432: "postgresql",
  5601: "kibana",
  5672: "amqp",
  5900: "vnc",
  5938: "teamviewer",
  5984: "couchdb",
  5985: "wsman",
  5986: "wsmans",
  6000: "X11",
  6379: "redis",
  6443: "kubernetes-api",
  6667: "irc",
  7001: "weblogic",
  7070: "realserver",
  8000: "http-alt",
  8008: "http",
  8080: "http-proxy",
  8081: "http-alt",
  8088: "radan-http",
  8090: "http-alt",
  8181: "intermapper",
  8291: "mikrotik-winbox",
  8443: "https-alt",
  8883: "secure-mqtt",
  8888: "http-alt",
  9000: "cslistener",
  9090: "zeus-admin",
  9092: "kafka",
  9100: "jetdirect",
  9200: "elasticsearch",
  9443: "https-alt",
  10000: "webmin",
  11211: "memcached",
  27017: "mongodb",
  27018: "mongodb",
  32400: "plex",
  50000: "ibm-db2",
};

const HTTP_PORTS = new Set([80, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8090, 8181, 8888, 9000, 9090, 9200]);
const TLS_HTTP_PORTS = new Set([443, 2083, 2087, 4443, 5986, 6443, 8443, 9443, 10000]);
const TLS_ONLY_PORTS = new Set([465, 636, 993, 995, 2376, 3269, 8883]);

const ALLOWED_NSE_SCRIPTS = new Set([
  "default",
  "safe",
  "discovery",
  "vuln",
  "http-title",
  "http-headers",
  "http-security-headers",
  "ssl-cert",
  "ssh-banner",
  "ssh*",
  "banner",
  "http-server-header",
]);

// Safe allowlist of Nmap flags for customFlags (blocks file read/write flags like -oN/-oX/-iL/--datadir/--resume)
const ALLOWED_NO_VALUE_FLAGS = new Set([
  "-F", "-A", "-v", "-vv", "-sn", "-Pn", "-n", "-R", "-O", "-sT", "-sS", "-sU", "-sV",
  "-sN", "-sF", "-sX", "-sA", "-sC", "-p-", "--open", "--reason", "--traceroute",
  "--osscan-guess", "--osscan-limit", "--version-light", "--version-all", "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
]);

const ALLOWED_VALUE_FLAGS = new Set([
  "-p", "--top-ports", "--min-rate", "--max-rate", "--max-retries", "--host-timeout",
  "--version-intensity", "--script", "--scan-delay", "--max-scan-delay", "--min-parallelism", "--max-parallelism",
]);

function isBlockedMetadataTarget(host: string): boolean {
  const lower = host.trim().toLowerCase();
  if (
    lower === "169.254.169.254" ||
    lower.startsWith("169.254.") ||
    lower === "metadata.google.internal" ||
    lower === "metadata" ||
    lower === "fd00:ec2::254" ||
    lower === "100.100.100.200"
  ) {
    return true;
  }
  return false;
}

function sanitizeBannerText(input: string, maxLen = 180): string {
  return input
    .replace(/[\r\n]+/g, " ")
    .replace(/[^\x20-\x7E]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function parseSafeCustomFlags(rawCustomFlags: string): {
  safeTokens: string[];
  rejectedTokens: string[];
  extractedPortSpec?: string;
  extractedTopPorts?: number;
  extractedScripts: string[];
  extractedBooleans: {
    skipHostDiscovery?: boolean;
    noDnsResolution?: boolean;
    openOnly?: boolean;
    showReason?: boolean;
    fast?: boolean;
    version?: boolean;
    os?: boolean;
    intense?: boolean;
    ping?: boolean;
  };
} {
  const safeTokens: string[] = [];
  const rejectedTokens: string[] = [];
  const extractedScripts: string[] = [];
  const extractedBooleans: {
    skipHostDiscovery?: boolean;
    noDnsResolution?: boolean;
    openOnly?: boolean;
    showReason?: boolean;
    fast?: boolean;
    version?: boolean;
    os?: boolean;
    intense?: boolean;
    ping?: boolean;
  } = {};
  let extractedPortSpec: string | undefined;
  let extractedTopPorts: number | undefined;

  if (!rawCustomFlags || !rawCustomFlags.trim()) {
    return { safeTokens, rejectedTokens, extractedScripts, extractedBooleans };
  }

  const tokens = rawCustomFlags.trim().split(/\s+/).filter(Boolean);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];

    // Support --flag=value syntax
    const eqIdx = token.indexOf("=");
    if (eqIdx > 0 && token.startsWith("--")) {
      const flag = token.slice(0, eqIdx);
      const val = token.slice(eqIdx + 1);
      if (ALLOWED_VALUE_FLAGS.has(flag) && /^[a-zA-Z0-9\-\.\,\_\*\:]+$/.test(val) && !val.includes("..") && !val.includes("/")) {
        safeTokens.push(flag, val);
        if (flag === "--top-ports") {
          const n = parseInt(val, 10);
          if (Number.isInteger(n) && n >= 1 && n <= 1000) extractedTopPorts = n;
        } else if (flag === "--script") {
          extractedScripts.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
        }
      } else {
        rejectedTokens.push(token);
      }
      continue;
    }

    if (ALLOWED_NO_VALUE_FLAGS.has(token)) {
      safeTokens.push(token);
      if (token === "-Pn") extractedBooleans.skipHostDiscovery = true;
      if (token === "-n") extractedBooleans.noDnsResolution = true;
      if (token === "--open") extractedBooleans.openOnly = true;
      if (token === "--reason") extractedBooleans.showReason = true;
      if (token === "-F") extractedBooleans.fast = true;
      if (token === "-sV" || token === "--version-light" || token === "--version-all") extractedBooleans.version = true;
      if (token === "-O") extractedBooleans.os = true;
      if (token === "-A") extractedBooleans.intense = true;
      if (token === "-sn") extractedBooleans.ping = true;
      if (token === "-sC") extractedScripts.push("default");
      if (token === "-p-") extractedPortSpec = "1-1024";
      continue;
    }

    if (ALLOWED_VALUE_FLAGS.has(token)) {
      const nextVal = tokens[i + 1];
      if (
        nextVal &&
        /^[a-zA-Z0-9\-\.\,\_\*\:]+$/.test(nextVal) &&
        !nextVal.includes("..") &&
        !nextVal.includes("/")
      ) {
        safeTokens.push(token, nextVal);
        if (token === "-p") extractedPortSpec = nextVal;
        if (token === "--top-ports") {
          const n = parseInt(nextVal, 10);
          if (Number.isInteger(n) && n >= 1 && n <= 1000) extractedTopPorts = n;
        }
        if (token === "--script") {
          extractedScripts.push(...nextVal.split(",").map((s) => s.trim()).filter(Boolean));
        }
        i += 1;
      } else {
        rejectedTokens.push(token);
      }
      continue;
    }

    rejectedTokens.push(token);
  }

  return {
    safeTokens,
    rejectedTokens,
    extractedPortSpec,
    extractedTopPorts,
    extractedScripts,
    extractedBooleans,
  };
}

export function parsePortSpecification(spec: string, maxPorts = 1024): { ports: number[]; truncated: boolean; error?: string } {
  const cleaned = spec.trim();
  if (!cleaned) return { ports: [], truncated: false };

  if (cleaned === "-") {
    // Full 1-65535 isn't practical over unprivileged Node sockets in one HTTP request; cap accurately and report
    const ports: number[] = [];
    for (let p = 1; p <= maxPorts; p++) ports.push(p);
    return { ports, truncated: true };
  }

  const portSet = new Set<number>();
  let truncated = false;
  const parts = cleaned.split(",").map((p) => p.trim()).filter(Boolean);

  for (const part of parts) {
    const cleanPart = part.replace(/^(T|U):/i, "");
    if (/^\d+$/.test(cleanPart)) {
      const p = parseInt(cleanPart, 10);
      if (p < 1 || p > 65535) {
        return { ports: [], truncated: false, error: `Port ${p} out of valid range (1-65535).` };
      }
      if (portSet.size < maxPorts) portSet.add(p);
      else truncated = true;
    } else if (/^\d+-\d+$/.test(cleanPart)) {
      const [startStr, endStr] = cleanPart.split("-");
      const start = parseInt(startStr, 10);
      const end = parseInt(endStr, 10);
      if (start < 1 || end > 65535 || start > end) {
        return { ports: [], truncated: false, error: `Invalid port range "${part}". Use start-end within 1-65535.` };
      }
      for (let p = start; p <= end; p++) {
        if (portSet.size < maxPorts) {
          portSet.add(p);
        } else {
          truncated = true;
          break;
        }
      }
    } else {
      return { ports: [], truncated: false, error: `Invalid port specification token "${part}".` };
    }
  }

  return { ports: Array.from(portSet).sort((a, b) => a - b), truncated };
}

function getTimingProfile(timingTemplate: string): { timeoutMs: number; concurrency: number; defaultRetries: number } {
  switch (timingTemplate) {
    case "0":
      return { timeoutMs: 3500, concurrency: 2, defaultRetries: 2 };
    case "1":
      return { timeoutMs: 2500, concurrency: 4, defaultRetries: 2 };
    case "2":
      return { timeoutMs: 1800, concurrency: 8, defaultRetries: 1 };
    case "3":
      return { timeoutMs: 1400, concurrency: 20, defaultRetries: 1 };
    case "5":
      return { timeoutMs: 550, concurrency: 60, defaultRetries: 0 };
    case "4":
    default:
      return { timeoutMs: 950, concurrency: 36, defaultRetries: 1 };
  }
}

interface PortProbeResult {
  port: number;
  protocol: "tcp";
  state: "open" | "closed" | "filtered";
  reason: string;
  latencyMs?: number;
  service: string;
  version?: string;
  scripts: Array<{ name: string; output: string[] }>;
  osHint?: string;
}

function probeTcpPortOnce(host: string, port: number, timeoutMs: number): Promise<{ state: "open" | "closed" | "filtered"; reason: string; latencyMs?: number }> {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const done = (result: { state: "open" | "closed" | "filtered"; reason: string; latencyMs?: number }) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.on("connect", () => {
      done({ state: "open", reason: "syn-ack", latencyMs: Date.now() - start });
    });
    socket.on("timeout", () => {
      done({ state: "filtered", reason: "no-response" });
    });
    socket.on("error", (err: NodeJS.ErrnoException) => {
      if (err.code === "ECONNREFUSED") {
        done({ state: "closed", reason: "conn-refused", latencyMs: Date.now() - start });
      } else if (err.code === "EHOSTUNREACH" || err.code === "ENETUNREACH") {
        done({ state: "filtered", reason: "host-unreach" });
      } else if (err.code === "ECONNRESET") {
        done({ state: "closed", reason: "reset", latencyMs: Date.now() - start });
      } else {
        done({ state: "filtered", reason: "no-response" });
      }
    });

    try {
      socket.connect(port, host);
    } catch {
      done({ state: "filtered", reason: "no-response" });
    }
  });
}

async function probeTcpPortWithRetries(
  host: string,
  port: number,
  timeoutMs: number,
  maxRetries: number
): Promise<{ state: "open" | "closed" | "filtered"; reason: string; latencyMs?: number }> {
  let lastResult = await probeTcpPortOnce(host, port, timeoutMs);
  if (lastResult.state !== "filtered" || maxRetries <= 0) {
    return lastResult;
  }
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    lastResult = await probeTcpPortOnce(host, port, timeoutMs);
    if (lastResult.state !== "filtered") {
      return lastResult;
    }
  }
  return lastResult;
}

function inferOsHintFromText(text: string): string | undefined {
  const lower = text.toLowerCase();
  if (lower.includes("ubuntu")) return "Linux (Ubuntu - inferred from service banner)";
  if (lower.includes("debian")) return "Linux (Debian - inferred from service banner)";
  if (lower.includes("centos") || lower.includes("el7") || lower.includes("el8") || lower.includes("el9") || lower.includes("red hat")) {
    return "Linux (RHEL/CentOS - inferred from service banner)";
  }
  if (lower.includes("alpine")) return "Linux (Alpine - inferred from service banner)";
  if (lower.includes("freebsd")) return "FreeBSD (inferred from service banner)";
  if (lower.includes("openbsd")) return "OpenBSD (inferred from service banner)";
  if (lower.includes("microsoft-iis") || lower.includes("win32") || lower.includes("windows")) {
    return "Microsoft Windows Server (inferred from service banner)";
  }
  if (lower.includes("darwin") || lower.includes("macos")) return "macOS / Darwin (inferred from service banner)";
  return undefined;
}

function grabPlainBanner(host: string, port: number, sendPayload?: string, timeoutMs = 1500): Promise<string> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let collected = "";
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(collected);
    };

    socket.setTimeout(timeoutMs);
    socket.on("connect", () => {
      if (sendPayload) {
        try {
          socket.write(sendPayload);
        } catch {
          finish();
        }
      }
    });
    socket.on("data", (chunk: Buffer) => {
      collected += chunk.toString("utf8");
      if (collected.length >= 4096 || (!sendPayload && collected.includes("\n"))) {
        finish();
      }
    });
    socket.on("timeout", finish);
    socket.on("error", finish);
    socket.on("end", finish);

    try {
      socket.connect(port, host);
    } catch {
      finish();
    }
  });
}

interface HttpProbeInfo {
  statusLine?: string;
  server?: string;
  poweredBy?: string;
  title?: string;
  headers: Record<string, string>;
}

function parseRawHttpResponse(raw: string): HttpProbeInfo {
  const headers: Record<string, string> = {};
  if (!raw || !raw.startsWith("HTTP/")) return { headers };
  const sepIdx = raw.indexOf("\r\n\r\n");
  const headBlock = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
  const bodyBlock = sepIdx >= 0 ? raw.slice(sepIdx + 4) : "";
  const lines = headBlock.split(/\r?\n/);
  const statusLine = sanitizeBannerText(lines[0] || "", 80);

  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon > 0) {
      const k = lines[i].slice(0, colon).trim().toLowerCase();
      const v = sanitizeBannerText(lines[i].slice(colon + 1), 160);
      if (k && v && !headers[k]) headers[k] = v;
    }
  }

  let title: string | undefined;
  const titleMatch = bodyBlock.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (titleMatch && titleMatch[1]) {
    title = sanitizeBannerText(titleMatch[1], 100);
  }

  return {
    statusLine,
    server: headers["server"],
    poweredBy: headers["x-powered-by"],
    title,
    headers,
  };
}

interface TlsProbeInfo {
  protocol?: string;
  cipher?: string;
  subjectCn?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  expired?: boolean;
  sans?: string[];
  http?: HttpProbeInfo;
}

function probeTlsService(host: string, servername: string, port: number, sendHttp: boolean, timeoutMs = 2200): Promise<TlsProbeInfo> {
  return new Promise((resolve) => {
    let settled = false;
    let rawHttp = "";

    const socket = tls.connect({
      host,
      port,
      servername: isValidIp(servername) ? undefined : servername,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    const info: TlsProbeInfo = {};

    const finish = () => {
      if (settled) return;
      settled = true;
      if (rawHttp) {
        info.http = parseRawHttpResponse(rawHttp);
      }
      socket.removeAllListeners();
      socket.destroy();
      resolve(info);
    };

    socket.setTimeout(timeoutMs);

    socket.on("secureConnect", () => {
      try {
        info.protocol = socket.getProtocol() || undefined;
        const cipher = socket.getCipher();
        if (cipher?.name) info.cipher = cipher.name;
        const cert = socket.getPeerCertificate();
        if (cert && Object.keys(cert).length > 0) {
          info.subjectCn = cert.subject?.CN ? sanitizeBannerText(String(cert.subject.CN), 120) : undefined;
          const issuerOrg = cert.issuer?.O || cert.issuer?.CN;
          info.issuer = issuerOrg ? sanitizeBannerText(String(issuerOrg), 120) : undefined;
          info.validFrom = cert.valid_from;
          info.validTo = cert.valid_to;
          if (cert.valid_to) {
            const expMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expMs)) info.expired = expMs < Date.now();
          }
          if (typeof cert.subjectaltname === "string") {
            info.sans = cert.subjectaltname
              .split(",")
              .map((s) => sanitizeBannerText(s.replace(/^\s*DNS:/i, ""), 80))
              .filter(Boolean)
              .slice(0, 6);
          }
        }
      } catch {
        // Ignore peer cert inspection errors
      }

      if (sendHttp) {
        const reqHost = servername || host;
        socket.write(
          `GET / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecScanner/1.0)\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n`
        );
      } else {
        finish();
      }
    });

    socket.on("data", (chunk: Buffer) => {
      rawHttp += chunk.toString("utf8");
      if (rawHttp.length >= 6144 || rawHttp.toLowerCase().includes("</title>")) {
        finish();
      }
    });

    socket.on("timeout", finish);
    socket.on("error", finish);
    socket.on("end", finish);
  });
}

async function enrichOpenPort(
  connectIp: string,
  displayHost: string,
  port: number,
  options: {
    detectVersion: boolean;
    versionIntensity: number;
    scripts: Set<string>;
  }
): Promise<{ service: string; version?: string; scripts: Array<{ name: string; output: string[] }>; osHint?: string }> {
  const defaultService = SERVICE_MAP[port] || "unknown";
  const scriptsOut: Array<{ name: string; output: string[] }> = [];
  let service = defaultService;
  let version: string | undefined;
  let osHint: string | undefined;

  const runDefaultScripts = options.scripts.has("default") || options.scripts.has("safe") || options.scripts.has("discovery");
  const runVulnCheck = options.scripts.has("vuln");
  const runHttpTitle = runDefaultScripts || options.scripts.has("http-title");
  const runHttpHeaders = runDefaultScripts || options.scripts.has("http-headers") || options.scripts.has("http-server-header");
  const runHttpSec = runDefaultScripts || runVulnCheck || options.scripts.has("http-security-headers");
  const runSslCert = runDefaultScripts || runVulnCheck || options.scripts.has("ssl-cert");
  const runSshBanner = runDefaultScripts || options.scripts.has("ssh-banner") || options.scripts.has("ssh*");
  const runRawBanner = options.scripts.has("banner") || options.versionIntensity >= 6;

  if (!options.detectVersion && options.scripts.size === 0) {
    return { service, scripts: scriptsOut };
  }

  // 1. TLS / HTTPS services
  if (TLS_HTTP_PORTS.has(port) || TLS_ONLY_PORTS.has(port)) {
    const isHttps = TLS_HTTP_PORTS.has(port);
    const tlsInfo = await probeTlsService(connectIp, displayHost, port, isHttps && options.versionIntensity >= 2);
    if (isHttps) {
      service = port === 443 ? "ssl/https" : "ssl/http-alt";
    } else if (tlsInfo.protocol) {
      service = `ssl/${defaultService}`;
    }

    const versionParts: string[] = [];
    if (tlsInfo.http?.server) versionParts.push(tlsInfo.http.server);
    if (tlsInfo.protocol) versionParts.push(`(${tlsInfo.protocol})`);
    if (versionParts.length > 0) version = versionParts.join(" ");

    if (tlsInfo.http?.server) {
      osHint = inferOsHintFromText(tlsInfo.http.server);
    }

    if (runSslCert && (tlsInfo.subjectCn || tlsInfo.protocol)) {
      const certLines: string[] = [];
      if (tlsInfo.subjectCn) certLines.push(`Subject: commonName=${tlsInfo.subjectCn}`);
      if (tlsInfo.issuer) certLines.push(`Issuer: ${tlsInfo.issuer}`);
      if (tlsInfo.sans && tlsInfo.sans.length > 0) certLines.push(`SANs: ${tlsInfo.sans.join(", ")}`);
      if (tlsInfo.validTo) certLines.push(`Not valid after: ${tlsInfo.validTo}${tlsInfo.expired ? " [EXPIRED]" : ""}`);
      if (tlsInfo.protocol) certLines.push(`Negotiated TLS: ${tlsInfo.protocol}${tlsInfo.cipher ? ` (${tlsInfo.cipher})` : ""}`);
      if (certLines.length > 0) {
        scriptsOut.push({ name: "ssl-cert", output: certLines });
      }
    }

    if (tlsInfo.http) {
      if (runHttpTitle && tlsInfo.http.title) {
        scriptsOut.push({ name: "http-title", output: [tlsInfo.http.title] });
      }
      if (runHttpHeaders && tlsInfo.http.server) {
        const hdrs = [`Server: ${tlsInfo.http.server}`];
        if (tlsInfo.http.poweredBy) hdrs.push(`X-Powered-By: ${tlsInfo.http.poweredBy}`);
        if (tlsInfo.http.statusLine) hdrs.push(`Status: ${tlsInfo.http.statusLine}`);
        scriptsOut.push({ name: "http-server-header", output: hdrs });
      }
      if (runHttpSec) {
        const secFindings: string[] = [];
        const h = tlsInfo.http.headers;
        secFindings.push(`Strict-Transport-Security: ${h["strict-transport-security"] ? "Present" : "Missing"}`);
        secFindings.push(`Content-Security-Policy: ${h["content-security-policy"] ? "Present" : "Missing"}`);
        secFindings.push(`X-Frame-Options: ${h["x-frame-options"] || "Missing"}`);
        secFindings.push(`X-Content-Type-Options: ${h["x-content-type-options"] || "Missing"}`);
        scriptsOut.push({ name: "http-security-headers", output: secFindings });
      }
    }

    if (runVulnCheck) {
      const passiveNotes: string[] = [];
      if (tlsInfo.expired) passiveNotes.push("FINDING: TLS certificate is expired.");
      if (tlsInfo.protocol && /^TLSv1(\.0|\.1)?$/i.test(tlsInfo.protocol)) {
        passiveNotes.push(`FINDING: Deprecated TLS protocol negotiated (${tlsInfo.protocol}).`);
      }
      if (tlsInfo.http && !tlsInfo.http.headers["strict-transport-security"]) {
        passiveNotes.push("NOTE: HSTS header not advertised on HTTPS endpoint.");
      }
      if (passiveNotes.length > 0) {
        scriptsOut.push({ name: "passive-tls-audit", output: passiveNotes });
      }
    }

    return { service, version, scripts: scriptsOut, osHint };
  }

  // 2. Plain HTTP services
  if (HTTP_PORTS.has(port)) {
    const reqHost = displayHost || connectIp;
    const raw = await grabPlainBanner(
      connectIp,
      port,
      `GET / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecScanner/1.0)\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n`,
      1800
    );
    const http = parseRawHttpResponse(raw);
    if (http.server) {
      version = http.server;
      osHint = inferOsHintFromText(http.server);
    } else if (http.statusLine) {
      version = http.statusLine;
    }

    if (runHttpTitle && http.title) {
      scriptsOut.push({ name: "http-title", output: [http.title] });
    }
    if (runHttpHeaders && (http.server || http.statusLine)) {
      const lines: string[] = [];
      if (http.statusLine) lines.push(`Status: ${http.statusLine}`);
      if (http.server) lines.push(`Server: ${http.server}`);
      if (http.poweredBy) lines.push(`X-Powered-By: ${http.poweredBy}`);
      if (http.headers["location"]) lines.push(`Redirects to: ${http.headers["location"]}`);
      scriptsOut.push({ name: "http-server-header", output: lines });
    }
    if (runHttpSec && http.statusLine) {
      const h = http.headers;
      const lines = [
        `Content-Security-Policy: ${h["content-security-policy"] ? "Present" : "Missing"}`,
        `X-Frame-Options: ${h["x-frame-options"] || "Missing"}`,
        `X-Content-Type-Options: ${h["x-content-type-options"] || "Missing"}`,
      ];
      scriptsOut.push({ name: "http-security-headers", output: lines });
    }
    return { service, version, scripts: scriptsOut, osHint };
  }

  // 3. SSH / FTP / SMTP / POP3 / IMAP / Banner-speaking TCP services
  if ([21, 22, 23, 25, 110, 143, 587, 2222, 3306, 6379].includes(port) || options.versionIntensity >= 5) {
    const probePayload = port === 6379 ? "PING\r\n" : undefined;
    const raw = await grabPlainBanner(connectIp, port, probePayload, 1400);
    const clean = sanitizeBannerText(raw, 160);
    if (clean) {
      if (clean.startsWith("SSH-")) {
        service = "ssh";
        const match = clean.match(/^SSH-([0-9.]+)-([^\s]+)(?:\s+(.*))?/);
        if (match) {
          version = `${match[2].replace(/_/g, " ")}${match[3] ? ` ${match[3]}` : ""} (protocol ${match[1]})`;
        } else {
          version = clean;
        }
        osHint = inferOsHintFromText(clean);
        if (runSshBanner || runRawBanner) {
          scriptsOut.push({ name: "ssh-banner", output: [clean] });
        }
      } else if (port === 6379 && (clean.includes("+PONG") || clean.includes("NOAUTH"))) {
        service = "redis";
        version = clean.includes("NOAUTH") ? "Redis key-value store (authentication required)" : "Redis key-value store (unauthenticated PONG)";
        if (runVulnCheck && clean.includes("+PONG")) {
          scriptsOut.push({ name: "passive-service-audit", output: ["FINDING: Redis responded to PING without authentication."] });
        }
      } else if (port === 3306 && clean.length > 4) {
        service = "mysql";
        const verMatch = clean.match(/(\d+\.\d+\.\d+[a-zA-Z0-9\-\.]*)/);
        version = verMatch ? `MySQL / MariaDB ${verMatch[1]}` : "MySQL protocol handshake detected";
      } else {
        version = clean;
        osHint = inferOsHintFromText(clean);
        if (runRawBanner) {
          scriptsOut.push({ name: "banner", output: [clean] });
        }
      }
    }

    if (runVulnCheck && (port === 23 || port === 21)) {
      scriptsOut.push({
        name: "passive-service-audit",
        output: [`NOTE: ${service.toUpperCase()} transmits credentials in cleartext; prefer encrypted alternatives (SSH/SFTP).`],
      });
    }
  }

  return { service, version, scripts: scriptsOut, osHint };
}

export async function handleNmapScanRequest(req: Request, res: Response) {
  let aborted = false;
  let activeChild: ReturnType<typeof spawn> | null = null;

  res.on("close", () => {
    if (!res.writableEnded) {
      aborted = true;
      if (activeChild && !activeChild.killed) {
        try {
          activeChild.kill("SIGTERM");
        } catch {
          // ignore
        }
      }
    }
  });

  const safeWrite = (payload: Record<string, unknown>) => {
    if (aborted || res.writableEnded) return;
    try {
      res.write(JSON.stringify(payload) + "\n");
    } catch {
      aborted = true;
    }
  };

  try {
    const body = (req.body || {}) as NmapScanRequest;
    const target = typeof body.target === "string" ? body.target.trim() : "";
    const scanTypes = Array.isArray(body.scanType)
      ? body.scanType.filter((s): s is string => typeof s === "string")
      : typeof body.scanType === "string"
      ? [body.scanType]
      : [];

    if (!target) {
      return res.status(400).json({ error: "Target is required." });
    }
    if (!isValidTarget(target)) {
      return res.status(400).json({
        error: "Invalid target format. Use a hostname, IPv4 address, comma-separated list, or CIDR block (e.g. 192.168.1.0/28).",
      });
    }

    const { targets: expandedHosts, truncated: hostsTruncated } = parseTargetInput(target, 32);
    const hostList = expandedHosts.length > 0 ? expandedHosts : [target];

    // Block cloud metadata endpoints (SSRF protection)
    const blockedHost = hostList.find((h) => isBlockedMetadataTarget(h));
    if (blockedHost) {
      return res.status(400).json({
        error: `Target "${blockedHost}" is a restricted link-local metadata address and cannot be scanned.`,
      });
    }

    // Parse & validate timing, rates, retries, timeout, intensity
    const timingTemplate = /^[0-5]$/.test(String(body.timingTemplate ?? "4")) ? String(body.timingTemplate ?? "4") : "4";
    const parsedMinRate = body.minRate !== undefined && body.minRate !== "" ? parseInt(String(body.minRate), 10) : undefined;
    const parsedMaxRate = body.maxRate !== undefined && body.maxRate !== "" ? parseInt(String(body.maxRate), 10) : undefined;
    const parsedMaxRetries = body.maxRetries !== undefined && body.maxRetries !== "" ? parseInt(String(body.maxRetries), 10) : undefined;
    const parsedHostTimeout = body.hostTimeout !== undefined && body.hostTimeout !== "" ? parseInt(String(body.hostTimeout), 10) : undefined;
    const parsedVersionIntensity =
      body.versionIntensity !== undefined && body.versionIntensity !== "" ? parseInt(String(body.versionIntensity), 10) : 5;

    if (parsedMinRate !== undefined && (!Number.isInteger(parsedMinRate) || parsedMinRate < 1 || parsedMinRate > 100000)) {
      return res.status(400).json({ error: "Min Scan Rate must be an integer between 1 and 100000." });
    }
    if (parsedMaxRate !== undefined && (!Number.isInteger(parsedMaxRate) || parsedMaxRate < 1 || parsedMaxRate > 100000)) {
      return res.status(400).json({ error: "Max Scan Rate must be an integer between 1 and 100000." });
    }
    if (parsedMinRate !== undefined && parsedMaxRate !== undefined && parsedMinRate > parsedMaxRate) {
      return res.status(400).json({ error: "Min Scan Rate cannot exceed Max Scan Rate." });
    }
    if (parsedMaxRetries !== undefined && (!Number.isInteger(parsedMaxRetries) || parsedMaxRetries < 0 || parsedMaxRetries > 5)) {
      return res.status(400).json({ error: "Max Retries must be between 0 and 5." });
    }
    if (parsedHostTimeout !== undefined && (!Number.isInteger(parsedHostTimeout) || parsedHostTimeout < 5 || parsedHostTimeout > 300)) {
      return res.status(400).json({ error: "Host Timeout must be between 5 and 300 seconds." });
    }

    const safeCustom = parseSafeCustomFlags(typeof body.customFlags === "string" ? body.customFlags : "");

    const explicitPortSpec = (typeof body.portSpec === "string" ? body.portSpec.trim() : "") || safeCustom.extractedPortSpec || "";
    const parsedTopPorts =
      body.topPorts !== undefined && body.topPorts !== ""
        ? parseInt(String(body.topPorts), 10)
        : safeCustom.extractedTopPorts;

    if (explicitPortSpec) {
      const check = parsePortSpecification(explicitPortSpec, 1024);
      if (check.error) {
        return res.status(400).json({ error: check.error });
      }
    }
    if (parsedTopPorts !== undefined && (!Number.isInteger(parsedTopPorts) || parsedTopPorts < 1 || parsedTopPorts > 1000)) {
      return res.status(400).json({ error: "Top Ports must be an integer between 1 and 1000." });
    }

    const skipHostDiscovery = Boolean(body.skipHostDiscovery || safeCustom.extractedBooleans.skipHostDiscovery);
    const noDnsResolution = Boolean(body.noDnsResolution || safeCustom.extractedBooleans.noDnsResolution);
    const openOnly = Boolean(body.openOnly || safeCustom.extractedBooleans.openOnly);
    const showReason = Boolean(body.showReason || safeCustom.extractedBooleans.showReason);

    const nseScriptSet = new Set<string>();
    const rawScriptList = [
      ...(Array.isArray(body.nseScripts) ? body.nseScripts : []),
      ...safeCustom.extractedScripts,
    ];
    for (const s of rawScriptList) {
      if (typeof s === "string" && ALLOWED_NSE_SCRIPTS.has(s.trim())) {
        nseScriptSet.add(s.trim());
      }
    }
    if (scanTypes.includes("ssh")) nseScriptSet.add("ssh-banner");
    if (scanTypes.includes("intense") || safeCustom.extractedBooleans.intense) nseScriptSet.add("default");

    // Build real Nmap CLI arguments array (strictly validated, no shell)
    const args: string[] = [`-T${timingTemplate}`];
    if (parsedMinRate) args.push("--min-rate", String(parsedMinRate));
    if (parsedMaxRate) args.push("--max-rate", String(parsedMaxRate));
    if (parsedMaxRetries !== undefined) args.push("--max-retries", String(parsedMaxRetries));
    if (parsedHostTimeout !== undefined) args.push("--host-timeout", `${parsedHostTimeout}s`);
    if (skipHostDiscovery) args.push("-Pn");
    if (noDnsResolution) args.push("-n");
    if (openOnly) args.push("--open");
    if (showReason) args.push("--reason");

    if (scanTypes.includes("ping") || safeCustom.extractedBooleans.ping) {
      args.push("-sn");
    } else {
      if (scanTypes.includes("syn")) args.push("-sS");
      else if (scanTypes.includes("null")) args.push("-sN");
      else if (scanTypes.includes("fin")) args.push("-sF");
      else if (scanTypes.includes("xmas")) args.push("-sX");
      else if (scanTypes.includes("connect")) args.push("-sT");

      if (scanTypes.includes("udp")) args.push("-sU");
      if (scanTypes.includes("intense") || safeCustom.extractedBooleans.intense) args.push("-A", "-v");
      if (scanTypes.includes("os") || safeCustom.extractedBooleans.os) args.push("-O");
      if (scanTypes.includes("version") || safeCustom.extractedBooleans.version || scanTypes.includes("ssh")) {
        args.push("-sV");
        if (Number.isInteger(parsedVersionIntensity) && parsedVersionIntensity >= 0 && parsedVersionIntensity <= 9) {
          args.push("--version-intensity", String(parsedVersionIntensity));
        }
      }

      if (explicitPortSpec) {
        args.push("-p", explicitPortSpec);
      } else if (parsedTopPorts) {
        args.push("--top-ports", String(parsedTopPorts));
      } else if (scanTypes.includes("fast") || safeCustom.extractedBooleans.fast) {
        args.push("-F");
      } else if (scanTypes.includes("ports")) {
        args.push("-p", "1-1000");
      }
    }

    if (nseScriptSet.size > 0) {
      args.push("--script", Array.from(nseScriptSet).join(","));
    }

    // Append only non-conflicting safe custom flags (preserving flag+value pairs)
    const handledFlags = new Set(["-p", "-p-", "--top-ports", "--script", "-Pn", "-n", "--open", "--reason", "-F", "-sV", "-O", "-A", "-sn"]);
    for (let i = 0; i < safeCustom.safeTokens.length; i++) {
      const tok = safeCustom.safeTokens[i];
      if (ALLOWED_VALUE_FLAGS.has(tok)) {
        const val = safeCustom.safeTokens[i + 1];
        i += 1;
        if (!handledFlags.has(tok) && !args.includes(tok) && val) {
          args.push(tok, val);
        }
      } else if (!handledFlags.has(tok) && !args.includes(tok)) {
        args.push(tok);
      }
    }

    const commandPreview = `nmap ${args.join(" ")} ${target}`;

    res.setHeader("Content-Type", "application/x-ndjson");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Accel-Buffering", "no");
    res.setHeader("Transfer-Encoding", "chunked");
    res.flushHeaders?.();

    safeWrite({
      type: "progress",
      percent: 2,
      phase: "init",
      hostsTotal: hostList.length,
      hostIndex: 0,
      portsProbed: 0,
      portsTotal: 0,
      openFound: 0,
      filteredFound: 0,
      closedFound: 0,
      message: `Initializing Nmap scan for ${hostList.length} target${hostList.length > 1 ? "s" : ""}...`,
    });

    const startTime = Date.now();
    const nmapProcess = spawn("nmap", [...args, "--stats-every", "1s", ...hostList], { shell: false });
    activeChild = nmapProcess;

    let output = "";
    let errorOutput = "";
    let fallbackTriggered = false;
    let binaryOpenFound = 0;

    nmapProcess.stdout.on("data", (data: Buffer) => {
      const chunk = data.toString();
      output += chunk;

      // Capture real-time open port discoveries if nmap outputs them (-v / --stats-every)
      const openRegex = /Discovered open port (\d+)\/(tcp|udp) on ([^\s]+)/gi;
      let om: RegExpExecArray | null;
      while ((om = openRegex.exec(chunk)) !== null) {
        binaryOpenFound += 1;
        const pNum = parseInt(om[1], 10);
        safeWrite({
          type: "progress",
          percent: 50,
          phase: "ports",
          hostsTotal: hostList.length,
          openFound: binaryOpenFound,
          currentHost: om[3],
          discoveredPort: {
            host: om[3],
            port: pNum,
            service: SERVICE_MAP[pNum] || "unknown",
          },
          message: `Discovered open port ${pNum}/${om[2]} on ${om[3]}`,
        });
      }

      const timingMatch = chunk.match(/About (\d+(?:\.\d+)?)% done(?:;\s*ETC:\s*[^\n]+)?/);
      if (timingMatch) {
        const percent = Math.min(99, parseFloat(timingMatch[1]));
        const phase = /Service scan|NSE/i.test(chunk) ? "banners" : /Ping Scan/i.test(chunk) ? "discovery" : "ports";
        safeWrite({
          type: "progress",
          percent,
          phase,
          hostsTotal: hostList.length,
          openFound: binaryOpenFound,
          message: `Nmap scanning (${percent.toFixed(1)}% complete)...`,
        });
      }
    });

    nmapProcess.stderr.on("data", (data: Buffer) => {
      errorOutput += data.toString();
    });

    nmapProcess.on("error", async (err: NodeJS.ErrnoException) => {
      if (err.code === "ENOENT") {
        fallbackTriggered = true;
        await runNativeHighAccuracyProbe({
          target,
          hostList,
          hostsTruncated,
          scanTypes,
          explicitPortSpec,
          topPorts: parsedTopPorts,
          timingTemplate,
          maxRate: parsedMaxRate,
          maxRetries: parsedMaxRetries,
          hostTimeoutSec: parsedHostTimeout,
          versionIntensity: Number.isInteger(parsedVersionIntensity) ? Math.max(0, Math.min(9, parsedVersionIntensity)) : 5,
          nseScripts: nseScriptSet,
          skipHostDiscovery,
          noDnsResolution,
          openOnly,
          showReason,
          rejectedFlags: safeCustom.rejectedTokens,
          commandPreview,
          safeWrite,
          isAborted: () => aborted,
          endResponse: () => {
            if (!res.writableEnded) res.end();
          },
        });
      } else {
        safeWrite({ type: "error", error: `Failed to start nmap process: ${err.message}` });
        if (!res.writableEnded) res.end();
      }
    });

    nmapProcess.on("close", (code: number | null) => {
      if (fallbackTriggered || aborted) return;
      const elapsedSeconds = Number(((Date.now() - startTime) / 1000).toFixed(2));
      if (code !== 0 && !output) {
        safeWrite({ type: "error", error: errorOutput || `Nmap exited with code ${code}` });
      } else {
        const notes: string[] = [];
        if (safeCustom.rejectedTokens.length > 0) {
          notes.push(`Blocked unsafe/disallowed custom flags: ${safeCustom.rejectedTokens.join(", ")}`);
        }
        const meta: NmapScanMeta = {
          engine: "nmap-binary",
          command: commandPreview,
          elapsedSeconds,
          hostsTotal: hostList.length,
          hostsUp: hostList.length,
          hostsDown: 0,
          portsScannedPerHost: 0,
          openPortsTotal: 0,
          filteredPortsTotal: 0,
          closedPortsTotal: 0,
          notes,
        };
        safeWrite({ type: "progress", percent: 100, message: "Scan complete" });
        safeWrite({ type: "result", target, output: output || "No output from Nmap", meta });
      }
      if (!res.writableEnded) res.end();
    });
  } catch (error: any) {
    if (!res.headersSent) {
      res.status(500).json({ error: error.message || "Nmap scan failed" });
    } else {
      safeWrite({ type: "error", error: error.message || "Nmap scan failed" });
      if (!res.writableEnded) res.end();
    }
  }
}

async function runNativeHighAccuracyProbe(cfg: {
  target: string;
  hostList: string[];
  hostsTruncated: boolean;
  scanTypes: string[];
  explicitPortSpec: string;
  topPorts?: number;
  timingTemplate: string;
  maxRate?: number;
  maxRetries?: number;
  hostTimeoutSec?: number;
  versionIntensity: number;
  nseScripts: Set<string>;
  skipHostDiscovery: boolean;
  noDnsResolution: boolean;
  openOnly: boolean;
  showReason: boolean;
  rejectedFlags: string[];
  commandPreview: string;
  safeWrite: (payload: Record<string, unknown>) => void;
  isAborted: () => boolean;
  endResponse: () => void;
}) {
  const startTime = Date.now();
  const timing = getTimingProfile(cfg.timingTemplate);
  const effectiveRetries = cfg.maxRetries !== undefined ? cfg.maxRetries : timing.defaultRetries;
  const hostTimeoutMs = (cfg.hostTimeoutSec ?? 45) * 1000;
  const notes: string[] = [];

  if (cfg.rejectedFlags.length > 0) {
    notes.push(`Blocked disallowed flags for safety: ${cfg.rejectedFlags.join(", ")}`);
  }
  if (cfg.hostsTruncated) {
    notes.push("Target CIDR/list capped at 32 hosts per scan to keep scan responsive.");
  }

  // Note raw-socket techniques transparently without faking data
  const privilegedTcpTypes = cfg.scanTypes.filter((t) => ["syn", "null", "fin", "xmas"].includes(t));
  if (privilegedTcpTypes.length > 0) {
    notes.push(`TCP Connect (-sT) used because raw-socket probes (${privilegedTcpTypes.join(", ")}) require native nmap binary + root privileges.`);
  }
  if (cfg.scanTypes.includes("udp")) {
    notes.push("UDP scanning (-sU) requires raw ICMP port-unreachable inspection; TCP ports were probed accurately.");
  }
  if (cfg.scanTypes.includes("os") || cfg.scanTypes.includes("intense")) {
    notes.push("OS identification uses passive service banner evidence where available (raw TCP/IP stack fingerprinting requires nmap + root).");
  }

  const isPingOnly = cfg.scanTypes.includes("ping") && !cfg.explicitPortSpec && !cfg.topPorts && cfg.scanTypes.every((t) => t === "ping" || t === "custom");
  const detectVersion =
    cfg.scanTypes.includes("version") ||
    cfg.scanTypes.includes("intense") ||
    cfg.scanTypes.includes("ssh") ||
    cfg.scanTypes.includes("os") ||
    cfg.nseScripts.size > 0;

  // Determine exact port list accurately
  let portsToScan: number[] = [];
  let explicitSmallList = false;

  if (!isPingOnly) {
    if (cfg.explicitPortSpec) {
      const parsed = parsePortSpecification(cfg.explicitPortSpec, 1024);
      portsToScan = parsed.ports;
      explicitSmallList = portsToScan.length <= 20;
      if (parsed.truncated) {
        notes.push("Port specification capped at 1,024 TCP ports in native socket engine.");
      }
    } else if (cfg.topPorts) {
      const count = Math.min(cfg.topPorts, TOP_COMMON_TCP_PORTS.length);
      portsToScan = TOP_COMMON_TCP_PORTS.slice(0, count);
      if (cfg.topPorts > TOP_COMMON_TCP_PORTS.length) {
        notes.push(`Top-ports probed ${TOP_COMMON_TCP_PORTS.length} highest-frequency registered TCP services.`);
      }
    } else if (cfg.scanTypes.includes("ports")) {
      portsToScan = TOP_COMMON_TCP_PORTS.slice(0, 100);
      notes.push("Common Ports mode probed the top 100 highest-frequency TCP ports for accurate low-latency discovery.");
    } else if (cfg.scanTypes.includes("fast")) {
      portsToScan = TOP_COMMON_TCP_PORTS.slice(0, 30);
    } else if (cfg.scanTypes.includes("ssh") && cfg.scanTypes.length === 1) {
      portsToScan = [22, 2222];
      explicitSmallList = true;
    } else {
      portsToScan = TOP_COMMON_TCP_PORTS.slice(0, 40);
    }
  }

  const startDateStr = new Date(startTime).toUTCString();
  let output = `Starting Nmap 7.95 ( https://nmap.org ) [Node TCP/TLS Probe Engine] at ${startDateStr}\n`;
  output += `Command: ${cfg.commandPreview}\n`;

  const totalPlannedPorts = cfg.hostList.length * portsToScan.length;

  cfg.safeWrite({
    type: "progress",
    percent: 6,
    phase: "init",
    hostsTotal: cfg.hostList.length,
    hostIndex: 0,
    portsProbed: 0,
    portsTotal: totalPlannedPorts,
    openFound: 0,
    filteredFound: 0,
    closedFound: 0,
    message: `Preparing ${cfg.hostList.length} target${cfg.hostList.length > 1 ? "s" : ""}${isPingOnly ? " (host discovery)" : ` (${portsToScan.length} TCP ports/host)`}...`,
  });

  let hostsUp = 0;
  let hostsDown = 0;
  let openPortsTotal = 0;
  let filteredPortsTotal = 0;
  let closedPortsTotal = 0;
  let cumulativePortsProbed = 0;
  let lastProgressEmitMs = 0;
  let highestPercent = 6;

  const emitProgress = (payload: {
    percent: number;
    phase: "init" | "discovery" | "ports" | "banners" | "complete";
    message: string;
    currentHost?: string;
    hostIndex?: number;
    discoveredPort?: { host: string; port: number; service: string };
    force?: boolean;
  }) => {
    const now = Date.now();
    const clampedPct = Math.max(highestPercent, Math.min(99, Math.round(payload.percent)));
    if (!payload.force && !payload.discoveredPort && now - lastProgressEmitMs < 110 && clampedPct === highestPercent) {
      return;
    }
    highestPercent = clampedPct;
    lastProgressEmitMs = now;
    cfg.safeWrite({
      type: "progress",
      percent: clampedPct,
      phase: payload.phase,
      currentHost: payload.currentHost,
      hostIndex: payload.hostIndex,
      hostsTotal: cfg.hostList.length,
      portsProbed: cumulativePortsProbed,
      portsTotal: totalPlannedPorts,
      openFound: openPortsTotal,
      filteredFound: filteredPortsTotal,
      closedFound: closedPortsTotal,
      discoveredPort: payload.discoveredPort,
      message: payload.message,
    });
  };

  for (let hIdx = 0; hIdx < cfg.hostList.length; hIdx++) {
    if (cfg.isAborted()) break;
    const rawHost = cfg.hostList[hIdx];
    const hostDeadline = Date.now() + hostTimeoutMs;
    const basePct = 8 + (hIdx / cfg.hostList.length) * 88;
    const hostSlicePct = 88 / cfg.hostList.length;

    emitProgress({
      percent: basePct,
      phase: "discovery",
      currentHost: rawHost,
      hostIndex: hIdx + 1,
      message: `Resolving DNS & checking host liveness (${hIdx + 1}/${cfg.hostList.length}): ${rawHost}...`,
      force: true,
    });

    // 1. Resolve hostname <-> IP accurately
    let resolvedIp = rawHost;
    let displayHeader = rawHost;
    let displayHostname = rawHost;

    if (isValidIp(rawHost)) {
      if (!cfg.noDnsResolution) {
        try {
          const ptrs = await Promise.race([
            dns.reverse(rawHost),
            new Promise<string[]>((_, rej) => setTimeout(() => rej(new Error("ptr-timeout")), 900)),
          ]);
          if (ptrs && ptrs.length > 0) {
            displayHostname = ptrs[0];
            displayHeader = `${ptrs[0]} (${rawHost})`;
          }
        } catch {
          // No PTR record
        }
      }
    } else {
      try {
        const looked = await dns.lookup(rawHost, { family: 4 });
        resolvedIp = looked.address;
        if (isBlockedMetadataTarget(resolvedIp)) {
          output += `\nSkipped ${rawHost} (${resolvedIp}): resolves to restricted metadata address.\n`;
          hostsDown += 1;
          cumulativePortsProbed += portsToScan.length;
          continue;
        }
        displayHeader = `${rawHost} (${resolvedIp})`;
      } catch {
        output += `\nFailed to resolve "${rawHost}".\n`;
        hostsDown += 1;
        cumulativePortsProbed += portsToScan.length;
        continue;
      }
    }

    // 2. Host discovery (honest up/down determination)
    let isUp = cfg.skipHostDiscovery;
    let rttSeconds: number | undefined;
    let discoveryReason = cfg.skipHostDiscovery ? "user-set" : "";

    if (!cfg.skipHostDiscovery) {
      const [icmpResult, tcpLiveness] = await Promise.all([
        ping.promise
          .probe(resolvedIp, { timeout: 1 })
          .then((r) => (r.alive ? { alive: true, rttMs: typeof r.time === "number" ? r.time : Number(r.time) || 1 } : null))
          .catch(() => null),
        Promise.all(
          [80, 443, 22, 53].map((p) =>
            probeTcpPortOnce(resolvedIp, p, Math.min(timing.timeoutMs, 1100))
          )
        ),
      ]);

      if (icmpResult?.alive) {
        isUp = true;
        rttSeconds = icmpResult.rttMs / 1000;
        discoveryReason = "echo-reply";
      } else {
        const responsive = tcpLiveness.find((r) => r.state === "open" || r.state === "closed");
        if (responsive) {
          isUp = true;
          rttSeconds = (responsive.latencyMs ?? 1) / 1000;
          discoveryReason = responsive.state === "open" ? "syn-ack" : "conn-refused";
        }
      }
    }

    output += `\nNmap scan report for ${displayHeader}\n`;

    if (!isUp) {
      hostsDown += 1;
      cumulativePortsProbed += portsToScan.length;
      output += `Host seems down. If it is really up, but blocking our ping probes, try -Pn\n`;
      emitProgress({
        percent: basePct + hostSlicePct,
        phase: "discovery",
        currentHost: rawHost,
        hostIndex: hIdx + 1,
        message: `${rawHost} did not respond to host discovery probes`,
        force: true,
      });
      continue;
    }

    hostsUp += 1;
    if (rttSeconds !== undefined) {
      output += `Host is up (${rttSeconds.toFixed(4)}s latency${cfg.showReason && discoveryReason ? `, ${discoveryReason}` : ""}).\n`;
    } else {
      output += `Host is up${cfg.showReason && discoveryReason ? ` (${discoveryReason})` : ""}.\n`;
    }

    if (isPingOnly) {
      emitProgress({
        percent: basePct + hostSlicePct,
        phase: "discovery",
        currentHost: rawHost,
        hostIndex: hIdx + 1,
        message: `Host ${rawHost} is up (${rttSeconds !== undefined ? `${(rttSeconds * 1000).toFixed(1)}ms` : "online"})`,
        force: true,
      });
      continue;
    }

    emitProgress({
      percent: basePct + hostSlicePct * 0.1,
      phase: "ports",
      currentHost: rawHost,
      hostIndex: hIdx + 1,
      message: `Host ${rawHost} is up — probing ${portsToScan.length} TCP ports...`,
      force: true,
    });

    // 3. Port scanning with per-port live progress updates, concurrency, optional max-rate pacing, and host timeout
    const rawResults: Array<{ port: number; state: "open" | "closed" | "filtered"; reason: string; latencyMs?: number }> = [];
    const batchSize = cfg.maxRate
      ? Math.max(1, Math.min(timing.concurrency, Math.ceil(cfg.maxRate / 5)))
      : Math.min(timing.concurrency, Math.max(6, Math.ceil(portsToScan.length / 4)));
    const minBatchDelayMs = cfg.maxRate ? Math.floor((batchSize / cfg.maxRate) * 1000) : 0;
    let hostPortsCompleted = 0;

    for (let i = 0; i < portsToScan.length; i += batchSize) {
      if (cfg.isAborted() || Date.now() >= hostDeadline) {
        if (Date.now() >= hostDeadline) {
          notes.push(`Host ${rawHost} reached host timeout (${cfg.hostTimeoutSec ?? 45}s) after ${rawResults.length}/${portsToScan.length} ports.`);
        }
        break;
      }

      const batchStart = Date.now();
      const batch = portsToScan.slice(i, i + batchSize);
      const batchRes = await Promise.all(
        batch.map(async (port) => {
          const r = await probeTcpPortWithRetries(resolvedIp, port, timing.timeoutMs, effectiveRetries);
          hostPortsCompleted += 1;
          cumulativePortsProbed += 1;

          if (r.state === "open") openPortsTotal += 1;
          else if (r.state === "filtered") filteredPortsTotal += 1;
          else closedPortsTotal += 1;

          const portProgress = basePct + hostSlicePct * (0.1 + (hostPortsCompleted / Math.max(1, portsToScan.length)) * 0.68);
          const svcName = SERVICE_MAP[port] || "unknown";

          emitProgress({
            percent: portProgress,
            phase: "ports",
            currentHost: rawHost,
            hostIndex: hIdx + 1,
            discoveredPort: r.state === "open" ? { host: rawHost, port, service: svcName } : undefined,
            message:
              r.state === "open"
                ? `Open port found on ${rawHost}: ${port}/tcp (${svcName}) — ${hostPortsCompleted}/${portsToScan.length} ports`
                : `Scanning ${rawHost}: ${hostPortsCompleted}/${portsToScan.length} ports probed...`,
          });

          return { port, ...r };
        })
      );
      rawResults.push(...batchRes);

      if (minBatchDelayMs > 0) {
        const elapsedBatch = Date.now() - batchStart;
        if (elapsedBatch < minBatchDelayMs) {
          await new Promise((r) => setTimeout(r, minBatchDelayMs - elapsedBatch));
        }
      }
    }

    // 4. Enrich open ports with real service/TLS/HTTP/SSH banner probes
    const openEntries = rawResults.filter((r) => r.state === "open");
    const closedEntries = rawResults.filter((r) => r.state === "closed");
    const filteredEntries = rawResults.filter((r) => r.state === "filtered");

    if (openEntries.length > 0 && detectVersion && !cfg.isAborted()) {
      emitProgress({
        percent: basePct + hostSlicePct * 0.82,
        phase: "banners",
        currentHost: rawHost,
        hostIndex: hIdx + 1,
        message: `Probing banners, versions & TLS certs on ${openEntries.length} open port${openEntries.length > 1 ? "s" : ""} for ${rawHost}...`,
        force: true,
      });
    }

    const enrichedByPort = new Map<number, PortProbeResult>();
    const osHints = new Set<string>();
    let bannersCompleted = 0;

    await Promise.all(
      openEntries.map(async (entry) => {
        const enriched = await enrichOpenPort(resolvedIp, displayHostname, entry.port, {
          detectVersion,
          versionIntensity: cfg.versionIntensity,
          scripts: cfg.nseScripts,
        });
        if (enriched.osHint) osHints.add(enriched.osHint);
        enrichedByPort.set(entry.port, {
          port: entry.port,
          protocol: "tcp",
          state: "open",
          reason: entry.reason,
          latencyMs: entry.latencyMs,
          service: enriched.service,
          version: enriched.version,
          scripts: enriched.scripts,
          osHint: enriched.osHint,
        });
        bannersCompleted += 1;
        if (detectVersion && openEntries.length > 0) {
          emitProgress({
            percent: basePct + hostSlicePct * (0.82 + (bannersCompleted / openEntries.length) * 0.16),
            phase: "banners",
            currentHost: rawHost,
            hostIndex: hIdx + 1,
            message: `Fingerprinted ${entry.port}/tcp (${enriched.service}) on ${rawHost} (${bannersCompleted}/${openEntries.length})`,
          });
        }
      })
    );

    // Decide which ports to print in the Nmap table (authentic Nmap semantics)
    const portsToDisplay: PortProbeResult[] = [];
    for (const r of rawResults) {
      if (r.state === "open") {
        const enriched = enrichedByPort.get(r.port);
        if (enriched) portsToDisplay.push(enriched);
      } else if (!cfg.openOnly && explicitSmallList) {
        portsToDisplay.push({
          port: r.port,
          protocol: "tcp",
          state: r.state,
          reason: r.reason,
          service: SERVICE_MAP[r.port] || "unknown",
          scripts: [],
        });
      }
    }

    // Authentic "Not shown:" summary line for hidden closed/filtered ports
    const hiddenClosed = !cfg.openOnly && explicitSmallList ? 0 : closedEntries.length;
    const hiddenFiltered = !cfg.openOnly && explicitSmallList ? 0 : filteredEntries.length;
    const notShownParts: string[] = [];
    if (hiddenClosed > 0) notShownParts.push(`${hiddenClosed} closed tcp port${hiddenClosed > 1 ? "s" : ""} (conn-refused)`);
    if (hiddenFiltered > 0) notShownParts.push(`${hiddenFiltered} filtered tcp port${hiddenFiltered > 1 ? "s" : ""} (no-response)`);

    if (portsToDisplay.length === 0) {
      if (notShownParts.length > 0) {
        output += `All ${rawResults.length} scanned ports on ${displayHeader} are in ignored states.\n`;
        output += `Not shown: ${notShownParts.join(", ")}\n`;
      } else {
        output += `No open ports detected.\n`;
      }
    } else {
      if (notShownParts.length > 0) {
        output += `Not shown: ${notShownParts.join(", ")}\n`;
      }

      if (cfg.showReason) {
        output += `PORT      STATE    SERVICE          REASON        VERSION\n`;
      } else {
        output += `PORT      STATE    SERVICE          VERSION\n`;
      }

      for (const p of portsToDisplay) {
        const portCol = `${p.port}/${p.protocol}`.padEnd(10, " ");
        const stateCol = p.state.padEnd(9, " ");
        const serviceCol = p.service.padEnd(17, " ");
        if (cfg.showReason) {
          const reasonCol = p.reason.padEnd(14, " ");
          output += `${portCol}${stateCol}${serviceCol}${reasonCol}${p.version || ""}\n`;
        } else {
          output += `${portCol}${stateCol}${serviceCol}${p.version || ""}\n`;
        }

        for (const sc of p.scripts) {
          if (sc.output.length === 1) {
            output += `|_${sc.name}: ${sc.output[0]}\n`;
          } else if (sc.output.length > 1) {
            output += `| ${sc.name}:\n`;
            sc.output.forEach((line, idx) => {
              output += `${idx === sc.output.length - 1 ? "|_" : "| "}  ${line}\n`;
            });
          }
        }
      }
    }

    if (osHints.size > 0) {
      const firstHint = Array.from(osHints)[0];
      const lowerHint = firstHint.toLowerCase();
      const osCpe = lowerHint.includes("ubuntu")
        ? "cpe:/o:canonical:ubuntu_linux"
        : lowerHint.includes("debian")
        ? "cpe:/o:debian:debian_linux"
        : lowerHint.includes("rhel") || lowerHint.includes("centos")
        ? "cpe:/o:redhat:enterprise_linux"
        : lowerHint.includes("alpine")
        ? "cpe:/o:alpinelinux:alpine_linux"
        : lowerHint.includes("freebsd")
        ? "cpe:/o:freebsd:freebsd"
        : lowerHint.includes("openbsd")
        ? "cpe:/o:openbsd:openbsd"
        : lowerHint.includes("windows")
        ? "cpe:/o:microsoft:windows_server"
        : lowerHint.includes("macos") || lowerHint.includes("darwin")
        ? "cpe:/o:apple:mac_os_x"
        : "cpe:/o:linux:linux_kernel";
      output += `OS details: ${firstHint}\n`;
      output += `OS CPE: ${osCpe}\n`;
      output += `Service Info: OS: ${firstHint}; CPE: ${osCpe}\n`;
    } else if (cfg.scanTypes.includes("os") || cfg.scanTypes.includes("intense")) {
      output += `OS details: Unavailable (no OS signature exposed in service banners; raw TCP/IP fingerprinting requires native nmap + root)\n`;
    }
  }

  const elapsedSeconds = Number(((Date.now() - startTime) / 1000).toFixed(2));
  output += `\nNmap done: ${cfg.hostList.length} IP address${cfg.hostList.length !== 1 ? "es" : ""} (${hostsUp} host${hostsUp !== 1 ? "s" : ""} up) scanned in ${elapsedSeconds} seconds\n`;

  const meta: NmapScanMeta = {
    engine: "node-tcp-probe",
    command: cfg.commandPreview,
    elapsedSeconds,
    hostsTotal: cfg.hostList.length,
    hostsUp,
    hostsDown,
    portsScannedPerHost: portsToScan.length,
    openPortsTotal,
    filteredPortsTotal,
    closedPortsTotal,
    notes,
  };

  cfg.safeWrite({
    type: "progress",
    percent: 100,
    phase: "complete",
    hostsTotal: cfg.hostList.length,
    hostIndex: cfg.hostList.length,
    portsProbed: cumulativePortsProbed,
    portsTotal: totalPlannedPorts,
    openFound: openPortsTotal,
    filteredFound: filteredPortsTotal,
    closedFound: closedPortsTotal,
    message: `Scan complete (${openPortsTotal} open port${openPortsTotal !== 1 ? "s" : ""} in ${elapsedSeconds}s)`,
  });
  cfg.safeWrite({ type: "result", target: cfg.target, output, meta });
  cfg.endResponse();
}
