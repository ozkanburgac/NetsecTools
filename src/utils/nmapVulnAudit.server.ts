import net from "net";
import tls from "tls";
import type { Request, Response } from "express";
import { isValidTarget, isValidIp } from "./validation.server.ts";
import { recordNmapVulnAuditReport } from "./attackSurfaceStore.server.ts";

export type VulnSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface VulnAuditTargetPort {
  host: string;
  ip?: string;
  port: number;
  protocol?: string;
  service?: string;
  version?: string;
}

export interface VulnFinding {
  id: string;
  host: string;
  ip?: string;
  port: number;
  protocol: string;
  service: string;
  severity: VulnSeverity;
  category: string;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  cve?: string;
  cwe?: string;
}

export interface AuditedPortSummary {
  host: string;
  ip?: string;
  port: number;
  protocol: string;
  service: string;
  version?: string;
  checksRun: number;
  findingsCount: number;
  highestSeverity: VulnSeverity | "none";
}

export interface NmapVulnAuditReport {
  scannedAt: string;
  elapsedSeconds: number;
  targetsAudited: number;
  portsAudited: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  auditedPorts: AuditedPortSummary[];
  findings: VulnFinding[];
  notes: string[];
}

const HTTP_PORTS = new Set([
  80, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8090, 8181, 8888, 9000, 9090, 9200,
]);
const TLS_HTTP_PORTS = new Set([443, 2083, 2087, 4443, 5986, 6443, 8443, 9443, 10000]);
const TLS_ONLY_PORTS = new Set([465, 636, 993, 995, 2376, 3269, 8883]);

const SEVERITY_RANK: Record<VulnSeverity | "none", number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  none: 0,
};

function isBlockedMetadataTarget(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return (
    lower === "169.254.169.254" ||
    lower.startsWith("169.254.") ||
    lower === "metadata.google.internal" ||
    lower === "metadata" ||
    lower === "fd00:ec2::254" ||
    lower === "100.100.100.200"
  );
}

function sanitizeText(input: string, maxLen = 220): string {
  return input
    .replace(/[\r\n]+/g, " ")
    .replace(/[^\x20-\x7E]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function grabPlainBanner(host: string, port: number, sendPayload?: string, timeoutMs = 1800): Promise<string> {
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
      if (collected.length >= 8192 || (!sendPayload && collected.includes("\n"))) {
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

interface ParsedHttpResponse {
  statusLine?: string;
  statusCode?: number;
  headers: Record<string, string>;
  setCookies: string[];
}

function parseHttpResponse(raw: string): ParsedHttpResponse {
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];
  if (!raw || !raw.startsWith("HTTP/")) return { headers, setCookies };

  const sepIdx = raw.indexOf("\r\n\r\n");
  const headBlock = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
  const lines = headBlock.split(/\r?\n/);
  const statusLine = sanitizeText(lines[0] || "", 100);
  const codeMatch = statusLine.match(/^HTTP\/[0-9.]+\s+(\d{3})/);
  const statusCode = codeMatch ? parseInt(codeMatch[1], 10) : undefined;

  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon > 0) {
      const k = lines[i].slice(0, colon).trim().toLowerCase();
      const v = sanitizeText(lines[i].slice(colon + 1), 220);
      if (!k || !v) continue;
      if (k === "set-cookie") {
        setCookies.push(v);
      } else if (!headers[k]) {
        headers[k] = v;
      }
    }
  }

  return { statusLine, statusCode, headers, setCookies };
}

interface TlsAuditProbe {
  connected: boolean;
  protocol?: string;
  cipher?: string;
  subjectCn?: string;
  issuerCn?: string;
  issuerOrg?: string;
  validTo?: string;
  daysUntilExpiry?: number;
  expired?: boolean;
  selfSigned?: boolean;
  sans?: string[];
  http?: ParsedHttpResponse;
  optionsAllow?: string;
}

function probeTlsPassive(
  connectHost: string,
  servername: string,
  port: number,
  sendHttp: boolean,
  timeoutMs = 2500
): Promise<TlsAuditProbe> {
  return new Promise((resolve) => {
    let settled = false;
    let rawHttp = "";
    const result: TlsAuditProbe = { connected: false };

    const socket = tls.connect({
      host: connectHost,
      port,
      servername: servername && !isValidIp(servername) ? servername : undefined,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    const finish = () => {
      if (settled) return;
      settled = true;
      if (rawHttp) {
        result.http = parseHttpResponse(rawHttp);
      }
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.on("secureConnect", () => {
      result.connected = true;
      try {
        result.protocol = socket.getProtocol() || undefined;
        const cipher = socket.getCipher();
        if (cipher?.name) result.cipher = cipher.name;
        const cert = socket.getPeerCertificate();
        if (cert && Object.keys(cert).length > 0) {
          result.subjectCn = cert.subject?.CN ? sanitizeText(String(cert.subject.CN), 120) : undefined;
          result.issuerCn = cert.issuer?.CN ? sanitizeText(String(cert.issuer.CN), 120) : undefined;
          result.issuerOrg = cert.issuer?.O ? sanitizeText(String(cert.issuer.O), 120) : undefined;
          result.validTo = cert.valid_to;
          if (cert.valid_to) {
            const expMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expMs)) {
              const diffDays = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
              result.daysUntilExpiry = diffDays;
              result.expired = diffDays < 0;
            }
          }
          if (
            result.subjectCn &&
            result.issuerCn &&
            result.subjectCn.toLowerCase() === result.issuerCn.toLowerCase() &&
            (!result.issuerOrg || result.issuerOrg === cert.subject?.O)
          ) {
            result.selfSigned = true;
          }
          if (typeof cert.subjectaltname === "string") {
            result.sans = cert.subjectaltname
              .split(",")
              .map((s) => sanitizeText(s.replace(/^\s*(DNS|IP Address):/i, ""), 100))
              .filter(Boolean);
          }
        }
      } catch {
        // Ignore cert inspection errors
      }

      if (sendHttp) {
        const reqHost = servername || connectHost;
        socket.write(
          `GET / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecAudit/1.0)\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n`
        );
      } else {
        finish();
      }
    });

    socket.on("data", (chunk: Buffer) => {
      rawHttp += chunk.toString("utf8");
      if (rawHttp.includes("\r\n\r\n") && rawHttp.length >= 2048) {
        finish();
      }
    });
    socket.on("timeout", finish);
    socket.on("error", finish);
    socket.on("end", finish);
  });
}

function probeTlsOptionsHeader(connectHost: string, servername: string, port: number, timeoutMs = 1600): Promise<string | undefined> {
  return new Promise((resolve) => {
    let settled = false;
    let raw = "";
    const socket = tls.connect({
      host: connectHost,
      port,
      servername: servername && !isValidIp(servername) ? servername : undefined,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    const finish = () => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      const parsed = parseHttpResponse(raw);
      resolve(parsed.headers["allow"] || parsed.headers["public"]);
    };

    socket.setTimeout(timeoutMs);
    socket.on("secureConnect", () => {
      const reqHost = servername || connectHost;
      socket.write(
        `OPTIONS / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecAudit/1.0)\r\nConnection: close\r\n\r\n`
      );
    });
    socket.on("data", (chunk: Buffer) => {
      raw += chunk.toString("utf8");
      if (raw.includes("\r\n\r\n")) finish();
    });
    socket.on("timeout", finish);
    socket.on("error", finish);
    socket.on("end", finish);
  });
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function parseVersionTuple(v: string): [number, number, number] | null {
  const m = v.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return null;
  return [parseInt(m[1], 10), parseInt(m[2], 10), m[3] ? parseInt(m[3], 10) : 0];
}

function matchesHostnameCert(hostname: string, subjectCn?: string, sans?: string[]): boolean {
  if (!hostname || isValidIp(hostname)) return true;
  const target = hostname.toLowerCase();
  const candidates = [...(sans || []), ...(subjectCn ? [subjectCn] : [])].map((c) => c.toLowerCase());
  if (candidates.length === 0) return true;

  for (const pattern of candidates) {
    if (pattern === target) return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1); // .example.com
      if (target.endsWith(suffix) && target.slice(0, target.length - suffix.length).indexOf(".") === -1) {
        return true;
      }
    }
  }
  return false;
}

function checkBannerVersionAdvisories(
  bannerText: string,
  baseInfo: { host: string; ip?: string; port: number; protocol: string; service: string },
  addFinding: (f: Omit<VulnFinding, "id" | "host" | "ip" | "port" | "protocol" | "service">) => void
) {
  if (!bannerText) return;

  // OpenSSH version check (passive advisory)
  const sshMatch = bannerText.match(/OpenSSH[_\s-]+(\d+\.\d+)(?:p(\d+))?/i);
  if (sshMatch) {
    const majorMinor = parseFloat(sshMatch[1]);
    const patch = sshMatch[2] ? parseInt(sshMatch[2], 10) : 0;
    if (majorMinor < 8.5) {
      addFinding({
        severity: "high",
        category: "Known CVE Advisory",
        title: `Outdated OpenSSH Banner Detected (${sshMatch[0]})`,
        description:
          "The advertised OpenSSH version is older than 8.5 and may be affected by multiple historical authentication and memory safety vulnerabilities if vendor backports are not applied.",
        evidence: `Banner: ${bannerText}`,
        remediation: "Upgrade OpenSSH to the latest supported release and verify vendor security backports.",
        cve: "CVE-2023-38408",
        cwe: "CWE-1104",
      });
    } else if (majorMinor >= 8.5 && (majorMinor < 9.8 || (majorMinor === 9.8 && patch < 1))) {
      addFinding({
        severity: "medium",
        category: "Known CVE Advisory",
        title: `OpenSSH Version in regreSSHion Advisory Range (${sshMatch[0]})`,
        description:
          "OpenSSH versions 8.5p1 through 9.7p1 on glibc-based Linux systems are in the advisory range for CVE-2024-6387 unless patched by the OS distribution.",
        evidence: `Banner: ${bannerText}`,
        remediation:
          "Confirm your OS vendor has applied the CVE-2024-6387 patch or upgrade to OpenSSH 9.8p1 or later. Restrict SSH access via firewall/VPN.",
        cve: "CVE-2024-6387",
        cwe: "CWE-362",
      });
    }
  }

  // Apache HTTP Server passive version advisory
  const apacheMatch = bannerText.match(/Apache\/(\d+\.\d+\.\d+)/i);
  if (apacheMatch) {
    const ver = parseVersionTuple(apacheMatch[1]);
    if (ver) {
      if (apacheMatch[1] === "2.4.49" || apacheMatch[1] === "2.4.50") {
        addFinding({
          severity: "critical",
          category: "Known CVE Advisory",
          title: `Apache HTTP Server ${apacheMatch[1]} Critical Path Traversal Advisory`,
          description:
            "Apache HTTP Server 2.4.49 and 2.4.50 are associated with critical path traversal vulnerabilities (CVE-2021-41773 / CVE-2021-42013).",
          evidence: `Server Header/Banner: ${bannerText}`,
          remediation: "Immediately upgrade Apache HTTP Server to 2.4.58+ and disable ServerTokens version disclosure.",
          cve: "CVE-2021-41773",
          cwe: "CWE-22",
        });
      } else if (compareSemver(ver, [2, 4, 58]) < 0) {
        addFinding({
          severity: "medium",
          category: "Known CVE Advisory",
          title: `Outdated Apache HTTP Server Banner (${apacheMatch[0]})`,
          description:
            "The server advertises an older Apache HTTP Server 2.4.x release. Verify whether distribution security backports are applied.",
          evidence: `Server Header/Banner: ${bannerText}`,
          remediation: "Update Apache HTTP Server to the latest stable 2.4.x release and set 'ServerTokens Prod'.",
          cve: "CVE-2023-43622",
          cwe: "CWE-1104",
        });
      }
    }
  }

  // nginx passive version advisory
  const nginxMatch = bannerText.match(/nginx\/(\d+\.\d+\.\d+)/i);
  if (nginxMatch) {
    const ver = parseVersionTuple(nginxMatch[1]);
    if (ver && compareSemver(ver, [1, 24, 0]) < 0) {
      addFinding({
        severity: "medium",
        category: "Known CVE Advisory",
        title: `Older nginx Version Advertised (${nginxMatch[0]})`,
        description:
          "The advertised nginx version is older than 1.24.0 and may lack recent HTTP/2 and memory-safety fixes unless vendor patches are backported.",
        evidence: `Server Header/Banner: ${bannerText}`,
        remediation: "Upgrade nginx to a current supported branch (1.24+/1.26+) and set 'server_tokens off;'.",
        cve: "CVE-2023-44487",
        cwe: "CWE-1104",
      });
    }
  }

  // PHP version disclosure advisory
  const phpMatch = bannerText.match(/PHP\/(\d+\.\d+(?:\.\d+)?)/i);
  if (phpMatch) {
    const ver = parseVersionTuple(phpMatch[1]);
    if (ver && compareSemver(ver, [8, 1, 0]) < 0) {
      addFinding({
        severity: "high",
        category: "Known CVE Advisory",
        title: `End-of-Life PHP Version Exposed (${phpMatch[0]})`,
        description:
          "The endpoint advertises an end-of-life PHP runtime (< 8.1) that no longer receives upstream security updates.",
        evidence: `Header/Banner: ${bannerText}`,
        remediation: "Upgrade to a supported PHP 8.2+ or 8.3+ runtime and disable 'expose_php = Off' in php.ini.",
        cwe: "CWE-1104",
      });
    }
  }

  // OpenSSL legacy version in banner
  const opensslMatch = bannerText.match(/OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i);
  if (opensslMatch) {
    const ver = parseVersionTuple(opensslMatch[1]);
    if (ver && compareSemver(ver, [1, 1, 1]) < 0) {
      addFinding({
        severity: "high",
        category: "Known CVE Advisory",
        title: `End-of-Life OpenSSL Banner Detected (${opensslMatch[0]})`,
        description:
          "OpenSSL versions prior to 1.1.1 are end-of-life and vulnerable to multiple cryptographic and memory-safety defects.",
        evidence: `Banner: ${bannerText}`,
        remediation: "Upgrade OpenSSL to 3.0 LTS or 3.2+ and suppress library version tokens from HTTP Server headers.",
        cwe: "CWE-1104",
      });
    }
  }

  void baseInfo;
}

function auditHttpHeaders(
  http: ParsedHttpResponse,
  isHttps: boolean,
  optionsAllow: string | undefined,
  addFinding: (f: Omit<VulnFinding, "id" | "host" | "ip" | "port" | "protocol" | "service">) => void
) {
  const h = http.headers;

  if (!isHttps) {
    const isRedirectToHttps =
      http.statusCode &&
      http.statusCode >= 300 &&
      http.statusCode < 400 &&
      (h["location"] || "").toLowerCase().startsWith("https://");

    if (!isRedirectToHttps) {
      addFinding({
        severity: "medium",
        category: "Cleartext Protocol",
        title: "Unencrypted HTTP Endpoint Without HTTPS Redirect",
        description:
          "The HTTP service responded without redirecting clients to HTTPS, exposing traffic and session cookies to network eavesdropping or interception.",
        evidence: `Status: ${http.statusLine || "HTTP response"}${h["location"] ? ` · Location: ${h["location"]}` : ""}`,
        remediation: "Configure a permanent 301/308 redirect from HTTP to HTTPS and enable HSTS on the TLS endpoint.",
        cwe: "CWE-319",
      });
    }
  } else {
    // HSTS check on HTTPS
    const hsts = h["strict-transport-security"];
    if (!hsts) {
      addFinding({
        severity: "medium",
        category: "HTTP Security Headers",
        title: "Missing Strict-Transport-Security (HSTS) Header",
        description:
          "The HTTPS service does not advertise an HSTS policy, leaving returning visitors susceptible to SSL-stripping downgrade attacks.",
        evidence: `HTTPS Status: ${http.statusLine || "200"} · Strict-Transport-Security header not present`,
        remediation:
          "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
        cwe: "CWE-523",
      });
    } else {
      const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
      const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
      if (maxAge < 15768000) {
        addFinding({
          severity: "low",
          category: "HTTP Security Headers",
          title: "Short HSTS max-age Policy",
          description: `HSTS max-age is set to ${maxAge} seconds (below the recommended 6-month / 15,768,000s minimum).`,
          evidence: `Strict-Transport-Security: ${hsts}`,
          remediation: "Increase HSTS max-age to at least 31536000 (1 year).",
          cwe: "CWE-523",
        });
      }
    }
  }

  // Only audit security headers on non-redirect responses (3xx redirects typically omit page headers)
  const isRedirect = Boolean(http.statusCode && http.statusCode >= 300 && http.statusCode < 400);
  if (!isRedirect) {
    if (!h["content-security-policy"]) {
      addFinding({
        severity: "low",
        category: "HTTP Security Headers",
        title: "Missing Content-Security-Policy (CSP) Header",
        description:
          "No Content-Security-Policy header was returned, reducing defense-in-depth against cross-site scripting (XSS) and unauthorized resource loading.",
        evidence: `Response Status: ${http.statusLine || "HTTP"} · Content-Security-Policy missing`,
        remediation: "Define a strict Content-Security-Policy header restricting script, style, and frame sources.",
        cwe: "CWE-693",
      });
    }

    const cspHasFrameAncestors = (h["content-security-policy"] || "").toLowerCase().includes("frame-ancestors");
    if (!h["x-frame-options"] && !cspHasFrameAncestors) {
      addFinding({
        severity: "low",
        category: "HTTP Security Headers",
        title: "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        description:
          "Neither X-Frame-Options nor CSP frame-ancestors is set, which may allow the page to be embedded inside malicious frames.",
        evidence: `Response Status: ${http.statusLine || "HTTP"} · X-Frame-Options missing`,
        remediation: "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and CSP 'frame-ancestors 'none''.",
        cwe: "CWE-1021",
      });
    }

    if ((h["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
      addFinding({
        severity: "low",
        category: "HTTP Security Headers",
        title: "Missing X-Content-Type-Options: nosniff",
        description:
          "Without 'X-Content-Type-Options: nosniff', browsers may MIME-sniff responses away from the declared Content-Type.",
        evidence: `X-Content-Type-Options: ${h["x-content-type-options"] || "Missing"}`,
        remediation: "Add the 'X-Content-Type-Options: nosniff' response header.",
        cwe: "CWE-693",
      });
    }
  }

  // Technology / version disclosure headers
  if (h["x-powered-by"]) {
    addFinding({
      severity: "low",
      category: "Information Disclosure",
      title: "X-Powered-By Technology Header Exposed",
      description:
        "The response advertises backend runtime/framework details via X-Powered-By, aiding targeted fingerprinting.",
      evidence: `X-Powered-By: ${h["x-powered-by"]}`,
      remediation: "Remove the X-Powered-By header in your application framework or reverse proxy.",
      cwe: "CWE-200",
    });
  } else if (h["server"] && /\d+\.\d+/.test(h["server"])) {
    addFinding({
      severity: "info",
      category: "Information Disclosure",
      title: "Explicit Web Server Version Disclosed",
      description:
        "The HTTP Server header exposes a specific software version number.",
      evidence: `Server: ${h["server"]}`,
      remediation: "Suppress version numbers in the Server header (e.g. 'ServerTokens Prod' or 'server_tokens off').",
      cwe: "CWE-200",
    });
  }

  // Wildcard CORS
  if (h["access-control-allow-origin"] === "*") {
    addFinding({
      severity: "low",
      category: "HTTP Security Headers",
      title: "Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
      description:
        "The endpoint allows cross-origin reads from any website. Verify that no sensitive or user-specific data is served on this origin.",
      evidence: `Access-Control-Allow-Origin: ${h["access-control-allow-origin"]}`,
      remediation: "Restrict Access-Control-Allow-Origin to explicit trusted origins if serving non-public APIs.",
      cwe: "CWE-942",
    });
  }

  // Insecure cookies
  for (const cookie of http.setCookies.slice(0, 3)) {
    const lower = cookie.toLowerCase();
    const cookieName = cookie.split("=")[0]?.trim() || "cookie";
    const missingFlags: string[] = [];
    if (isHttps && !lower.includes("secure")) missingFlags.push("Secure");
    if (!lower.includes("httponly")) missingFlags.push("HttpOnly");
    if (!lower.includes("samesite")) missingFlags.push("SameSite");
    if (missingFlags.length > 0) {
      addFinding({
        severity: isHttps && missingFlags.includes("Secure") ? "medium" : "low",
        category: "Session & Cookie Security",
        title: `Cookie "${cookieName}" Missing Security Attributes (${missingFlags.join(", ")})`,
        description:
          "Observed Set-Cookie header omits recommended security attributes that help protect session tokens from theft or CSRF.",
        evidence: `Set-Cookie: ${cookie.slice(0, 120)}`,
        remediation: `Set ${missingFlags.join(", ")} attributes on sensitive cookies.`,
        cwe: "CWE-614",
      });
    }
  }

  // Dangerous HTTP methods advertised via OPTIONS
  if (optionsAllow) {
    const methods = optionsAllow
      .toUpperCase()
      .split(",")
      .map((m) => m.trim());
    const risky = methods.filter((m) => ["TRACE", "TRACK", "PUT", "DELETE"].includes(m));
    if (risky.length > 0) {
      addFinding({
        severity: risky.includes("TRACE") ? "medium" : "low",
        category: "HTTP Configuration",
        title: `Potentially Risky HTTP Methods Advertised (${risky.join(", ")})`,
        description:
          "The OPTIONS response advertises HTTP methods that are often unnecessary on public endpoints and can broaden the attack surface.",
        evidence: `Allow: ${optionsAllow}`,
        remediation: "Disable TRACE/TRACK and restrict PUT/DELETE methods to authenticated API routes.",
        cwe: "CWE-749",
      });
    }
  }
}

async function auditSingleOpenPort(
  item: VulnAuditTargetPort
): Promise<{ summary: AuditedPortSummary; findings: VulnFinding[] }> {
  const findings: VulnFinding[] = [];
  const connectHost = item.ip && isValidIp(item.ip) ? item.ip : item.host;
  const displayHost = item.host;
  const protocol = (item.protocol || "tcp").toLowerCase();
  const service = (item.service || "unknown").trim();
  let observedVersion = item.version;
  let checksRun = 0;

  const addFinding = (f: Omit<VulnFinding, "id" | "host" | "ip" | "port" | "protocol" | "service">) => {
    findings.push({
      id: `vf-${displayHost}-${item.port}-${findings.length + 1}-${Date.now().toString(36)}`,
      host: displayHost,
      ip: item.ip,
      port: item.port,
      protocol,
      service,
      ...f,
    });
  };

  // 1. High-risk / Cleartext / Exposed Admin & DB service posture checks
  checksRun += 1;
  if (item.port === 23 || service.toLowerCase() === "telnet") {
    addFinding({
      severity: "high",
      category: "Cleartext Protocol",
      title: "Cleartext Telnet Service Exposed (Port 23)",
      description:
        "Telnet transmits authentication credentials and interactive sessions in plaintext over the network.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Disable Telnet and migrate remote administration to SSH with key-based authentication.",
      cwe: "CWE-319",
    });
  } else if (item.port === 21 || service.toLowerCase() === "ftp") {
    addFinding({
      severity: "medium",
      category: "Cleartext Protocol",
      title: "Unencrypted FTP Service Exposed (Port 21)",
      description:
        "Standard FTP transmits credentials and file contents in plaintext unless explicitly upgraded via FTPS.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Replace FTP with SFTP (SSH File Transfer Protocol) or enforce explicit TLS (FTPS).",
      cwe: "CWE-319",
    });
  } else if (item.port === 2375) {
    addFinding({
      severity: "critical",
      category: "Service Exposure",
      title: "Unencrypted Docker Daemon API Port Exposed (2375)",
      description:
        "TCP port 2375 is the unauthenticated Docker Engine API port. If accessible without TLS client certificates, it grants full host container control.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Bind Docker daemon to unix:///var/run/docker.sock or enforce mutual TLS on port 2376 with strict firewall rules.",
      cwe: "CWE-306",
    });
  } else if ([445, 139, 135].includes(item.port)) {
    addFinding({
      severity: "high",
      category: "Service Exposure",
      title: `SMB / NetBIOS / RPC Port Exposed (${item.port}/${protocol})`,
      description:
        "Windows file-sharing and RPC services should never be directly exposed to untrusted networks due to historical wormable vulnerabilities and credential relay risks.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Block ports 135, 139, and 445 at perimeter firewalls and restrict SMBv3 to internal segmented VLANs.",
      cwe: "CWE-284",
    });
  } else if ([3389, 5900].includes(item.port)) {
    addFinding({
      severity: "high",
      category: "Service Exposure",
      title: `Remote Desktop Service Directly Exposed (${item.port}/${protocol})`,
      description:
        "Direct exposure of RDP or VNC interfaces invites automated credential stuffing and protocol-level exploitation.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Place RDP/VNC behind a VPN or Zero-Trust bastion with MFA and network-level authentication (NLA).",
      cwe: "CWE-284",
    });
  } else if ([3306, 5432, 1433, 1521, 27017, 9200, 11211].includes(item.port)) {
    addFinding({
      severity: item.port === 11211 || item.port === 9200 ? "high" : "medium",
      category: "Service Exposure",
      title: `Database / Data Store Port Reachable (${item.port}/${protocol} — ${service})`,
      description:
        "Direct network exposure of database or cache ports increases the risk of unauthorized data access, weak-password guessing, or amplification abuse.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Bind data stores to private interfaces/localhost and enforce firewall allowlists + TLS authentication.",
      cwe: "CWE-284",
    });
  } else if (item.port === 53) {
    addFinding({
      severity: "info",
      category: "Service Exposure",
      title: "DNS TCP Service Reachable (Port 53)",
      description:
        "TCP port 53 is open for DNS queries/responses. Verify that zone transfers (AXFR) are restricted to authorized secondary servers and open recursion is intentional.",
      evidence: `Open port ${item.port}/${protocol} (${service})`,
      remediation: "Restrict AXFR zone transfers via TSIG/IP allowlists and disable open recursion on authoritative-only DNS servers.",
      cwe: "CWE-200",
    });
  }

  // 2. TLS & HTTPS Passive Deep Audit
  const isTlsHttp = TLS_HTTP_PORTS.has(item.port) || service.toLowerCase().includes("https");
  const isTlsOnly = TLS_ONLY_PORTS.has(item.port) || (service.toLowerCase().startsWith("ssl/") && !isTlsHttp);

  if (isTlsHttp || isTlsOnly) {
    checksRun += 4;
    const tlsInfo = await probeTlsPassive(connectHost, displayHost, item.port, isTlsHttp);

    if (tlsInfo.connected) {
      if (tlsInfo.http?.headers["server"]) {
        observedVersion = `${tlsInfo.http.headers["server"]}${tlsInfo.protocol ? ` (${tlsInfo.protocol})` : ""}`;
      } else if (tlsInfo.protocol && !observedVersion) {
        observedVersion = tlsInfo.protocol;
      }

      // Expired or near-expiry certificate
      if (tlsInfo.expired) {
        addFinding({
          severity: "high",
          category: "TLS / Cryptography",
          title: "Expired TLS Certificate Detected",
          description: "The peer TLS certificate has passed its validity window, causing client trust failures.",
          evidence: `Subject: ${tlsInfo.subjectCn || "Unknown"} · Valid To: ${tlsInfo.validTo}`,
          remediation: "Renew and deploy a valid CA-signed TLS certificate immediately and automate renewal.",
          cwe: "CWE-295",
        });
      } else if (typeof tlsInfo.daysUntilExpiry === "number" && tlsInfo.daysUntilExpiry <= 30) {
        addFinding({
          severity: "medium",
          category: "TLS / Cryptography",
          title: `TLS Certificate Expiring Soon (${tlsInfo.daysUntilExpiry} days remaining)`,
          description: "The TLS certificate will expire within 30 days.",
          evidence: `Subject: ${tlsInfo.subjectCn || "Unknown"} · Valid To: ${tlsInfo.validTo}`,
          remediation: "Rotate the certificate ahead of expiry and enable automated ACME/PKI renewal.",
          cwe: "CWE-295",
        });
      }

      // Self-signed certificate
      if (tlsInfo.selfSigned) {
        addFinding({
          severity: "medium",
          category: "TLS / Cryptography",
          title: "Self-Signed TLS Certificate Detected",
          description: "The certificate issuer matches the subject, indicating a self-signed certificate not trusted by standard clients.",
          evidence: `Subject CN: ${tlsInfo.subjectCn} · Issuer CN: ${tlsInfo.issuerCn}`,
          remediation: "Replace with a certificate issued by a trusted public or enterprise PKI Certificate Authority.",
          cwe: "CWE-295",
        });
      }

      // Hostname mismatch (only when displayHost is a domain name)
      if (!isValidIp(displayHost) && !matchesHostnameCert(displayHost, tlsInfo.subjectCn, tlsInfo.sans)) {
        addFinding({
          severity: "medium",
          category: "TLS / Cryptography",
          title: "TLS Certificate Hostname Mismatch",
          description: `The target hostname "${displayHost}" does not match the certificate's CN or Subject Alternative Names.`,
          evidence: `Subject CN: ${tlsInfo.subjectCn || "None"} · SANs: ${(tlsInfo.sans || []).slice(0, 4).join(", ") || "None"}`,
          remediation: "Issue a certificate whose SAN list includes the exact target hostname.",
          cwe: "CWE-297",
        });
      }

      // Deprecated TLS protocol
      if (tlsInfo.protocol && /^TLSv1(\.0|\.1)?$/i.test(tlsInfo.protocol)) {
        addFinding({
          severity: "high",
          category: "TLS / Cryptography",
          title: `Deprecated TLS Protocol Negotiated (${tlsInfo.protocol})`,
          description: "TLS 1.0 and TLS 1.1 are deprecated by RFC 8996 and vulnerable to downgrade and padding oracle attacks.",
          evidence: `Negotiated Protocol: ${tlsInfo.protocol}${tlsInfo.cipher ? ` · Cipher: ${tlsInfo.cipher}` : ""}`,
          remediation: "Disable TLS 1.0/1.1 and enforce TLS 1.2 (AEAD ciphers) and TLS 1.3.",
          cwe: "CWE-327",
        });
      }

      // Weak cipher suite
      if (tlsInfo.cipher && /(RC4|3DES|DES-|EXPORT|NULL|MD5|ANON)/i.test(tlsInfo.cipher)) {
        addFinding({
          severity: "high",
          category: "TLS / Cryptography",
          title: `Weak TLS Cipher Suite Negotiated (${tlsInfo.cipher})`,
          description: "The server negotiated a cryptographically weak cipher suite.",
          evidence: `Protocol: ${tlsInfo.protocol || "TLS"} · Cipher: ${tlsInfo.cipher}`,
          remediation: "Configure modern AEAD cipher suites (TLS_AES_256_GCM_SHA384, ECDHE-ECDSA/RSA-AES-GCM, ChaCha20-Poly1305).",
          cwe: "CWE-327",
        });
      }

      if (isTlsHttp && tlsInfo.http) {
        checksRun += 4;
        const optionsAllow = await probeTlsOptionsHeader(connectHost, displayHost, item.port);
        auditHttpHeaders(tlsInfo.http, true, optionsAllow, addFinding);
        const bannerCombined = [tlsInfo.http.headers["server"], tlsInfo.http.headers["x-powered-by"], observedVersion]
          .filter(Boolean)
          .join(" ");
        checkBannerVersionAdvisories(bannerCombined, { host: displayHost, ip: item.ip, port: item.port, protocol, service }, addFinding);
      }
    }
  } else if (HTTP_PORTS.has(item.port) || service.toLowerCase().startsWith("http")) {
    // 3. Plain HTTP Passive Deep Audit
    checksRun += 5;
    const reqHost = displayHost || connectHost;
    const [rawGet, rawOpt] = await Promise.all([
      grabPlainBanner(
        connectHost,
        item.port,
        `GET / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecAudit/1.0)\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n`,
        2000
      ),
      grabPlainBanner(
        connectHost,
        item.port,
        `OPTIONS / HTTP/1.1\r\nHost: ${reqHost}\r\nUser-Agent: Mozilla/5.0 (compatible; NetSecAudit/1.0)\r\nConnection: close\r\n\r\n`,
        1500
      ),
    ]);
    const parsedGet = parseHttpResponse(rawGet);
    const parsedOpt = parseHttpResponse(rawOpt);
    if (parsedGet.headers["server"]) {
      observedVersion = parsedGet.headers["server"];
    }
    if (parsedGet.statusLine) {
      auditHttpHeaders(parsedGet, false, parsedOpt.headers["allow"] || parsedOpt.headers["public"], addFinding);
    }
    const bannerCombined = [parsedGet.headers["server"], parsedGet.headers["x-powered-by"], observedVersion]
      .filter(Boolean)
      .join(" ");
    checkBannerVersionAdvisories(bannerCombined, { host: displayHost, ip: item.ip, port: item.port, protocol, service }, addFinding);
  } else if (item.port === 6379) {
    // 4. Redis passive unauthenticated PING check
    checksRun += 2;
    const raw = await grabPlainBanner(connectHost, item.port, "PING\r\n", 1500);
    const clean = sanitizeText(raw, 120);
    if (clean.includes("+PONG")) {
      addFinding({
        severity: "critical",
        category: "Authentication Bypass / Missing Auth",
        title: "Unauthenticated Redis Instance Detected",
        description: "The Redis server replied with +PONG to an unauthenticated PING command, exposing in-memory data and configuration.",
        evidence: `Redis response: ${clean}`,
        remediation: "Enable Redis ACL/requirepass authentication, bind to 127.0.0.1 or a private VPC subnet, and enable TLS.",
        cwe: "CWE-306",
      });
    }
  } else {
    // 5. Passive Banner Version Advisory check on SSH/SMTP/FTP/MySQL/etc.
    checksRun += 2;
    let banner = observedVersion || "";
    if ([21, 22, 25, 110, 143, 587, 2222, 3306].includes(item.port)) {
      const raw = await grabPlainBanner(connectHost, item.port, undefined, 1500);
      const clean = sanitizeText(raw, 180);
      if (clean) {
        banner = `${banner} ${clean}`.trim();
        if (!observedVersion) observedVersion = clean;
      }
    }
    if (banner) {
      checkBannerVersionAdvisories(banner, { host: displayHost, ip: item.ip, port: item.port, protocol, service }, addFinding);
    }
  }

  let highestSeverity: VulnSeverity | "none" = "none";
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[highestSeverity]) {
      highestSeverity = f.severity;
    }
  }

  return {
    summary: {
      host: displayHost,
      ip: item.ip,
      port: item.port,
      protocol,
      service,
      version: observedVersion,
      checksRun,
      findingsCount: findings.length,
      highestSeverity,
    },
    findings,
  };
}

export async function handleNmapVulnAuditRequest(req: Request, res: Response) {
  let aborted = false;
  res.on("close", () => {
    if (!res.writableEnded) {
      aborted = true;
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
    const rawTargets = Array.isArray(req.body?.targets) ? req.body.targets : [];
    if (rawTargets.length === 0) {
      return res.status(400).json({ error: "At least one open host/port target is required for vulnerability auditing." });
    }

    const dedupMap = new Map<string, VulnAuditTargetPort>();
    const uniqueHosts = new Set<string>();

    for (const raw of rawTargets) {
      if (!raw || typeof raw !== "object") continue;
      const host = typeof raw.host === "string" ? raw.host.trim() : "";
      const ip = typeof raw.ip === "string" && isValidIp(raw.ip.trim()) ? raw.ip.trim() : undefined;
      const port = typeof raw.port === "number" ? raw.port : parseInt(String(raw.port), 10);
      const protocol = typeof raw.protocol === "string" ? raw.protocol.trim().toLowerCase() : "tcp";
      const service = typeof raw.service === "string" ? sanitizeText(raw.service, 60) : "unknown";
      const version = typeof raw.version === "string" ? sanitizeText(raw.version, 180) : undefined;

      if (!host || !isValidTarget(host)) {
        return res.status(400).json({ error: `Invalid target host "${host || "(empty)"}".` });
      }
      if (isBlockedMetadataTarget(host) || (ip && isBlockedMetadataTarget(ip))) {
        return res.status(400).json({
          error: `Target "${host}" is a restricted link-local metadata address and cannot be audited.`,
        });
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return res.status(400).json({ error: `Invalid port number "${raw.port}".` });
      }

      const key = `${(ip || host).toLowerCase()}:${port}/${protocol}`;
      if (!dedupMap.has(key)) {
        if (dedupMap.size >= 64) break;
        dedupMap.set(key, { host, ip, port, protocol, service, version });
        uniqueHosts.add((ip || host).toLowerCase());
      }
    }

    const targets = Array.from(dedupMap.values());
    if (targets.length === 0) {
      return res.status(400).json({ error: "No valid open ports provided for vulnerability detection." });
    }

    res.setHeader("Content-Type", "application/x-ndjson");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Accel-Buffering", "no");
    res.setHeader("Transfer-Encoding", "chunked");
    res.flushHeaders?.();

    const startMs = Date.now();
    safeWrite({
      type: "progress",
      percent: 5,
      completedPorts: 0,
      totalPorts: targets.length,
      findingsSoFar: 0,
      message: `Starting passive vulnerability audit on ${targets.length} open ${targets.length === 1 ? "port" : "ports"}...`,
    });

    const auditedPorts: AuditedPortSummary[] = [];
    const allFindings: VulnFinding[] = [];
    let completed = 0;

    // Audit sequentially in small batches (concurrency = 4) for polite network usage & crisp live progress
    const batchSize = 4;
    for (let i = 0; i < targets.length; i += batchSize) {
      if (aborted) break;
      const batch = targets.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        batch.map(async (item) => {
          if (aborted) return null;
          const resItem = await auditSingleOpenPort(item);
          completed += 1;
          const pct = Math.min(96, Math.round(5 + (completed / targets.length) * 90));
          safeWrite({
            type: "progress",
            percent: pct,
            completedPorts: completed,
            totalPorts: targets.length,
            currentTarget: `${item.host}:${item.port}`,
            findingsSoFar: allFindings.length + resItem.findings.length,
            message: `Audited ${item.host}:${item.port}/${item.protocol} (${item.service || "unknown"}) — ${resItem.findings.length} finding${resItem.findings.length === 1 ? "" : "s"}`,
          });
          return resItem;
        })
      );

      for (const r of batchResults) {
        if (!r) continue;
        auditedPorts.push(r.summary);
        allFindings.push(...r.findings);
      }
    }

    if (aborted) {
      if (!res.writableEnded) res.end();
      return;
    }

    // Sort findings by severity descending, then port ascending
    allFindings.sort((a, b) => {
      const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (rankDiff !== 0) return rankDiff;
      if (a.host !== b.host) return a.host.localeCompare(b.host);
      return a.port - b.port;
    });

    const summary = {
      critical: allFindings.filter((f) => f.severity === "critical").length,
      high: allFindings.filter((f) => f.severity === "high").length,
      medium: allFindings.filter((f) => f.severity === "medium").length,
      low: allFindings.filter((f) => f.severity === "low").length,
      info: allFindings.filter((f) => f.severity === "info").length,
      total: allFindings.length,
    };

    const report: NmapVulnAuditReport = {
      scannedAt: new Date().toISOString(),
      elapsedSeconds: Number(((Date.now() - startMs) / 1000).toFixed(2)),
      targetsAudited: uniqueHosts.size,
      portsAudited: auditedPorts.length,
      summary,
      auditedPorts,
      findings: allFindings,
      notes: [
        "Strictly passive, non-intrusive security posture checks (TLS handshake, HTTP security headers, cleartext exposure, and banner-based CVE advisories). No exploitation payloads were sent.",
        rawTargets.length > 64
          ? "Capped at the first 64 unique open host/port targets for timely execution."
          : "All discovered open ports in scope were audited.",
      ],
    };

    try {
      recordNmapVulnAuditReport(report);
    } catch (persistErr) {
      console.error("[Nmap Vuln Audit] Failed to persist findings to EASM store:", persistErr);
    }

    safeWrite({
      type: "progress",
      percent: 100,
      completedPorts: targets.length,
      totalPorts: targets.length,
      findingsSoFar: allFindings.length,
      message: `Vulnerability audit complete — ${summary.total} finding${summary.total === 1 ? "" : "s"} across ${auditedPorts.length} open port${auditedPorts.length === 1 ? "" : "s"}.`,
    });
    safeWrite({ type: "result", report });
    if (!res.writableEnded) res.end();
  } catch (err: any) {
    if (!res.headersSent) {
      return res.status(500).json({ error: err?.message || "Failed to execute vulnerability audit." });
    }
    safeWrite({ type: "error", error: err?.message || "Failed to execute vulnerability audit." });
    if (!res.writableEnded) res.end();
  }
}
