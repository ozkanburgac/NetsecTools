import axios from 'axios';
import {
  CRS_PARANOIA_LEVELS,
  SECURITY_HEADER_GUIDELINES,
  type SupportedHttpMethod,
} from '../data/owaspGuidelines.ts';

export interface TargetUrlValidation {
  ok: boolean;
  url?: URL;
  isLocalMock?: boolean;
  error?: string;
}

export interface HeaderAuditDetail {
  header: string;
  present: boolean;
  value: string;
  status: 'PASS' | 'WARN' | 'MISSING';
  weight: number;
  score: number;
  severity: 'High' | 'Medium' | 'Low';
  recommendedValue: string;
  owaspRef: string;
  note: string;
}

export interface HeaderAuditSummary {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  details: HeaderAuditDetail[];
  bannerLeaks: string[];
  corsIssue: string | null;
  cookieIssues: string[];
}

export interface CrsMatchedRule {
  ruleId: string;
  family: string;
  paranoiaLevel: 1 | 2 | 3 | 4;
  score: number;
  direction: 'inbound' | 'outbound';
  message: string;
  owaspCode: string;
}

export interface CrsEvaluationSummary {
  paranoiaLevel: 1 | 2 | 3 | 4;
  inboundThreshold: number;
  outboundThreshold: number;
  inboundScore: number;
  outboundScore: number;
  wouldBlock: boolean;
  matchedRules: CrsMatchedRule[];
}

export interface OwaspLiveAuditCheck {
  id: string;
  categoryCode:
    | 'A01:2021'
    | 'A02:2021'
    | 'A03:2021'
    | 'A04:2021'
    | 'A05:2021'
    | 'A06:2021'
    | 'A07:2021'
    | 'A08:2021'
    | 'A09:2021'
    | 'A10:2021';
  categoryTitle: string;
  testName: string;
  status: 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL_REVIEW';
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Pass' | 'Info';
  cvssScore: number;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  asvsRef: string;
}

const ALLOWED_METHODS: ReadonlySet<SupportedHttpMethod> = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
  'HEAD',
  'TRACE',
]);

export function sanitizeHttpMethod(raw: unknown): SupportedHttpMethod {
  const upper = String(raw || 'GET').trim().toUpperCase() as SupportedHttpMethod;
  return ALLOWED_METHODS.has(upper) ? upper : 'GET';
}

export function sanitizeParanoiaLevel(raw: unknown): 1 | 2 | 3 | 4 {
  const n = Math.round(Number(raw));
  if (n === 1 || n === 2 || n === 3 || n === 4) return n;
  return 2;
}

function isPrivateOrRestrictedIpv4(host: string): boolean {
  const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const [a, b, c, d] = match.slice(1).map((n) => Number(n));
  if ([a, b, c, d].some((octet) => octet < 0 || octet > 255)) return true;

  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function validateScanTargetUrl(rawTarget: string): TargetUrlValidation {
  if (!rawTarget || typeof rawTarget !== 'string' || rawTarget.trim().length === 0) {
    return { ok: false, error: 'A valid HTTP or HTTPS target URL is required.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawTarget.trim());
  } catch {
    return { ok: false, error: 'Malformed target URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only HTTP and HTTPS target URLs are permitted.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials in target URLs are not permitted.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');

  const isLocalLabHost =
    (host === 'localhost' || host === '127.0.0.1') &&
    port === '3000' &&
    parsed.pathname.startsWith('/api/mock/');

  if (isLocalLabHost) {
    return { ok: true, url: parsed, isLocalMock: true };
  }

  if (
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '::1' ||
    host === '::' ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80:') ||
    host.startsWith('::ffff:127.') ||
    host.startsWith('::ffff:10.') ||
    host.startsWith('::ffff:169.254.') ||
    host.startsWith('::ffff:192.168.') ||
    isPrivateOrRestrictedIpv4(host)
  ) {
    return {
      ok: false,
      error:
        'Target address is restricted (internal, loopback, or cloud metadata hosts are blocked). Use a public URL or the built-in /api/mock/* lab routes.',
    };
  }

  return { ok: true, url: parsed, isLocalMock: false };
}

function getHeaderCaseInsensitive(headers: Record<string, string>, name: string): string {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return '';
}

function computeGrade(score: number): HeaderAuditSummary['grade'] {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

export function auditSecurityHeaders(rawHeaders: Record<string, string>): HeaderAuditSummary {
  const details: HeaderAuditDetail[] = [];
  let totalScore = 0;

  for (const guide of SECURITY_HEADER_GUIDELINES) {
    const value = getHeaderCaseInsensitive(rawHeaders, guide.header);
    const present = value.trim().length > 0;
    let status: HeaderAuditDetail['status'] = 'MISSING';
    let earned = 0;
    let note = `Missing ${guide.header}. Recommended: ${guide.recommendedValue}`;

    if (present) {
      const lowerVal = value.toLowerCase();
      if (guide.header === 'Strict-Transport-Security') {
        const maxAgeMatch = lowerVal.match(/max-age=(\d+)/);
        const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
        if (maxAge >= 15768000) {
          status = 'PASS';
          earned = guide.weight;
          note = 'Strong HSTS max-age configured.';
        } else {
          status = 'WARN';
          earned = Math.round(guide.weight * 0.5);
          note = 'HSTS present but max-age is shorter than 6 months (15768000s).';
        }
      } else if (guide.header === 'Content-Security-Policy') {
        const hasUnsafe = lowerVal.includes("'unsafe-eval'") || lowerVal.includes("default-src *");
        if (hasUnsafe) {
          status = 'WARN';
          earned = Math.round(guide.weight * 0.5);
          note = "CSP is present but includes permissive directives ('unsafe-eval' or wildcard default-src).";
        } else {
          status = 'PASS';
          earned = guide.weight;
          note = 'CSP policy present without unsafe-eval or wildcard default-src.';
        }
      } else if (guide.header === 'X-Content-Type-Options') {
        if (lowerVal.includes('nosniff')) {
          status = 'PASS';
          earned = guide.weight;
          note = 'MIME sniffing disabled.';
        } else {
          status = 'WARN';
          earned = Math.round(guide.weight * 0.3);
          note = `Expected "nosniff", received "${value}".`;
        }
      } else if (guide.header === 'X-Frame-Options') {
        if (lowerVal.includes('deny') || lowerVal.includes('sameorigin')) {
          status = 'PASS';
          earned = guide.weight;
          note = `Framing restricted (${value}).`;
        } else {
          status = 'WARN';
          earned = Math.round(guide.weight * 0.4);
          note = `Weak X-Frame-Options directive: "${value}".`;
        }
      } else {
        status = 'PASS';
        earned = guide.weight;
        note = 'Header configured.';
      }
    }

    totalScore += earned;
    details.push({
      header: guide.header,
      present,
      value,
      status,
      weight: guide.weight,
      score: earned,
      severity: guide.severity,
      recommendedValue: guide.recommendedValue,
      owaspRef: guide.owaspRef,
      note,
    });
  }

  const bannerLeaks: string[] = [];
  for (const leakHeader of ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-Runtime']) {
    const val = getHeaderCaseInsensitive(rawHeaders, leakHeader);
    if (val && /\d|\b(php|express|nginx|apache|iis|tomcat|asp\.net)\b/i.test(val)) {
      bannerLeaks.push(`${leakHeader}: ${val}`);
    }
  }

  const acao = getHeaderCaseInsensitive(rawHeaders, 'Access-Control-Allow-Origin').trim();
  const acac = getHeaderCaseInsensitive(rawHeaders, 'Access-Control-Allow-Credentials').trim().toLowerCase();
  let corsIssue: string | null = null;
  if (acao === '*' && acac === 'true') {
    corsIssue = 'Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true';
  }

  const cookieIssues: string[] = [];
  const setCookie = getHeaderCaseInsensitive(rawHeaders, 'Set-Cookie');
  if (setCookie) {
    const lowerCookie = setCookie.toLowerCase();
    if (!lowerCookie.includes('httponly')) cookieIssues.push('Cookie missing HttpOnly attribute');
    if (!lowerCookie.includes('secure')) cookieIssues.push('Cookie missing Secure attribute');
    if (!lowerCookie.includes('samesite=')) cookieIssues.push('Cookie missing SameSite attribute');
  }

  let penalty = 0;
  if (corsIssue) penalty += 15;
  if (bannerLeaks.length > 0) penalty += Math.min(bannerLeaks.length * 4, 8);
  if (cookieIssues.length > 0) penalty += Math.min(cookieIssues.length * 3, 9);

  const finalScore = Math.max(0, Math.min(100, totalScore - penalty));
  return {
    score: finalScore,
    grade: computeGrade(finalScore),
    details,
    bannerLeaks,
    corsIssue,
    cookieIssues,
  };
}

interface CrsRuleDefinition {
  ruleId: string;
  family: string;
  paranoiaLevel: 1 | 2 | 3 | 4;
  score: number;
  owaspCode: string;
  message: string;
  regex: RegExp;
  target: 'payload' | 'ua' | 'method' | 'header' | 'response';
}

const CRS_V4_RULES: CrsRuleDefinition[] = [
  {
    ruleId: 'CRS-911100',
    family: '911 Method Enforcement',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A05:2021',
    message: 'HTTP method outside standard GET/HEAD/POST/OPTIONS allowlist',
    regex: /^(TRACE|PUT|PATCH|DELETE)$/i,
    target: 'method',
  },
  {
    ruleId: 'CRS-913100',
    family: '913 Scanner Detection',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A05:2021',
    message: 'Known automated security scanner User-Agent signature detected',
    regex: /(nikto|sqlmap|acunetix|nessus|nuclei|masscan|dirbuster|gobuster|wfuzz|havij)/i,
    target: 'ua',
  },
  {
    ruleId: 'CRS-920270',
    family: '920 Protocol Enforcement',
    paranoiaLevel: 2,
    score: 3,
    owaspCode: 'A03:2021',
    message: 'Encoded null byte or double-percent encoding anomaly (%25xx / %00)',
    regex: /(%25[0-9a-f]{2}|%00|\\u00[0-9a-f]{2})/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-920272',
    family: '920 Protocol Enforcement',
    paranoiaLevel: 4,
    score: 4,
    owaspCode: 'A03:2021',
    message: 'Restricted metacharacters outside strict PL4 character allowlist',
    regex: /[<>`$|;{}]/,
    target: 'payload',
  },
  {
    ruleId: 'CRS-920300',
    family: '920 Header Policy',
    paranoiaLevel: 2,
    score: 2,
    owaspCode: 'A01:2021',
    message: 'Internal loopback IP supplied in X-Forwarded-For proxy header',
    regex: /\b(127\.0\.0\.1|localhost|::1|169\.254\.169\.254)\b/i,
    target: 'header',
  },
  {
    ruleId: 'CRS-930110',
    family: '930 LFI / Traversal',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A01:2021',
    message: 'Path traversal sequence detected (../ or encoded equivalent)',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd|win\.ini)/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-932100',
    family: '932 RCE / Injection',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A03:2021',
    message: 'Dynamic interpreter or shell execution token detected',
    regex: /\b(system|shell_exec|passthru|popen|eval|base64_decode|exec)\s*\(/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-932200',
    family: '932 RCE / Injection',
    paranoiaLevel: 2,
    score: 4,
    owaspCode: 'A03:2021',
    message: 'Shell whitespace evasion or variable expansion (${IFS})',
    regex: /\$\{?IFS\}?|\|\||&&/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-941100',
    family: '941 XSS Protection',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A03:2021',
    message: 'Script tag or dangerous URI scheme detected in input',
    regex: /(<script\b|javascript:|onerror\s*=|onfocus\s*=|onload\s*=)/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-942100',
    family: '942 SQLi Protection',
    paranoiaLevel: 1,
    score: 5,
    owaspCode: 'A03:2021',
    message: 'SQL injection diagnostic pattern or tautology detected',
    regex: /('\s*(or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+|union\s+select|--\s|\/\*.*\*\/)/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-942200',
    family: '942 SQLi Protection',
    paranoiaLevel: 3,
    score: 3,
    owaspCode: 'A03:2021',
    message: 'Extended SQL keyword or comment syntax detected (PL3)',
    regex: /\b(select|insert|update|delete|drop|information_schema|sleep\()\b/i,
    target: 'payload',
  },
  {
    ruleId: 'CRS-950100',
    family: '950 Outbound Data Leakage',
    paranoiaLevel: 1,
    score: 4,
    owaspCode: 'A05:2021',
    message: 'Outbound response leaked runtime error, stack trace, or canary marker',
    regex: /(Fatal error:|Traceback \(most recent call last\)|SQL syntax.*MySQL|PostgreSQL.*ERROR|uid=\d+\(|WAF_CANARY|NETSEC_XSS_REFLECT_VERIFY|\b9359\b)/i,
    target: 'response',
  },
];

export function evaluateCrsRules(params: {
  paranoiaLevel: 1 | 2 | 3 | 4;
  method: string;
  payload: string;
  headers: Record<string, string>;
  responseBody: string;
}): CrsEvaluationSummary {
  const profile = CRS_PARANOIA_LEVELS.find((p) => p.level === params.paranoiaLevel) || CRS_PARANOIA_LEVELS[1];
  const ua = getHeaderCaseInsensitive(params.headers, 'User-Agent');
  const xff = getHeaderCaseInsensitive(params.headers, 'X-Forwarded-For');
  const matchedRules: CrsMatchedRule[] = [];

  let inboundScore = 0;
  let outboundScore = 0;

  for (const rule of CRS_V4_RULES) {
    if (rule.paranoiaLevel > params.paranoiaLevel) continue;

    let hit = false;
    if (rule.target === 'method') hit = rule.regex.test(params.method);
    else if (rule.target === 'ua') hit = rule.regex.test(ua);
    else if (rule.target === 'header') hit = rule.regex.test(xff);
    else if (rule.target === 'payload') hit = rule.regex.test(params.payload);
    else if (rule.target === 'response') hit = rule.regex.test(params.responseBody);

    if (hit) {
      const direction = rule.target === 'response' ? 'outbound' : 'inbound';
      if (direction === 'inbound') inboundScore += rule.score;
      else outboundScore += rule.score;

      matchedRules.push({
        ruleId: rule.ruleId,
        family: rule.family,
        paranoiaLevel: rule.paranoiaLevel,
        score: rule.score,
        direction,
        message: rule.message,
        owaspCode: rule.owaspCode,
      });
    }
  }

  const wouldBlock =
    inboundScore >= profile.defaultInboundThreshold ||
    outboundScore >= profile.defaultOutboundThreshold;

  return {
    paranoiaLevel: params.paranoiaLevel,
    inboundThreshold: profile.defaultInboundThreshold,
    outboundThreshold: profile.defaultOutboundThreshold,
    inboundScore,
    outboundScore,
    wouldBlock,
    matchedRules,
  };
}

export async function runLiveOwaspAudit(rawTargetUrl: string) {
  const validated = validateScanTargetUrl(rawTargetUrl);
  if (!validated.ok || !validated.url) {
    return {
      ok: false as const,
      error: validated.error || 'Invalid target URL.',
    };
  }

  const targetUrl = validated.url.toString();
  const checks: OwaspLiveAuditCheck[] = [];

  let getStatus = 0;
  let getHeaders: Record<string, string> = {};
  let getBody = '';
  let durationMs = 0;

  try {
    const t0 = Date.now();
    const resp = await axios.get(targetUrl, {
      timeout: 6500,
      maxRedirects: 2,
      validateStatus: () => true,
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; NetSec-OWASP-Auditor/2.5)',
      },
    });
    durationMs = Date.now() - t0;
    getStatus = resp.status;
    for (const [k, v] of Object.entries(resp.headers)) {
      if (typeof v === 'string') getHeaders[k] = v;
      else if (Array.isArray(v)) getHeaders[k] = v.join(', ');
    }
    getBody = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data);
  } catch (err: any) {
    return {
      ok: false as const,
      error: `Unable to reach target URL: ${err?.code || err?.message || 'Connection failed'}`,
    };
  }

  // Real OPTIONS check
  let allowHeader = '';
  let acaoHeader = '';
  let acacHeader = '';
  try {
    const optResp = await axios.request({
      url: targetUrl,
      method: 'OPTIONS',
      timeout: 4500,
      validateStatus: () => true,
      headers: {
        Origin: 'https://audit-check.example',
        'Access-Control-Request-Method': 'GET',
      },
    });
    const optHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(optResp.headers)) {
      if (typeof v === 'string') optHeaders[k] = v;
      else if (Array.isArray(v)) optHeaders[k] = v.join(', ');
    }
    allowHeader = getHeaderCaseInsensitive(optHeaders, 'Allow');
    acaoHeader =
      getHeaderCaseInsensitive(optHeaders, 'Access-Control-Allow-Origin') ||
      getHeaderCaseInsensitive(getHeaders, 'Access-Control-Allow-Origin');
    acacHeader =
      getHeaderCaseInsensitive(optHeaders, 'Access-Control-Allow-Credentials') ||
      getHeaderCaseInsensitive(getHeaders, 'Access-Control-Allow-Credentials');
  } catch {
    // Non-fatal
  }

  // Real TRACE check
  let traceStatus = 0;
  let traceEchoed = false;
  try {
    const traceResp = await axios.request({
      url: targetUrl,
      method: 'TRACE',
      timeout: 3500,
      validateStatus: () => true,
      headers: { 'X-NetSec-Trace-Check': 'OWASP-A05-VERIFY' },
    });
    traceStatus = traceResp.status;
    const traceBody = typeof traceResp.data === 'string' ? traceResp.data : '';
    traceEchoed = traceStatus === 200 && traceBody.includes('OWASP-A05-VERIFY');
  } catch {
    // Non-fatal
  }

  const headerAudit = auditSecurityHeaders({
    ...getHeaders,
    ...(acaoHeader ? { 'Access-Control-Allow-Origin': acaoHeader } : {}),
    ...(acacHeader ? { 'Access-Control-Allow-Credentials': acacHeader } : {}),
  });

  // A01:2021 CORS
  checks.push({
    id: 'live-a01-cors',
    categoryCode: 'A01:2021',
    categoryTitle: 'Broken Access Control',
    testName: 'CORS Origin Reflection & Credential Policy',
    status: headerAudit.corsIssue
      ? 'FAIL'
      : acaoHeader === 'https://audit-check.example'
      ? 'WARNING'
      : 'PASS',
    severity: headerAudit.corsIssue ? 'High' : acaoHeader === 'https://audit-check.example' ? 'Medium' : 'Pass',
    cvssScore: headerAudit.corsIssue ? 7.5 : acaoHeader === 'https://audit-check.example' ? 5.3 : 0,
    description:
      'Evaluates whether OPTIONS/GET responses dangerously reflect arbitrary origins or pair wildcard origins with credentials.',
    evidence: `Access-Control-Allow-Origin: ${acaoHeader || '(not set)'}\nAccess-Control-Allow-Credentials: ${acacHeader || '(not set)'}\nAllow: ${allowHeader || '(not set)'}`,
    impact: headerAudit.corsIssue
      ? 'Untrusted origins may issue authenticated cross-origin requests and access private data.'
      : 'No unsafe wildcard+credentials combination detected.',
    remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
    asvsRef: 'ASVS V14.5.3',
  });

  // A02:2021 Transport & HSTS
  const isHttps = validated.url.protocol === 'https:';
  const hstsDetail = headerAudit.details.find((d) => d.header === 'Strict-Transport-Security');
  checks.push({
    id: 'live-a02-transport',
    categoryCode: 'A02:2021',
    categoryTitle: 'Cryptographic Failures',
    testName: 'HTTPS Transport & HSTS Enforcement',
    status: !isHttps && !validated.isLocalMock ? 'FAIL' : hstsDetail?.status === 'PASS' ? 'PASS' : 'WARNING',
    severity: !isHttps && !validated.isLocalMock ? 'High' : hstsDetail?.status === 'PASS' ? 'Pass' : 'Medium',
    cvssScore: !isHttps && !validated.isLocalMock ? 7.4 : hstsDetail?.status === 'PASS' ? 0 : 4.8,
    description: 'Verifies encrypted transport protocol and Strict-Transport-Security response header.',
    evidence: `Protocol: ${validated.url.protocol}\nStrict-Transport-Security: ${hstsDetail?.value || '(missing)'}`,
    impact: 'Without HTTPS + HSTS, connections may be downgraded or intercepted on untrusted networks.',
    remediation: 'Serve traffic strictly over HTTPS and emit Strict-Transport-Security: max-age=31536000; includeSubDomains.',
    asvsRef: 'ASVS V9.1.1 / V14.4.5',
  });

  // A03:2021 CSP & MIME Hygiene
  const cspDetail = headerAudit.details.find((d) => d.header === 'Content-Security-Policy');
  const nosniffDetail = headerAudit.details.find((d) => d.header === 'X-Content-Type-Options');
  const a03Status =
    cspDetail?.status === 'PASS' && nosniffDetail?.status === 'PASS'
      ? 'PASS'
      : cspDetail?.status === 'MISSING'
      ? 'FAIL'
      : 'WARNING';
  checks.push({
    id: 'live-a03-csp',
    categoryCode: 'A03:2021',
    categoryTitle: 'Injection',
    testName: 'XSS Defense Headers (CSP & nosniff)',
    status: a03Status,
    severity: a03Status === 'FAIL' ? 'High' : a03Status === 'WARNING' ? 'Medium' : 'Pass',
    cvssScore: a03Status === 'FAIL' ? 6.1 : a03Status === 'WARNING' ? 4.3 : 0,
    description: 'Checks browser-side script execution and MIME-sniffing protections that contain injection impact.',
    evidence: `Content-Security-Policy: ${cspDetail?.value || '(missing)'}\nX-Content-Type-Options: ${nosniffDetail?.value || '(missing)'}`,
    impact: 'Missing CSP increases blast radius if untrusted input is ever rendered in HTML.',
    remediation: "Set Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none' and X-Content-Type-Options: nosniff.",
    asvsRef: 'ASVS V14.4.3 / V14.4.4',
  });

  // A05:2021 Security Headers Score
  checks.push({
    id: 'live-a05-headers',
    categoryCode: 'A05:2021',
    categoryTitle: 'Security Misconfiguration',
    testName: `Security Header Posture (Grade ${headerAudit.grade} • ${headerAudit.score}/100)`,
    status: headerAudit.score >= 80 ? 'PASS' : headerAudit.score >= 55 ? 'WARNING' : 'FAIL',
    severity: headerAudit.score >= 80 ? 'Pass' : headerAudit.score >= 55 ? 'Medium' : 'High',
    cvssScore: headerAudit.score >= 80 ? 0 : headerAudit.score >= 55 ? 5.0 : 6.5,
    description: 'Weighted evaluation across 8 OWASP-recommended HTTP security response headers.',
    evidence: headerAudit.details
      .map((d) => `${d.status.padEnd(7)} ${d.header}: ${d.present ? d.value : '(missing)'}`)
      .join('\n'),
    impact: 'Missing hardening headers expose users to clickjacking, framing, and referrer/asset leakage.',
    remediation: 'Add the missing headers listed above at the reverse proxy or application middleware layer.',
    asvsRef: 'ASVS V14.4',
  });

  // A05:2021 TRACE / XST Check
  checks.push({
    id: 'live-a05-trace',
    categoryCode: 'A05:2021',
    categoryTitle: 'Security Misconfiguration',
    testName: 'HTTP TRACE Method Exposure (XST Check)',
    status: traceEchoed ? 'FAIL' : 'PASS',
    severity: traceEchoed ? 'Medium' : 'Pass',
    cvssScore: traceEchoed ? 5.3 : 0,
    description: 'Sends a harmless TRACE probe to verify the server does not echo raw request headers.',
    evidence: `TRACE ${validated.url.pathname} -> HTTP ${traceStatus || 'N/A'} (echoed header: ${traceEchoed ? 'YES' : 'NO'})`,
    impact: traceEchoed ? 'TRACE enabled may expose request headers in diagnostic reflections.' : 'TRACE method is disabled or does not echo headers.',
    remediation: 'Disable HTTP TRACE/TRACK methods at the web server or WAF (return 405 Method Not Allowed).',
    asvsRef: 'ASVS V14.5.1',
  });

  // A06:2021 Server Banner Disclosure
  checks.push({
    id: 'live-a06-banners',
    categoryCode: 'A06:2021',
    categoryTitle: 'Vulnerable & Outdated Components',
    testName: 'Technology & Version Banner Disclosure',
    status: headerAudit.bannerLeaks.length > 0 ? 'WARNING' : 'PASS',
    severity: headerAudit.bannerLeaks.length > 0 ? 'Low' : 'Pass',
    cvssScore: headerAudit.bannerLeaks.length > 0 ? 3.1 : 0,
    description: 'Checks Server, X-Powered-By, and runtime response headers for exposed software versions.',
    evidence: headerAudit.bannerLeaks.length > 0 ? headerAudit.bannerLeaks.join('\n') : 'No versioned server banners detected.',
    impact: 'Verbose banners simplify fingerprinting for targeted exploits against known releases.',
    remediation: 'Strip X-Powered-By and minimize Server tokens in Nginx/Apache/Express; track versions via SBOM.',
    asvsRef: 'ASVS V14.3.3 / V14.2',
  });

  // A07:2021 Cookie Flags
  checks.push({
    id: 'live-a07-cookies',
    categoryCode: 'A07:2021',
    categoryTitle: 'Identification & Auth Failures',
    testName: 'Session Cookie Security Attributes',
    status: headerAudit.cookieIssues.length > 0 ? 'WARNING' : 'PASS',
    severity: headerAudit.cookieIssues.length > 0 ? 'Medium' : 'Pass',
    cvssScore: headerAudit.cookieIssues.length > 0 ? 4.8 : 0,
    description: 'Inspects any Set-Cookie header returned on the landing response for Secure, HttpOnly, and SameSite flags.',
    evidence:
      getHeaderCaseInsensitive(getHeaders, 'Set-Cookie')
        ? `${getHeaderCaseInsensitive(getHeaders, 'Set-Cookie')}\nIssues: ${headerAudit.cookieIssues.join('; ') || 'None'}`
        : 'No Set-Cookie header observed on unauthenticated GET response.',
    impact: 'Cookies lacking HttpOnly/Secure/SameSite increase risk of theft or CSRF.',
    remediation: 'Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all authentication cookies.',
    asvsRef: 'ASVS V3.4.1 / V3.4.2 / V3.4.3',
  });

  // A08:2021 Subresource Integrity (SRI)
  const externalScripts = getBody.match(/<script[^>]+src=["']https?:\/\/[^"']+["'][^>]*>/gi) || [];
  const missingSri = externalScripts.filter((tag) => !/integrity=/i.test(tag));
  checks.push({
    id: 'live-a08-sri',
    categoryCode: 'A08:2021',
    categoryTitle: 'Software & Data Integrity Failures',
    testName: 'External Script Subresource Integrity (SRI)',
    status: missingSri.length > 0 ? 'WARNING' : 'PASS',
    severity: missingSri.length > 0 ? 'Medium' : 'Pass',
    cvssScore: missingSri.length > 0 ? 4.5 : 0,
    description: 'Checks external CDN <script> elements for integrity attributes to detect tampered dependencies.',
    evidence:
      externalScripts.length === 0
        ? 'No external cross-origin <script src="http..."> tags found in initial HTML.'
        : `Found ${externalScripts.length} external script(s); ${missingSri.length} missing integrity="sha384-..." attribute.`,
    impact: 'Compromised external CDNs can inject arbitrary JavaScript without SRI enforcement.',
    remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" to third-party scripts or self-host bundles.',
    asvsRef: 'ASVS V14.2.3',
  });

  // A04:2021 & A09:2021 Manual Review transparency
  checks.push({
    id: 'manual-a04-ratelimit',
    categoryCode: 'A04:2021',
    categoryTitle: 'Insecure Design',
    testName: 'Authentication Rate Limiting & Abuse Controls',
    status: 'MANUAL_REVIEW',
    severity: 'Info',
    cvssScore: 0,
    description: 'Non-destructive passive checks do not flood live endpoints. Verify HTTP 429 limits in staging.',
    evidence: `X-RateLimit / RateLimit headers observed: ${
      Object.keys(getHeaders).filter((k) => /ratelimit|retry-after/i.test(k)).join(', ') || 'None on GET /'
    }`,
    impact: 'Missing throttling enables credential stuffing and resource exhaustion.',
    remediation: 'Verify per-IP and per-account rate limits (HTTP 429) on login, reset, and API write routes.',
    asvsRef: 'ASVS V11.1.4',
  });

  checks.push({
    id: 'manual-a09-logging',
    categoryCode: 'A09:2021',
    categoryTitle: 'Security Logging & Monitoring Failures',
    testName: 'Centralized Audit Logging & Request Correlation',
    status: 'MANUAL_REVIEW',
    severity: 'Info',
    cvssScore: 0,
    description: 'Server-side log retention and SIEM alerting cannot be fully validated externally.',
    evidence: `Correlation ID header observed: ${
      getHeaderCaseInsensitive(getHeaders, 'X-Request-Id') ||
      getHeaderCaseInsensitive(getHeaders, 'X-Correlation-Id') ||
      'None'
    }`,
    impact: 'Incomplete telemetry slows incident detection and forensics.',
    remediation: 'Emit structured logs with request IDs, auth outcomes, and WAF rule matches to your SIEM.',
    asvsRef: 'ASVS V7.1 / V7.2',
  });

  // A10:2021 Outbound URL Guardrail
  checks.push({
    id: 'live-a10-egress-policy',
    categoryCode: 'A10:2021',
    categoryTitle: 'Server-Side Request Forgery (SSRF)',
    testName: 'Scanner Outbound Destination Allowlist Active',
    status: 'PASS',
    severity: 'Pass',
    cvssScore: 0,
    description: 'Confirms server-side audit probes enforce strict destination checks blocking internal and metadata hosts.',
    evidence: `Validated target host: ${validated.url.hostname} (${validated.isLocalMock ? 'built-in lab allowlist' : 'public host'})`,
    impact: 'Reduces exposure of internal services and cloud metadata endpoints during URL checks.',
    remediation: 'Maintain equivalent outbound hostname/IP validation and IMDSv2 enforcement in production services.',
    asvsRef: 'ASVS V12.6.1',
  });

  const graded = checks.filter((c) => c.status !== 'MANUAL_REVIEW');
  const passCount = graded.filter((c) => c.status === 'PASS').length;
  const warnCount = graded.filter((c) => c.status === 'WARNING').length;
  const failCount = graded.filter((c) => c.status === 'FAIL').length;
  const complianceScore =
    graded.length > 0 ? Math.round(((passCount * 100 + warnCount * 50) / (graded.length * 100)) * 100) : 100;

  return {
    ok: true as const,
    targetUrl,
    httpStatus: getStatus,
    durationMs,
    complianceScore,
    summary: {
      passCount,
      warnCount,
      failCount,
      manualCount: checks.length - graded.length,
    },
    headerAudit,
    checks,
    auditedAt: new Date().toISOString(),
  };
}
