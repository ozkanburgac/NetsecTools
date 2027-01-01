export type SupportedHttpMethod =
  | 'GET'
  | 'POST'
  | 'PUT'
  | 'PATCH'
  | 'DELETE'
  | 'OPTIONS'
  | 'HEAD'
  | 'TRACE';

export type RequestPlacement = 'query' | 'form' | 'json' | 'header';

export interface OwaspGuidelineItem {
  code:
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
  title: string;
  focus2025: string;
  summary: string;
  riskRating: 'Critical' | 'High' | 'Medium';
  asvsRefs: string[];
  crsRuleGroups: string[];
  testMethods: string[];
  hardeningChecklist: string[];
}

export interface OwaspApiGuidelineItem {
  code: string;
  title: string;
  summary: string;
  severity: 'Critical' | 'High' | 'Medium';
  testMethod: string;
  mitigation: string;
}

export interface CrsParanoiaProfile {
  level: 1 | 2 | 3 | 4;
  name: string;
  tagline: string;
  description: string;
  recommendedFor: string;
  falsePositiveRisk: 'Minimal' | 'Low' | 'Moderate' | 'High';
  defaultInboundThreshold: number;
  defaultOutboundThreshold: number;
  enabledRuleFamilies: string[];
}

export interface SecurityHeaderGuideline {
  header: string;
  weight: number;
  severity: 'High' | 'Medium' | 'Low';
  recommendedValue: string;
  purpose: string;
  owaspRef: string;
  nginxSnippet: string;
  expressSnippet: string;
}

export interface HttpMethodCatalogItem {
  method: SupportedHttpMethod;
  safe: boolean;
  allowsBody: boolean;
  purpose: string;
  owaspNote: string;
}

export const HTTP_METHODS_CATALOG: HttpMethodCatalogItem[] = [
  {
    method: 'GET',
    safe: true,
    allowsBody: false,
    purpose: 'Baseline read & query parameter reflection testing',
    owaspNote: 'Check query normalization, cache poisoning, and CORS behavior.',
  },
  {
    method: 'POST',
    safe: false,
    allowsBody: true,
    purpose: 'Form and JSON request body inspection',
    owaspNote: 'Verify CRS body processor (URLENCODED / JSON) parity.',
  },
  {
    method: 'PUT',
    safe: false,
    allowsBody: true,
    purpose: 'Idempotent update & REST method allowlist audit',
    owaspNote: 'Confirm state-changing verbs require authentication and authorization.',
  },
  {
    method: 'PATCH',
    safe: false,
    allowsBody: true,
    purpose: 'Partial JSON update & mass-assignment hygiene',
    owaspNote: 'Check strict schema validation and API3:2023 object property filtering.',
  },
  {
    method: 'DELETE',
    safe: false,
    allowsBody: false,
    purpose: 'Destructive verb authorization & WAF policy check',
    owaspNote: 'Should be blocked by CRS 911100 unless explicitly allowed per route.',
  },
  {
    method: 'OPTIONS',
    safe: true,
    allowsBody: false,
    purpose: 'CORS preflight and allowed HTTP verb enumeration',
    owaspNote: 'Review Access-Control-Allow-Origin and Allow header exposure.',
  },
  {
    method: 'HEAD',
    safe: true,
    allowsBody: false,
    purpose: 'Lightweight response header and banner auditing',
    owaspNote: 'Verify security headers match GET responses consistently.',
  },
  {
    method: 'TRACE',
    safe: true,
    allowsBody: false,
    purpose: 'Cross-Site Tracing (XST) exposure verification',
    owaspNote: 'OWASP A05:2021 recommends disabling TRACE (return 405 Method Not Allowed).',
  },
];

export const CRS_PARANOIA_LEVELS: CrsParanoiaProfile[] = [
  {
    level: 1,
    name: 'PL1 — Standard Production',
    tagline: 'Core high-confidence signatures with minimal tuning',
    description:
      'Enables baseline OWASP Core Rule Set v4.x protections covering protocol enforcement, scanner User-Agents, SQLi, XSS, LFI, and RCE with virtually zero false positives.',
    recommendedFor: 'Public production web apps and SaaS APIs',
    falsePositiveRisk: 'Minimal',
    defaultInboundThreshold: 5,
    defaultOutboundThreshold: 4,
    enabledRuleFamilies: ['911 Method Enforcement', '913 Scanner Detection', '920 Protocol', '930 LFI', '932 RCE', '941 XSS', '942 SQLi'],
  },
  {
    level: 2,
    name: 'PL2 — Hardened Enterprise',
    tagline: 'Adds multi-encoding, SQLi keywords, and stricter headers',
    description:
      'Recommended baseline for security-sensitive portals. Adds deeper detection for obfuscated characters, extra SQL/command tokens, and stricter Content-Type enforcement.',
    recommendedFor: 'Authenticated enterprise apps, portals, and staging WAF QA',
    falsePositiveRisk: 'Low',
    defaultInboundThreshold: 5,
    defaultOutboundThreshold: 4,
    enabledRuleFamilies: ['All PL1 rules', '920 Strict Charset', '932 Extended Shell Tokens', '941 Event Handler Patterns', '942 Keyword Heuristics', '950 Outbound Leakage'],
  },
  {
    level: 3,
    name: 'PL3 — High Security',
    tagline: 'Strict anomaly scoring for regulated environments',
    description:
      'Activates aggressive inspection of encoded payloads, JSON nesting, and rare punctuation patterns. Requires route-level rule exclusions for rich-text editors.',
    recommendedFor: 'Financial, healthcare, and administrative back-office APIs',
    falsePositiveRisk: 'Moderate',
    defaultInboundThreshold: 5,
    defaultOutboundThreshold: 4,
    enabledRuleFamilies: ['All PL1–PL2 rules', '920 Extended Header Validation', '941 Aggressive Script/DOM', '942 Complex SQLi Expressions', '953 PHP/Stack Leakage'],
  },
  {
    level: 4,
    name: 'PL4 — Maximum Sensitivity',
    tagline: 'Zero-trust character allowlist & deep audit mode',
    description:
      'Designed for locked-down APIs and WAF sensitivity benchmarking. Flags unusual metacharacters and double-encoded inputs; best deployed initially in DetectionOnly mode.',
    recommendedFor: 'WAF rule calibration, private admin endpoints, honeypots',
    falsePositiveRisk: 'High',
    defaultInboundThreshold: 5,
    defaultOutboundThreshold: 4,
    enabledRuleFamilies: ['All PL1–PL3 rules', '920 Restrictive Character Set', '930 Encoded Traversal Variants', '932 Strict Interpreter Tokens', '941/942 Paranoid Scoring'],
  },
];

export const SECURITY_HEADER_GUIDELINES: SecurityHeaderGuideline[] = [
  {
    header: 'Strict-Transport-Security',
    weight: 18,
    severity: 'High',
    recommendedValue: 'max-age=31536000; includeSubDomains',
    purpose: 'Enforces HTTPS transport and mitigates downgrade or SSL-stripping risks.',
    owaspRef: 'A02:2021',
    nginxSnippet: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    expressSnippet: "res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');",
  },
  {
    header: 'Content-Security-Policy',
    weight: 22,
    severity: 'High',
    recommendedValue: "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
    purpose: 'Restricts executable script sources, framing, and unexpected data exfiltration.',
    owaspRef: 'A03:2021 / A05:2021',
    nginxSnippet: "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'; object-src 'none'\" always;",
    expressSnippet: "res.setHeader('Content-Security-Policy', \"default-src 'self'; frame-ancestors 'none'; object-src 'none'\");",
  },
  {
    header: 'X-Content-Type-Options',
    weight: 12,
    severity: 'Medium',
    recommendedValue: 'nosniff',
    purpose: 'Prevents browsers from MIME-sniffing responses away from declared Content-Type.',
    owaspRef: 'A05:2021',
    nginxSnippet: 'add_header X-Content-Type-Options "nosniff" always;',
    expressSnippet: "res.setHeader('X-Content-Type-Options', 'nosniff');",
  },
  {
    header: 'X-Frame-Options',
    weight: 10,
    severity: 'Medium',
    recommendedValue: 'DENY',
    purpose: 'Legacy clickjacking protection complementing CSP frame-ancestors.',
    owaspRef: 'A05:2021',
    nginxSnippet: 'add_header X-Frame-Options "DENY" always;',
    expressSnippet: "res.setHeader('X-Frame-Options', 'DENY');",
  },
  {
    header: 'Referrer-Policy',
    weight: 10,
    severity: 'Low',
    recommendedValue: 'strict-origin-when-cross-origin',
    purpose: 'Prevents leaking sensitive path tokens or query strings to third-party origins.',
    owaspRef: 'A01:2021 / A05:2021',
    nginxSnippet: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    expressSnippet: "res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');",
  },
  {
    header: 'Permissions-Policy',
    weight: 10,
    severity: 'Low',
    recommendedValue: 'geolocation=(), camera=(), microphone=()',
    purpose: 'Disables unused high-privilege browser APIs by default.',
    owaspRef: 'A05:2021',
    nginxSnippet: 'add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;',
    expressSnippet: "res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');",
  },
  {
    header: 'Cross-Origin-Opener-Policy',
    weight: 9,
    severity: 'Low',
    recommendedValue: 'same-origin',
    purpose: 'Isolates top-level browsing context from cross-origin popups and side channels.',
    owaspRef: 'A05:2021',
    nginxSnippet: 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
    expressSnippet: "res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');",
  },
  {
    header: 'Cross-Origin-Resource-Policy',
    weight: 9,
    severity: 'Low',
    recommendedValue: 'same-origin',
    purpose: 'Blocks unauthorized cross-origin reads of application assets and API responses.',
    owaspRef: 'A01:2021',
    nginxSnippet: 'add_header Cross-Origin-Resource-Policy "same-origin" always;',
    expressSnippet: "res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');",
  },
];

export const OWASP_TOP_10_GUIDELINES: OwaspGuidelineItem[] = [
  {
    code: 'A01:2021',
    title: 'Broken Access Control',
    focus2025: 'Still the #1 risk; expanded focus on CORS misconfiguration, proxy header trust, and API object-level checks.',
    summary: 'Users or cross-origin scripts act outside intended permissions, reading or modifying unauthorized records.',
    riskRating: 'Critical',
    asvsRefs: ['ASVS V4.1', 'ASVS V4.2', 'ASVS V14.5'],
    crsRuleGroups: ['911 Method Enforcement', '920 Protocol Enforcement'],
    testMethods: ['OPTIONS preflight CORS check', 'HTTP verb allowlist (PUT/DELETE/PATCH)', 'X-Forwarded-For trust header audit'],
    hardeningChecklist: [
      'Deny access by default except for explicitly public routes.',
      'Never pair Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
      'Enforce server-side ownership checks on every resource ID (prevent IDOR/BOLA).',
      'Only trust X-Forwarded-For from verified reverse-proxy IP ranges.',
    ],
  },
  {
    code: 'A02:2021',
    title: 'Cryptographic Failures',
    focus2025: 'TLS 1.3 readiness, HSTS enforcement, secure cookie attributes, and secret rotation hygiene.',
    summary: 'Sensitive data exposed in transit or at rest due to weak transport configuration or missing cookie protections.',
    riskRating: 'High',
    asvsRefs: ['ASVS V6.2', 'ASVS V9.1', 'ASVS V3.4'],
    crsRuleGroups: ['950 Data Leakage'],
    testMethods: ['HTTPS transport check', 'HSTS max-age audit', 'Set-Cookie Secure/HttpOnly/SameSite inspection'],
    hardeningChecklist: [
      'Enforce HTTPS with Strict-Transport-Security (max-age=31536000; includeSubDomains).',
      'Mark all session cookies with Secure, HttpOnly, and SameSite=Lax/Strict.',
      'Disable deprecated TLS 1.0/1.1 protocols and weak CBC/RC4 cipher suites.',
      'Store secrets in environment/vault services, never in client bundles or source repos.',
    ],
  },
  {
    code: 'A03:2021',
    title: 'Injection',
    focus2025: 'SQLi, OS command injection, XSS, and JSON/template normalization parity between app and WAF.',
    summary: 'Untrusted input is interpreted as code or commands across SQL, shell, HTML, or templating layers.',
    riskRating: 'Critical',
    asvsRefs: ['ASVS V5.2', 'ASVS V5.3', 'ASVS V5.5'],
    crsRuleGroups: ['932 RCE', '941 XSS', '942 SQLi', '930 LFI'],
    testMethods: ['Benign diagnostic canary reflection', 'URL/double-URL/JSON normalization check', 'Math evaluation canary (1337 * 7)'],
    hardeningChecklist: [
      'Use parameterized queries/ORM bindings for every database operation.',
      'Pass safe argument arrays instead of shell strings when invoking subprocesses.',
      'Apply context-aware output encoding and a strict Content-Security-Policy.',
      'Ensure WAF decodes URL, JSON, and multipart bodies identically to the backend.',
    ],
  },
  {
    code: 'A04:2021',
    title: 'Insecure Design',
    focus2025: 'Rate limiting, threat modeling, abuse-case protections, and fail-safe workflow defaults.',
    summary: 'Missing architectural safeguards such as throttling, anti-automation controls, or business-logic limits.',
    riskRating: 'High',
    asvsRefs: ['ASVS V1.1', 'ASVS V11.1'],
    crsRuleGroups: ['912 DoS / Rate Limits'],
    testMethods: ['Verify HTTP 429 rate-limit headers (manual/staging)', 'Review workflow state transitions'],
    hardeningChecklist: [
      'Apply per-IP and per-account rate limiting on login, OTP, and password-reset endpoints.',
      'Use atomic transactions and idempotency keys for sensitive state changes.',
      'Document abuse cases and verify negative test paths during code review.',
    ],
  },
  {
    code: 'A05:2021',
    title: 'Security Misconfiguration',
    focus2025: 'Security headers, TRACE/XST suppression, server banner minimization, and cloud default hardening.',
    summary: 'Insecure default settings, missing HTTP hardening headers, verbose stack traces, or unnecessary HTTP methods.',
    riskRating: 'High',
    asvsRefs: ['ASVS V14.1', 'ASVS V14.4', 'ASVS V14.5'],
    crsRuleGroups: ['911 Method Enforcement', '913 Scanner Detection', '950/953 Error Leakage'],
    testMethods: ['8-header baseline grading (A+ to F)', 'TRACE method check', 'Server / X-Powered-By banner inspection'],
    hardeningChecklist: [
      'Remove or suppress Server, X-Powered-By, and framework version banners.',
      'Disable TRACE and unused HTTP verbs at the reverse proxy and WAF.',
      'Configure CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.',
      'Turn off directory listings, debug endpoints, and verbose error pages in production.',
    ],
  },
  {
    code: 'A06:2021',
    title: 'Vulnerable & Outdated Components',
    focus2025: 'SBOM tracking, dependency lockfile auditing, and automated patch verification.',
    summary: 'Applications ship third-party packages, runtimes, or plugins with known unpatched vulnerabilities.',
    riskRating: 'High',
    asvsRefs: ['ASVS V14.2'],
    crsRuleGroups: ['913 Scanner Detection'],
    testMethods: ['Passive technology banner detection', 'Review lockfiles & SBOM (manual verification)'],
    hardeningChecklist: [
      'Generate and scan an SBOM on every CI build (npm audit, OSv, Trivy).',
      'Pin dependencies cleanly and subscribe to vendor security advisories.',
      'Remove unused plugins, themes, and legacy runtime modules.',
    ],
  },
  {
    code: 'A07:2021',
    title: 'Identification & Auth Failures',
    focus2025: 'Phishing-resistant MFA, hardened session tokens, and brute-force protection.',
    summary: 'Weak credential handling, predictable sessions, or missing cookie flags enable account takeover.',
    riskRating: 'High',
    asvsRefs: ['ASVS V2.1', 'ASVS V3.2', 'ASVS V3.4'],
    crsRuleGroups: ['912 Brute Force Mitigation'],
    testMethods: ['Inspect Set-Cookie security attributes', 'Verify MFA/session rotation in staging (manual)'],
    hardeningChecklist: [
      'Enforce MFA for administrative and privileged user roles.',
      'Regenerate session identifiers upon login and privilege elevation.',
      'Use short-lived tokens with secure server-side revocation.',
    ],
  },
  {
    code: 'A08:2021',
    title: 'Software & Data Integrity Failures',
    focus2025: 'CI/CD artifact signing, SRI hashes for CDN scripts, and safe deserialization.',
    summary: 'Code or data is loaded, updated, or deserialized without integrity verification.',
    riskRating: 'Medium',
    asvsRefs: ['ASVS V5.5', 'ASVS V10.3', 'ASVS V14.2'],
    crsRuleGroups: ['944 Java/Serialization'],
    testMethods: ['Check external script tags for integrity (SRI) attributes', 'Review CI/CD pipeline signing (manual)'],
    hardeningChecklist: [
      'Add Subresource Integrity (SRI) attributes to third-party CDN scripts and styles.',
      'Avoid unsafe deserialization of untrusted payloads; use strict JSON schemas.',
      'Protect CI/CD runners and require signed releases/commits.',
    ],
  },
  {
    code: 'A09:2021',
    title: 'Security Logging & Monitoring Failures',
    focus2025: 'Structured security telemetry, WAF block correlation, and alerting on anomalous bursts.',
    summary: 'Insufficient audit logs or missing alerting delay breach detection and incident triage.',
    riskRating: 'Medium',
    asvsRefs: ['ASVS V7.1', 'ASVS V7.2', 'ASVS V7.3'],
    crsRuleGroups: ['949 Anomaly Scoring & Alerting'],
    testMethods: ['Verify correlation/request ID headers', 'Confirm WAF events forward to SIEM (manual)'],
    hardeningChecklist: [
      'Log authentication events, access denials, and WAF rule triggers with timestamps and request IDs.',
      'Never write passwords, tokens, or raw PII into logs.',
      'Configure automated alerts for sustained 403/429 spikes or 5xx error bursts.',
    ],
  },
  {
    code: 'A10:2021',
    title: 'Server-Side Request Forgery (SSRF)',
    focus2025: 'Strict egress allowlists, IMDSv2 enforcement, and blocking private/loopback IP ranges.',
    summary: 'Server fetches user-supplied URLs without validation, exposing internal services or cloud metadata.',
    riskRating: 'Critical',
    asvsRefs: ['ASVS V12.6', 'ASVS V13.2'],
    crsRuleGroups: ['931 Remote File Inclusion'],
    testMethods: ['Verify outbound probes reject loopback/private/metadata IPs', 'Review redirect handling'],
    hardeningChecklist: [
      'Enforce explicit hostname and protocol allowlists for all server-side HTTP clients.',
      'Block loopback, RFC1918 private, link-local, and cloud metadata (169.254.169.254) destinations.',
      'Require IMDSv2 on cloud instances and re-validate hosts after every DNS lookup/redirect.',
    ],
  },
];

export const OWASP_API_2023_GUIDELINES: OwaspApiGuidelineItem[] = [
  {
    code: 'API1:2023',
    title: 'Broken Object Level Authorization (BOLA)',
    summary: 'API endpoints accept resource identifiers without verifying caller ownership.',
    severity: 'Critical',
    testMethod: 'Test cross-account record access with two separate test tokens in staging.',
    mitigation: 'Enforce centralized ownership authorization checks before returning or mutating any object.',
  },
  {
    code: 'API2:2023',
    title: 'Broken Authentication',
    summary: 'Weak token validation, missing expiry, or accepting unsigned JWT algorithms.',
    severity: 'Critical',
    testMethod: 'Audit token lifetime, algorithm allowlist, and rate limits on auth endpoints.',
    mitigation: 'Validate issuer, audience, expiry, and pin strict signing algorithms server-side.',
  },
  {
    code: 'API3:2023',
    title: 'Broken Object Property Level Authorization',
    summary: 'Over-exposing sensitive fields or allowing mass assignment on PUT/PATCH payloads.',
    severity: 'High',
    testMethod: 'Send unexpected JSON properties to staging PATCH/PUT routes and inspect responses.',
    mitigation: 'Use explicit DTO allowlists for both inbound request parsing and outbound serialization.',
  },
  {
    code: 'API4:2023',
    title: 'Unrestricted Resource Consumption',
    summary: 'Missing payload size limits, pagination caps, or per-client rate limiting.',
    severity: 'High',
    testMethod: 'Review max body size, pagination caps, timeout settings, and 429 behavior.',
    mitigation: 'Enforce body size caps, bounded pagination, query timeouts, and sliding-window throttling.',
  },
  {
    code: 'API8:2023',
    title: 'Security Misconfiguration',
    summary: 'Permissive CORS, missing security headers, unencrypted traffic, or verbose error bodies.',
    severity: 'High',
    testMethod: 'Run live OPTIONS preflight, security header grading, and error banner inspection.',
    mitigation: 'Harden TLS, restrict CORS origins, disable TRACE, and return sanitized error responses.',
  },
];
