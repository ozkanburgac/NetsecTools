import { GoogleGenAI, Type } from "@google/genai";
import nodeDns from "dns";

try {
  nodeDns.setDefaultResultOrder("ipv4first");
} catch (e) {}

export interface VulnerabilityInput {
  targetUrl: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  verdict: string;
  paramName?: string;
  method?: string;
  executionDetected?: boolean;
  wafBlocked?: boolean;
  matchedSignature?: string;
  triggeredRule?: string;
  status?: number;
  durationMs?: number;
  responseSnippet?: string;
  sensitivity?: string;
  cveId?: string;
  notes?: string;
}

export interface ActionPlanStep {
  stepNumber: number;
  phase: 'Immediate Mitigation (0-24h)' | 'Permanent Remediation (1-7d)' | 'Hardening & Continuous Monitoring';
  title: string;
  action: string;
  effort: 'Low' | 'Medium' | 'High';
  impact: 'Critical' | 'High' | 'Medium';
  targetUrls?: string[];
}

export interface VulnerabilityMitigationItem {
  id: string;
  targetUrl: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  vulnerabilityType: string;
  cveReference?: string;
  rootCause: string;
  immediateWorkaround: string;
  permanentFix: string;
  verificationCheck: string;
  codeSnippet?: {
    language: string;
    title: string;
    code: string;
  };
}

export interface WafRuleItem {
  id: string;
  system: 'ModSecurity (CRS)' | 'Nginx Ingress / Conf' | 'Cloudflare WAF Expression' | 'Apache .htaccess';
  title: string;
  description: string;
  rule: string;
}

export interface HardeningItem {
  category: string;
  title: string;
  description: string;
  snippet: string;
}

export interface RemediationGuideResponse {
  success: boolean;
  generatedWithAi: boolean;
  modelUsed: string;
  timestamp: string;
  overallRiskLevel: 'Critical' | 'High' | 'Medium' | 'Low';
  executiveSummary: string;
  immediatePriorities: string[];
  actionPlan: ActionPlanStep[];
  vulnerabilityMitigations: VulnerabilityMitigationItem[];
  firewallWafRules: WafRuleItem[];
  configurationHardening: HardeningItem[];
}

/**
 * Generate a comprehensive remediation guide using Gemini 3.8 Flash,
 * with deterministic fallback if the API key is not configured or an error occurs.
 */
export async function generateRemediationGuide(
  vulnerabilities: VulnerabilityInput[],
  targetContext?: { primaryUrl?: string; sensitivity?: string; totalScanned?: number }
): Promise<RemediationGuideResponse> {
  const apiKey = process.env.GEMINI_API_KEY;
  const targetHost = targetContext?.primaryUrl || vulnerabilities[0]?.targetUrl || 'Target Web Application';
  const sensitivity = targetContext?.sensitivity || 'balanced';

  // If Gemini API Key is available, invoke Gemini 3.8 Flash
  if (apiKey && apiKey.trim().length > 0) {
    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });

      const prompt = `You are a Principal Application Security Architect and DevSecOps Engineer.
Analyze the following vulnerability scan findings discovered during a web application security audit (Sensitivity Level: ${sensitivity.toUpperCase()}):

Target Context:
- Primary Target: ${targetHost}
- Total Findings: ${vulnerabilities.length}
- Findings Breakdown:
${JSON.stringify(vulnerabilities.slice(0, 15).map(v => ({
  targetUrl: v.targetUrl,
  severity: v.severity,
  verdict: v.verdict,
  paramName: v.paramName,
  executionDetected: v.executionDetected,
  wafBlocked: v.wafBlocked,
  matchedSignature: v.matchedSignature,
  triggeredRule: v.triggeredRule,
  status: v.status,
  responseSnippet: v.responseSnippet ? v.responseSnippet.slice(0, 300) : ''
})), null, 2)}

Provide an authoritative, technical, production-ready Remediation Guide formatted in strict JSON matching the requested schema.
Include:
1. An executive summary describing the overall security posture and attack surface.
2. overallRiskLevel ("Critical", "High", "Medium", or "Low").
3. 3-5 immediate priorities for the security/engineering team.
4. An actionable phased action plan (Phase 1: 0-24h Immediate Mitigation, Phase 2: 1-7d Permanent Fix, Phase 3: Hardening).
5. Detailed per-vulnerability mitigation breakdown with exact root cause analysis, immediate workaround, permanent fix, verification test command (e.g. curl), and practical code fixes (e.g. PHP parameter sanitization, regex allow-list, prepared statements).
6. Ready-to-deploy Web Application Firewall (WAF) virtual patching rules for ModSecurity, Nginx, Cloudflare, and Apache .htaccess.
7. Runtime and server hardening directives (e.g. php.ini disable_functions, secure headers).`;

      const generatePromise = ai.models.generateContent({
        model: 'gemini-3.8-flash',
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              overallRiskLevel: {
                type: Type.STRING,
                enum: ['Critical', 'High', 'Medium', 'Low'],
              },
              executiveSummary: {
                type: Type.STRING,
                description: 'Executive summary detailing risks and recommended mitigations.',
              },
              immediatePriorities: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3-5 bulleted immediate actions.',
              },
              actionPlan: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    stepNumber: { type: Type.INTEGER },
                    phase: {
                      type: Type.STRING,
                      enum: [
                        'Immediate Mitigation (0-24h)',
                        'Permanent Remediation (1-7d)',
                        'Hardening & Continuous Monitoring',
                      ],
                    },
                    title: { type: Type.STRING },
                    action: { type: Type.STRING },
                    effort: { type: Type.STRING, enum: ['Low', 'Medium', 'High'] },
                    impact: { type: Type.STRING, enum: ['Critical', 'High', 'Medium'] },
                  },
                  required: ['stepNumber', 'phase', 'title', 'action', 'effort', 'impact'],
                },
              },
              vulnerabilityMitigations: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    targetUrl: { type: Type.STRING },
                    severity: {
                      type: Type.STRING,
                      enum: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                    },
                    vulnerabilityType: { type: Type.STRING },
                    cveReference: { type: Type.STRING },
                    rootCause: { type: Type.STRING },
                    immediateWorkaround: { type: Type.STRING },
                    permanentFix: { type: Type.STRING },
                    verificationCheck: { type: Type.STRING },
                    codeSnippet: {
                      type: Type.OBJECT,
                      properties: {
                        language: { type: Type.STRING },
                        title: { type: Type.STRING },
                        code: { type: Type.STRING },
                      },
                      required: ['language', 'title', 'code'],
                    },
                  },
                  required: [
                    'id',
                    'targetUrl',
                    'severity',
                    'vulnerabilityType',
                    'rootCause',
                    'immediateWorkaround',
                    'permanentFix',
                    'verificationCheck',
                  ],
                },
              },
              firewallWafRules: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    system: {
                      type: Type.STRING,
                      enum: [
                        'ModSecurity (CRS)',
                        'Nginx Ingress / Conf',
                        'Cloudflare WAF Expression',
                        'Apache .htaccess',
                      ],
                    },
                    title: { type: Type.STRING },
                    description: { type: Type.STRING },
                    rule: { type: Type.STRING },
                  },
                  required: ['id', 'system', 'title', 'description', 'rule'],
                },
              },
              configurationHardening: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    category: { type: Type.STRING },
                    title: { type: Type.STRING },
                    description: { type: Type.STRING },
                    snippet: { type: Type.STRING },
                  },
                  required: ['category', 'title', 'description', 'snippet'],
                },
              },
            },
            required: [
              'overallRiskLevel',
              'executiveSummary',
              'immediatePriorities',
              'actionPlan',
              'vulnerabilityMitigations',
              'firewallWafRules',
              'configurationHardening',
            ],
          },
        },
      });

      let timer: any;
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('Gemini API call timed out after 10s')), 10000);
        if (timer.unref) timer.unref();
      });

      const response = await Promise.race([generatePromise, timeoutPromise]);
      clearTimeout(timer);

      if (response.text) {
        const parsed = JSON.parse(response.text);
        return {
          success: true,
          generatedWithAi: true,
          modelUsed: 'gemini-3.8-flash',
          timestamp: new Date().toISOString(),
          overallRiskLevel: parsed.overallRiskLevel || 'High',
          executiveSummary: parsed.executiveSummary,
          immediatePriorities: parsed.immediatePriorities || [],
          actionPlan: parsed.actionPlan || [],
          vulnerabilityMitigations: parsed.vulnerabilityMitigations || [],
          firewallWafRules: parsed.firewallWafRules || [],
          configurationHardening: parsed.configurationHardening || [],
        };
      }
    } catch (err: any) {
      console.warn('Gemini 3.8 Flash remediation generation warning, switching to deterministic fallback:', err.message);
    }
  }

  // Fallback: Deterministic enterprise rule-based remediation engine
  return generateDeterministicRemediationPlan(vulnerabilities, targetHost, sensitivity);
}

/**
 * Deterministic, robust fallback mitigation generator ensuring the Remediation Guide
 * functions reliably and immediately even without network/API keys.
 */
function generateDeterministicRemediationPlan(
  vulnerabilities: VulnerabilityInput[],
  targetHost: string,
  sensitivity: string
): RemediationGuideResponse {
  const hasCritical = vulnerabilities.some(v => v.severity === 'Critical' || v.executionDetected);
  const hasHigh = vulnerabilities.some(v => v.severity === 'High');
  const hasWafBypass = vulnerabilities.some(v => !v.wafBlocked && (v.executionDetected || v.severity === 'High'));

  const overallRiskLevel: 'Critical' | 'High' | 'Medium' | 'Low' = 
    hasCritical ? 'Critical' : hasHigh ? 'High' : vulnerabilities.length > 0 ? 'Medium' : 'Low';

  const actionPlan: ActionPlanStep[] = [
    {
      stepNumber: 1,
      phase: 'Immediate Mitigation (0-24h)',
      title: 'Deploy WAF Virtual Patching Filters',
      action: 'Apply ModSecurity Core Rule Set (CRS) or Cloudflare WAF block rules to immediately intercept malicious shell injection tokens, PHP eval wrappers, and dangerous query characters at the perimeter.',
      effort: 'Low',
      impact: 'Critical',
    },
    {
      stepNumber: 2,
      phase: 'Immediate Mitigation (0-24h)',
      title: 'Restrict High-Risk PHP Functions in Environment',
      action: 'Update php.ini disable_functions to prohibit exec, passthru, shell_exec, system, proc_open, and popen across web-facing worker pools.',
      effort: 'Low',
      impact: 'Critical',
    },
    {
      stepNumber: 3,
      phase: 'Permanent Remediation (1-7d)',
      title: 'Implement Strict Input Whitelisting & AST Parameter Validation',
      action: 'Replace direct dynamic evaluation and string concatenation with strict type-enforced allow-lists, regex patterns, and parameterized query builders.',
      effort: 'Medium',
      impact: 'High',
    },
    {
      stepNumber: 4,
      phase: 'Permanent Remediation (1-7d)',
      title: 'Isolate Web Application Execution Sandbox',
      action: 'Configure containerized execution with read-only root filesystems, drop non-root user capabilities (CAP_SYS_ADMIN), and isolate temporary upload directories.',
      effort: 'Medium',
      impact: 'High',
    },
    {
      stepNumber: 5,
      phase: 'Hardening & Continuous Monitoring',
      title: 'Establish Continuous Regression Auditing & SIEM Alerts',
      action: 'Incorporate automated CI/CD security probes into release pipelines and configure real-time alert triggers for 403/500 spikes and canary payload alerts in access logs.',
      effort: 'High',
      impact: 'Medium',
    },
  ];

  const mitigations: VulnerabilityMitigationItem[] = vulnerabilities.map((v, idx) => {
    const isExec = v.executionDetected || v.severity === 'Critical';
    const isSql = /sql/i.test(v.matchedSignature || '') || /sql/i.test(v.verdict || '');
    const isTraversal = /passwd|traversal/i.test(v.matchedSignature || '');
    
    let vulnType = isExec ? 'Remote Code Execution (RCE) / Arbitrary Code Evaluation' :
                   isSql ? 'SQL Injection / Database Syntax Leakage' :
                   isTraversal ? 'Local File Inclusion / Directory Traversal' :
                   'Unsanitized Parameter Reflection & WAF Filter Evasion';

    let cveRef = isExec ? 'CWE-94 / CWE-78' : isSql ? 'CWE-89' : isTraversal ? 'CWE-22' : 'CWE-20';

    let rootCause = isExec 
      ? `Untrusted parameter '${v.paramName || 'cmd'}' is evaluated directly via dynamic language construct without cryptographic token or whitelist verification.`
      : isSql
      ? `Dynamic SQL query construction allows injection of SQL operators into the database interpreter.`
      : `User input passed to HTTP request without strict character allow-listing, triggering reflection or parser anomalies.`;

    let immediateWorkaround = isExec
      ? `Reject any request where parameter '${v.paramName || 'cmd'}' contains semicolons, pipes, backticks, or base64 decoding strings via WAF rule.`
      : `Enforce HTTP 403 on parameter '${v.paramName || 'id'}' when containing single quotes, double dashes, or UNION tokens.`;

    let permanentFix = isExec
      ? `Refactor logic to eliminate dynamic eval() or shell execution. Use an explicit enumeration/dispatch table with mapped command IDs.`
      : `Migrate database queries to PDO prepared statements with strict parameter binding (:param).`;

    let codeFix = isExec
      ? {
          language: 'php',
          title: 'Secure Parameter Dispatch Allow-list (PHP)',
          code: `// Secure parameter handling: Avoid dynamic execution completely\n$allowedActions = ['status', 'health', 'version'];\n$action = filter_input(INPUT_GET, '${v.paramName || 'action'}', FILTER_SANITIZE_SPECIAL_CHARS);\n\nif (!in_array($action, $allowedActions, true)) {\n    http_response_code(400);\n    exit(json_encode(['error' => 'Invalid action requested']));\n}\n\n// Safe deterministic handler execution\n$controller->handleAction($action);`,
        }
      : {
          language: 'nginx',
          title: 'Nginx Virtual Patching Filter',
          code: 'location / {\n    # Reject requests with shell metacharacters and eval patterns\n    if ($query_string ~* "(;|\\||`|eval\\(|base64_decode|system\\()") {\n        return 403;\n    }\n    try_files $uri $uri/ /index.php?$query_string;\n}',
        };

    return {
      id: `mitig-${idx + 1}`,
      targetUrl: v.targetUrl,
      severity: v.severity,
      vulnerabilityType: vulnType,
      cveReference: cveRef,
      rootCause,
      immediateWorkaround,
      permanentFix,
      verificationCheck: `curl -i -s -k "${v.targetUrl}${v.targetUrl.includes('?') ? '&' : '?'}${v.paramName || 'test'}=canary_verify" | grep -E "WAF_CANARY|uid="| wc -l # Should return 0`,
      codeSnippet: codeFix,
    };
  });

  const wafRules: WafRuleItem[] = [
    {
      id: 'waf-modsec-1',
      system: 'ModSecurity (CRS)',
      title: 'Rule 932100: Remote Command Execution Block',
      description: 'CRS rule inspecting URI, Query String, and Request Body for shell execution tokens and evaluation wrappers.',
      rule: `SecRule ARGS|REQUEST_HEADERS|REQUEST_COOKIES "@rx (?:\\b(?:system|exec|passthru|shell_exec|eval|base64_decode|assert)\\s*\\(|uid=\\d+)" \\\n    "id:2000001,phase:2,deny,status:403,log,msg:'NetSec Shield: Remote Code Execution / Dynamic Evaluator Attempt Blocked'"`
    },
    {
      id: 'waf-nginx-1',
      system: 'Nginx Ingress / Conf',
      title: 'Nginx Parameter Filtering & Buffer Hardening',
      description: 'Edge filter preventing shell injection characters and script evasion wrappers in query parameters.',
      rule: 'if ($query_string ~* "(base64_decode|var_dump|eval\\(|\\${IFS}|system\\()") {\n    return 403 "Forbidden: Security Policy Block #4092";\n}'
    },
    {
      id: 'waf-cf-1',
      system: 'Cloudflare WAF Expression',
      title: 'Cloudflare Custom Rule Expression',
      description: 'Custom WAF filter rule deployed to edge zones for immediate zero-day virtual patching.',
      rule: '(http.request.uri.query contains "eval(" or http.request.uri.query contains "base64_decode" or http.request.uri.query contains "${IFS}" or http.request.uri.query contains "system(")'
    },
    {
      id: 'waf-apache-1',
      system: 'Apache .htaccess',
      title: 'Apache Mod_Rewrite Emergency Shield',
      description: 'Direct .htaccess rewrite directives blocking dangerous execution tokens at the web server root.',
      rule: '<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{QUERY_STRING} (eval\\(|base64_decode|passthru|shell_exec|system\\() [NC,OR]\nRewriteCond %{QUERY_STRING} (\\${IFS}|/etc/passwd) [NC]\nRewriteRule .* - [F,L]\n</IfModule>'
    }
  ];

  const hardening: HardeningItem[] = [
    {
      category: 'PHP Runtime Hardening',
      title: 'php.ini disable_functions Directive',
      description: 'Permanently disables dangerous POSIX, execution, and process-spawning functions across the PHP interpreter.',
      snippet: `disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source\nallow_url_fopen = Off\nallow_url_include = Off\ndisplay_errors = Off\nexpose_php = Off`,
    },
    {
      category: 'HTTP Security Headers',
      title: 'Defense-In-Depth Security Headers',
      description: 'Enforces Content Security Policy, strict origin policies, and X-Content-Type protections.',
      snippet: `Header set X-Content-Type-Options "nosniff"\nHeader set X-Frame-Options "DENY"\nHeader set Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none';"\nHeader set Referrer-Policy "strict-origin-when-cross-origin"`,
    },
    {
      category: 'Container / Process Isolation',
      title: 'Linux Least-Privilege Capabilities',
      description: 'Drops unnecessary Linux kernel capabilities and mounts sensitive directories as read-only.',
      snippet: `# Docker security profile\nsecurity_opt:\n  - no-new-privileges:true\nread_only: true\ntmpfs:\n  - /tmp:rw,noexec,nosuid\nuser: "10001:10001"`,
    },
  ];

  return {
    success: true,
    generatedWithAi: false,
    modelUsed: 'SecOps Heuristic Mitigation Engine (Local Fallback)',
    timestamp: new Date().toISOString(),
    overallRiskLevel,
    executiveSummary: `Audit of ${targetHost} conducted in ${sensitivity.toUpperCase()} mode identified ${vulnerabilities.length} security finding(s). The risk level is assessed as ${overallRiskLevel.toUpperCase()}. Immediate deployment of perimeter virtual patching and parameter sanitization is advised to prevent exploitation.`,
    immediatePriorities: [
      'Deploy ModSecurity or Cloudflare WAF block rules to neutralize active attack payloads at perimeter.',
      'Audit and lock down PHP execution runtime via disable_functions directive in php.ini.',
      'Refactor vulnerable input parameters to use strict allow-lists and parameterized calls.',
      'Verify fix by re-running non-destructive canary probes via NetSec Vulnerability Scanner.',
    ],
    actionPlan,
    vulnerabilityMitigations: mitigations,
    firewallWafRules: wafRules,
    configurationHardening: hardening,
  };
}
