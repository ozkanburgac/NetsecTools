import { URL } from 'url';
import axios from 'axios';

export type XssVectorClass = 'Reflected' | 'Stored' | 'DOM' | 'CSP';
export type XssSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
export type ReflectionContext = 
  | 'HTML_BODY' 
  | 'ATTRIBUTE_QUOTED' 
  | 'ATTRIBUTE_UNQUOTED' 
  | 'EVENT_HANDLER' 
  | 'SCRIPT_BLOCK' 
  | 'HREF_SRC_URI' 
  | 'JSON_CONTEXT'
  | 'UNKNOWN';

export interface XssCharacterAudit {
  char: string;
  name: string;
  reflectedVerbatim: boolean;
  encodedEntity?: string;
  isFiltered: boolean;
}

export interface XssVulnerability {
  id: string;
  type: XssVectorClass;
  severity: XssSeverity;
  url: string;
  parameter?: string;
  context?: ReflectionContext;
  contextDescription?: string;
  evidence: string;
  canaryPayload?: string;
  triggerUrl?: string;
  snippet?: string;
  line?: number;
  remediation: string;
  characterAnalysis?: XssCharacterAudit[];
}

export interface DomSinkFinding {
  id: string;
  source: string;
  sink: string;
  severity: XssSeverity;
  snippet: string;
  line?: number;
  taintFlowLikelihood: 'High' | 'Medium' | 'Low';
  remediation: string;
}

export interface StoredXssRisk {
  id: string;
  location: string;
  riskType: string;
  severity: XssSeverity;
  formDetails?: {
    action: string;
    method: string;
    inputs: string[];
    hasCsrf: boolean;
  };
  evidence: string;
  remediation: string;
}

export interface CspEvaluation {
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  hasCsp: boolean;
  rawPolicy?: string;
  directives: Record<string, string[]>;
  strengths: string[];
  vulnerabilities: {
    severity: XssSeverity;
    issue: string;
    recommendation: string;
  }[];
  missingHeaders: string[];
  cookieSecurity: {
    httpOnlyMissing: boolean;
    secureMissing: boolean;
    sameSiteMissing: boolean;
  };
}

export interface RemediationRecipe {
  title: string;
  category: string;
  description: string;
  code: string;
  language: string;
}

export interface ScanResult {
  target: string;
  scanTime: string;
  overallScore: number; // 0 (Clean) to 100 (Extremely Vulnerable)
  overallSeverity: XssSeverity | 'Clean';
  summary: {
    reflectedCount: number;
    storedCount: number;
    domCount: number;
    cspIssuesCount: number;
    totalScannedPages: number;
  };
  crawledUrls: string[];
  vulnerabilities: XssVulnerability[];
  domFindings: DomSinkFinding[];
  storedRisks: StoredXssRisk[];
  cspEvaluation: CspEvaluation;
  remediationGuidance: RemediationRecipe[];
  error?: string;
}

const MAX_CRAWL_DEPTH = 2;
const MAX_PAGES = 8;

// Non-destructive benign diagnostic probe tokens
const CANARY_PREFIX = 'NETSEC_XSS_';
const TEST_CHARACTERS = [
  { char: '<', name: 'Open Angle Bracket' },
  { char: '>', name: 'Close Angle Bracket' },
  { char: '"', name: 'Double Quote' },
  { char: "'", name: 'Single Quote' },
  { char: '`', name: 'Backtick' },
  { char: ';', name: 'Semicolon' },
  { char: '/', name: 'Forward Slash' },
  { char: '(', name: 'Open Parenthesis' },
  { char: ')', name: 'Close Parenthesis' },
];

// Helper to normalize URLs
export const normalizeUrl = (url: string): string => {
  try {
    const u = new URL(url);
    u.hash = '';
    return u.toString();
  } catch {
    return url;
  }
};

// Crawler function: discovers pages on same hostname
async function crawl(startUrl: string, maxPages: number = MAX_PAGES): Promise<string[]> {
  const visited = new Set<string>();
  const queue: { url: string; depth: number }[] = [{ url: startUrl, depth: 0 }];
  let domain = '';
  try {
    domain = new URL(startUrl).hostname;
  } catch {
    return [startUrl];
  }
  const results: string[] = [];

  while (queue.length > 0 && results.length < maxPages) {
    const item = queue.shift();
    if (!item) break;
    const { url, depth } = item;
    const normalized = normalizeUrl(url);

    if (visited.has(normalized)) continue;
    visited.add(normalized);
    results.push(normalized);

    if (depth >= MAX_CRAWL_DEPTH) continue;

    try {
      const response = await axios.get(url, { 
        timeout: 4500, 
        validateStatus: () => true,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSec-XssAudit/3.0'
        }
      });
      if (typeof response.data !== 'string') continue;

      const linkRegex = /href=["'](https?:\/\/[^"'\s>]+|[^"'\s>]+)["']/gi;
      let match;
      while ((match = linkRegex.exec(response.data)) !== null) {
        try {
          const rawLink = match[1];
          if (rawLink.startsWith('#') || rawLink.startsWith('mailto:') || rawLink.startsWith('javascript:')) continue;
          const absoluteUrl = new URL(rawLink, url).toString();
          const targetHost = new URL(absoluteUrl).hostname;
          if (targetHost === domain && !visited.has(normalizeUrl(absoluteUrl))) {
            queue.push({ url: absoluteUrl, depth: depth + 1 });
          }
        } catch {}
      }
    } catch {
      // Ignore crawl network errors
    }
  }
  return results.length > 0 ? results : [startUrl];
}

// Determine reflection context in response body
function detectReflectionContext(html: string, index: number, probeLength: number): { context: ReflectionContext; description: string; snippet: string } {
  const windowStart = Math.max(0, index - 120);
  const windowEnd = Math.min(html.length, index + probeLength + 120);
  const snippet = html.substring(windowStart, windowEnd).replace(/\r?\n/g, ' ');

  const before = html.substring(Math.max(0, index - 500), index);
  
  // Check if inside a <script> block
  const lastScriptOpen = before.lastIndexOf('<script');
  const lastScriptClose = before.lastIndexOf('</script>');
  if (lastScriptOpen !== -1 && lastScriptOpen > lastScriptClose) {
    return {
      context: 'SCRIPT_BLOCK',
      description: 'Reflected directly inside a client-side <script> block. High risk of code execution if string quotes or template literals can be terminated.',
      snippet: `...${snippet}...`
    };
  }

  // Check if inside an HTML tag attribute
  const lastTagOpen = before.lastIndexOf('<');
  const lastTagClose = before.lastIndexOf('>');
  if (lastTagOpen !== -1 && lastTagOpen > lastTagClose) {
    const tagSubstring = before.substring(lastTagOpen);
    
    // Check if inside an event handler (onclick, onload, onerror, onmouseover, etc.)
    if (/on[a-z]+\s*=\s*["'][^"']*$/i.test(tagSubstring)) {
      return {
        context: 'EVENT_HANDLER',
        description: 'Reflected inside an inline JavaScript event handler attribute (e.g. onclick, onerror). Code runs when the event fires without requiring new tags.',
        snippet: `...${snippet}...`
      };
    }

    // Check if inside an href or src attribute
    if (/(?:href|src|action|data)\s*=\s*["'][^"']*$/i.test(tagSubstring)) {
      return {
        context: 'HREF_SRC_URI',
        description: 'Reflected inside a URL/URI attribute (href, src, action). Can lead to script execution via javascript: or data: URIs.',
        snippet: `...${snippet}...`
      };
    }

    // Check if quoted attribute
    if (/[a-zA-Z0-9_-]+\s*=\s*"[^"]*$/.test(tagSubstring) || /[a-zA-Z0-9_-]+\s*=\s*'[^']*$/.test(tagSubstring)) {
      return {
        context: 'ATTRIBUTE_QUOTED',
        description: 'Reflected inside a quoted HTML attribute value. Vulnerable if matching quotes (") or (\') are unescaped, allowing attribute breakouts.',
        snippet: `...${snippet}...`
      };
    }

    // Unquoted attribute
    if (/[a-zA-Z0-9_-]+\s*=\s*[^"'\s>]*$/.test(tagSubstring)) {
      return {
        context: 'ATTRIBUTE_UNQUOTED',
        description: 'Reflected inside an unquoted HTML attribute value. Space characters or angle brackets immediately terminate the attribute.',
        snippet: `...${snippet}...`
      };
    }
  }

  // Otherwise standard HTML body context
  return {
    context: 'HTML_BODY',
    description: 'Reflected between HTML tags in the document body. Vulnerable if angle brackets (< >) are not HTML-entity encoded.',
    snippet: `...${snippet}...`
  };
}

// Perform Reflected XSS contextual diagnostic testing
export async function auditReflectedXss(url: string): Promise<XssVulnerability[]> {
  const vulnerabilities: XssVulnerability[] = [];
  try {
    const urlObj = new URL(url);
    const params = Array.from(urlObj.searchParams.keys());

    // If no query parameters exist on the URL, test common reflection parameters
    const paramsToAudit = params.length > 0 ? params : ['q', 'search', 'query', 'name', 'keyword', 'id', 'redirect'];

    for (const param of paramsToAudit) {
      // 1. Send benign diagnostic canary string with special characters
      const randomSuffix = Math.random().toString(36).substring(2, 7);
      const testCanary = `${CANARY_PREFIX}${randomSuffix}`;
      const characterProbe = `${testCanary}_<>"'\`;/()`;

      const testUrl = new URL(url);
      testUrl.searchParams.set(param, characterProbe);
      const triggerUrl = testUrl.toString();

      try {
        const response = await axios.get(triggerUrl, {
          timeout: 5000,
          validateStatus: () => true,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSec-XssAudit/3.0'
          }
        });

        if (typeof response.data !== 'string') continue;
        const body = response.data;

        // Check if our canary reflected at all
        const canaryIndex = body.indexOf(testCanary);
        if (canaryIndex !== -1) {
          const contextInfo = detectReflectionContext(body, canaryIndex, characterProbe.length);

          // Perform character reflection analysis
          const characterAnalysis: XssCharacterAudit[] = TEST_CHARACTERS.map(item => {
            const verbatimString = `${testCanary}_${item.char}`;
            const reflectedVerbatim = body.includes(verbatimString) || body.includes(item.char);
            
            // Check HTML entity encoding
            let entity = '';
            if (item.char === '<') entity = '&lt;';
            else if (item.char === '>') entity = '&gt;';
            else if (item.char === '"') entity = '&quot;';
            else if (item.char === "'") entity = '&#39;';
            else if (item.char === '/') entity = '&#x2F;';

            const encodedFound = entity && body.includes(entity);

            return {
              char: item.char,
              name: item.name,
              reflectedVerbatim,
              encodedEntity: entity || undefined,
              isFiltered: !reflectedVerbatim || Boolean(encodedFound)
            };
          });

          // Determine severity based on context and unencoded characters
          let severity: XssSeverity = 'Low';
          let remediation = 'Ensure input is encoded appropriately for its reflection context using OWASP encoding rules.';

          const rawLtGt = body.includes(`${testCanary}_<`) || body.includes(`${testCanary}_>`);
          const rawQuote = body.includes(`${testCanary}_"`) || body.includes(`${testCanary}_'`);

          if (contextInfo.context === 'SCRIPT_BLOCK') {
            severity = rawQuote ? 'Critical' : 'High';
            remediation = 'Avoid reflecting untrusted input directly inside <script> blocks. If dynamic data is required, pass it as a secure JSON-encoded data attribute or use textContent with JSON.parse().';
          } else if (contextInfo.context === 'EVENT_HANDLER') {
            severity = 'Critical';
            remediation = 'Remove inline event handlers (onclick, onload). Attach event listeners in external JavaScript using addEventListener() and validate input against a strict whitelist.';
          } else if (contextInfo.context === 'HREF_SRC_URI') {
            severity = 'High';
            remediation = 'Validate that the URL begins with a safe protocol (https:// or http://). Disallow "javascript:", "data:", or protocol-relative ("//") URLs.';
          } else if (contextInfo.context === 'ATTRIBUTE_QUOTED' || contextInfo.context === 'ATTRIBUTE_UNQUOTED') {
            severity = rawQuote || contextInfo.context === 'ATTRIBUTE_UNQUOTED' ? 'High' : 'Medium';
            remediation = 'Always quote HTML attributes (e.g. attr="...") and HTML-entity encode quotes (&quot;, &#39;) and angle brackets.';
          } else if (contextInfo.context === 'HTML_BODY') {
            severity = rawLtGt ? 'High' : 'Low';
            remediation = 'HTML-entity encode all dynamic content inserted into the body: convert & to &amp;, < to &lt;, > to &gt;, " to &quot;, and \' to &#x27;.';
          }

          vulnerabilities.push({
            id: `refl-${param}-${randomSuffix}`,
            type: 'Reflected',
            severity,
            url,
            parameter: param,
            context: contextInfo.context,
            contextDescription: contextInfo.description,
            evidence: `Parameter '${param}' reflects into the response within ${contextInfo.context} context. ${rawLtGt ? 'Angle brackets (< >) are NOT encoded.' : 'Angle brackets appear sanitized.'}`,
            canaryPayload: characterProbe,
            triggerUrl,
            snippet: contextInfo.snippet,
            remediation,
            characterAnalysis
          });
        }
      } catch {
        // Individual probe network error, continue
      }
    }
  } catch {}
  return vulnerabilities;
}

// Static AST-like DOM Source & Sink Analyzer for JavaScript/HTML
export function analyzeDomSourcesAndSinks(code: string): DomSinkFinding[] {
  const findings: DomSinkFinding[] = [];

  const DOM_SOURCES = [
    { pattern: /location\.(search|hash|pathname|href)/g, name: 'location (search/hash/pathname/href)' },
    { pattern: /document\.(URL|documentURI|referrer|cookie)/g, name: 'document (URL/referrer/cookie)' },
    { pattern: /window\.name/g, name: 'window.name' },
    { pattern: /(?:localStorage|sessionStorage)\.getItem\([^)]+\)/g, name: 'Web Storage (localStorage/sessionStorage)' },
    { pattern: /(?:addEventListener\(['"]message['"]|\.onmessage\s*=)/g, name: 'postMessage handler (window.onmessage)' },
    { pattern: /history\.state/g, name: 'history.state' }
  ];

  const DOM_SINKS = [
    { pattern: /\.(innerHTML|outerHTML)\s*=/g, name: 'Element.innerHTML / outerHTML assignment', severity: 'High' as XssSeverity },
    { pattern: /document\.(write|writeln)\(/g, name: 'document.write() / writeln()', severity: 'Critical' as XssSeverity },
    { pattern: /\.insertAdjacentHTML\(/g, name: 'Element.insertAdjacentHTML()', severity: 'High' as XssSeverity },
    { pattern: /\beval\(/g, name: 'eval() dynamic code execution', severity: 'Critical' as XssSeverity },
    { pattern: /setTimeout\s*\(\s*[^,)]+string|setInterval\s*\(\s*[^,)]+string/g, name: 'setTimeout / setInterval string execution', severity: 'High' as XssSeverity },
    { pattern: /new\s+Function\(/g, name: 'new Function() constructor', severity: 'Critical' as XssSeverity },
    { pattern: /(?:location\.href|location\.assign|location\.replace)\s*=/g, name: 'location navigation sink', severity: 'Medium' as XssSeverity },
    { pattern: /\.setAttribute\(\s*['"](?:href|src|srcdoc)['"]/g, name: 'setAttribute(href/src/srcdoc)', severity: 'Medium' as XssSeverity },
    { pattern: /\$\([^)]+\)\.(?:html|append|prepend)\(/g, name: 'jQuery DOM injection (.html/.append)', severity: 'High' as XssSeverity },
    { pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*__html:/g, name: 'React dangerouslySetInnerHTML', severity: 'High' as XssSeverity },
    { pattern: /v-html\s*=/g, name: 'Vue v-html directive', severity: 'High' as XssSeverity }
  ];

  const lines = code.split('\n');

  // Find line occurrences of sources
  const discoveredSources: { line: number; name: string }[] = [];
  lines.forEach((lineText, idx) => {
    DOM_SOURCES.forEach(src => {
      src.pattern.lastIndex = 0;
      if (src.pattern.test(lineText)) {
        discoveredSources.push({ line: idx + 1, name: src.name });
      }
    });
  });

  // Find line occurrences of sinks
  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    DOM_SINKS.forEach((sink, sIdx) => {
      sink.pattern.lastIndex = 0;
      if (sink.pattern.test(lineText)) {
        // Check if there is a nearby source (within 15 lines) indicating high taint flow likelihood
        const nearbySource = discoveredSources.find(s => Math.abs(s.line - lineNum) <= 15);
        const taintFlowLikelihood: 'High' | 'Medium' | 'Low' = nearbySource ? 'High' : 'Medium';

        // Check if sanitizer is present nearby (e.g., DOMPurify or encodeURIComponent)
        const hasSanitizer = /DOMPurify\.sanitize|encodeURIComponent|sanitizeHtml|escapeHtml/i.test(lineText) ||
          (idx > 0 && /DOMPurify|encodeURIComponent/i.test(lines[idx - 1])) ||
          (idx < lines.length - 1 && /DOMPurify|encodeURIComponent/i.test(lines[idx + 1]));

        const effectiveSeverity: XssSeverity = hasSanitizer 
          ? 'Low' 
          : (nearbySource ? (sink.severity === 'Critical' ? 'Critical' : 'High') : sink.severity);

        const startIdx = Math.max(0, idx - 1);
        const endIdx = Math.min(lines.length, idx + 2);
        const snippet = lines.slice(startIdx, endIdx).map((l, i) => `${startIdx + i + 1}: ${l}`).join('\n');

        let remediation = `Avoid passing dynamic data to ${sink.name}. Use safe APIs like Element.textContent or HTMLElement.innerText. If HTML rendering is mandatory, sanitize with DOMPurify.sanitize(input).`;
        if (sink.name.includes('eval') || sink.name.includes('Function')) {
          remediation = 'Completely remove eval() or new Function(). Use JSON.parse() for data serialization or refactor dynamic logic into static functions.';
        } else if (sink.name.includes('location')) {
          remediation = 'Validate destination URLs against an allowlist of permitted origins. Prevent javascript: schemes by checking new URL(target).protocol.';
        }

        findings.push({
          id: `dom-sink-${lineNum}-${sIdx}`,
          source: nearbySource ? nearbySource.name : (discoveredSources[0]?.name || 'Untrusted User Input / DOM Property'),
          sink: sink.name,
          severity: effectiveSeverity,
          snippet,
          line: lineNum,
          taintFlowLikelihood,
          remediation
        });
      }
    });
  });

  return findings.slice(0, 20); // Limit output to top 20 findings
}

// Stored XSS persistent vector and input surface audit
export async function auditStoredXssSurfaces(url: string, html: string): Promise<StoredXssRisk[]> {
  const risks: StoredXssRisk[] = [];
  try {
    // 1. Identify form surfaces with textareas or input names indicating persistent storage
    const formRegex = /<form\b[^>]*>([\s\S]*?)<\/form>/gi;
    let formMatch;
    let formCount = 0;

    while ((formMatch = formRegex.exec(html)) !== null && formCount < 5) {
      formCount++;
      const formHtml = formMatch[1];
      const formTag = formMatch[0].match(/<form\b[^>]*>/i)?.[0] || '';
      const action = formTag.match(/action=["']([^"']*)["']/i)?.[1] || url;
      const method = (formTag.match(/method=["']([^"']*)["']/i)?.[1] || 'GET').toUpperCase();

      const inputNames: string[] = [];
      const inputRegex = /<input\b[^>]*name=["']([^"']+)["'][^>]*>/gi;
      let inMatch;
      while ((inMatch = inputRegex.exec(formHtml)) !== null) {
        inputNames.push(inMatch[1]);
      }

      const hasTextarea = /<textarea\b[^>]*>/i.test(formHtml);
      const hasContentEditable = /contenteditable=["']true["']/i.test(formHtml);
      const hasCsrfToken = /csrf|token|_token|authenticity_token|xsrf/i.test(formHtml);

      const persistentFieldKeywords = ['comment', 'bio', 'message', 'body', 'description', 'feedback', 'title', 'review', 'notes'];
      const hasPersistentField = hasTextarea || hasContentEditable || inputNames.some(name => 
        persistentFieldKeywords.some(keyword => name.toLowerCase().includes(keyword))
      );

      if (hasPersistentField) {
        risks.push({
          id: `stored-form-${formCount}`,
          location: `Form: ${action} (${method})`,
          riskType: 'Persistent Form Input Surface (Comments / Bio / Rich Text)',
          severity: hasCsrfToken ? 'Medium' : 'High',
          formDetails: {
            action,
            method,
            inputs: inputNames,
            hasCsrf: hasCsrfToken
          },
          evidence: `Form contains multi-line or persistent fields: [${inputNames.join(', ')}]. ${hasCsrfToken ? 'CSRF token is present.' : 'WARNING: Missing CSRF protection, enabling Stored XSS injection via CSRF.'}`,
          remediation: 'Sanitize stored inputs server-side upon ingestion with a contextual HTML sanitizer (e.g., DOMPurify for Node.js, Bleach for Python, or HTMLPurifier for PHP). Do not rely solely on client-side sanitization.'
        });
      }
    }

    // 2. Check for Rich Text Editors / WYSIWYG indicators in scripts or DOM
    const editorSignatures = [
      { name: 'Quill WYSIWYG Editor', regex: /quill(?:\.min)?\.js|\.ql-editor/i },
      { name: 'TinyMCE Editor', regex: /tinymce(?:\.min)?\.js|\.tox-tinymce/i },
      { name: 'CKEditor', regex: /ckeditor(?:\.min)?\.js|\.ck-content/i },
      { name: 'Draft.js / Slate', regex: /draft-js|slate-editor/i },
      { name: 'Summernote', regex: /summernote(?:\.min)?\.js/i }
    ];

    for (const ed of editorSignatures) {
      if (ed.regex.test(html)) {
        risks.push({
          id: `stored-editor-${ed.name.toLowerCase().replace(/[^a-z0-9]/g, '-')}`,
          location: `Client Page (${url})`,
          riskType: `Rich Text WYSIWYG Component (${ed.name})`,
          severity: 'Medium',
          evidence: `Detected ${ed.name} library. Rich text components allow users to submit formatted HTML markup, introducing high stored XSS risk if raw HTML is rendered without server-side purification.`,
          remediation: 'Configure an exhaustive tag & attribute allowlist in DOMPurify. Enforce server-side sanitization before persisting to database and use Safe HTML parsers.'
        });
      }
    }

    // 3. Check for Markdown-to-HTML parser risks
    if (/marked(?:\.min)?\.js|markdown-it|showdown(?:\.min)?\.js/i.test(html)) {
      risks.push({
        id: 'stored-markdown-parser',
        location: `Client Script (${url})`,
        riskType: 'Client-Side Markdown to HTML Rendering Engine',
        severity: 'High',
        evidence: 'Target uses a Markdown parsing library (e.g. marked, markdown-it). Markdown parsers often pass raw HTML or SVG tags through by default unless explicitly sanitized.',
        remediation: 'Chain markdown output through DOMPurify: DOMPurify.sanitize(marked.parse(markdownInput)). Set sanitize: true or disallow raw HTML in markdown parser options.'
      });
    }

    // 4. Check for Mutation XSS (mXSS) risk vectors: SVG / MathML in DOM
    if (/<svg\b[^>]*>[\s\S]*?<foreignObject/i.test(html) || /<math\b[^>]*>/i.test(html)) {
      risks.push({
        id: 'stored-mxss-namespace',
        location: 'SVG / MathML Namespace DOM Tree',
        riskType: 'Mutation XSS (mXSS) Namespace Parsing Divergence',
        severity: 'Medium',
        evidence: 'HTML contains SVG <foreignObject> or MathML tags. Differential parsing between the browser HTML parser and DOM tree mutations can bypass traditional regex filters.',
        remediation: 'Use modern DOMPurify with { USE_PROFILES: { html: true, svg: false, mathMl: false } } if mathematical or vector graphics embedding is not required.'
      });
    }
  } catch {}
  return risks;
}

// Content-Security-Policy and Defensive Header Deep Evaluation
export function evaluateCspAndHeaders(headers: Record<string, any>): CspEvaluation {
  const rawCsp = headers['content-security-policy'] || headers['Content-Security-Policy'] || '';
  const hasCsp = Boolean(rawCsp);

  const directives: Record<string, string[]> = {};
  const strengths: string[] = [];
  const vulnerabilities: { severity: XssSeverity; issue: string; recommendation: string }[] = [];
  const missingHeaders: string[] = [];

  // Parse directives
  if (hasCsp) {
    const parts = rawCsp.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const [name, ...values] = trimmed.split(/\s+/);
      directives[name.toLowerCase()] = values;
    }

    // Check script-src
    const scriptSrc = directives['script-src'] || directives['default-src'] || [];
    if (scriptSrc.includes("'unsafe-inline'")) {
      vulnerabilities.push({
        severity: 'Critical',
        issue: "script-src contains 'unsafe-inline' without nonces/hashes",
        recommendation: "Remove 'unsafe-inline'. Implement cryptographic nonces (e.g., 'nonce-random123') or SHA-256 hashes for legitimate inline scripts to block injected scripts."
      });
    } else if (scriptSrc.length > 0) {
      strengths.push("script-src forbids unapproved inline script execution ('unsafe-inline' is absent)");
    }

    if (scriptSrc.includes("'unsafe-eval'")) {
      vulnerabilities.push({
        severity: 'High',
        issue: "script-src contains 'unsafe-eval'",
        recommendation: "Remove 'unsafe-eval' to neutralize DOM-based eval(), new Function(), and setTimeout string execution vectors."
      });
    } else if (scriptSrc.length > 0) {
      strengths.push("Dynamic string evaluation (eval) is restricted by CSP");
    }

    if (scriptSrc.includes('*') || scriptSrc.includes('http:') || scriptSrc.includes('https:')) {
      vulnerabilities.push({
        severity: 'High',
        issue: 'script-src specifies broad wildcard domain (*, http:, https:)',
        recommendation: "Restrict script sources to specific trusted domains or 'self'. Avoid generic wildcards that permit script inclusion from any hosted domain."
      });
    }

    // Check object-src
    const objectSrc = directives['object-src'];
    if (!objectSrc || !objectSrc.includes("'none'")) {
      vulnerabilities.push({
        severity: 'Medium',
        issue: "object-src is not set to 'none'",
        recommendation: "Add 'object-src 'none';' to prevent malicious Flash, Java, or legacy ActiveX plugin execution."
      });
    } else {
      strengths.push("object-src is strictly restricted to 'none'");
    }

    // Check base-uri
    const baseUri = directives['base-uri'];
    if (!baseUri || baseUri.includes('*')) {
      vulnerabilities.push({
        severity: 'Medium',
        issue: "base-uri directive is missing or wildcarded",
        recommendation: "Define base-uri 'self' or 'none' to stop attackers from injecting <base href='...'> to hijack relative script path resolutions."
      });
    } else {
      strengths.push("base-uri restricts base tag hijacking");
    }

    // Check Trusted Types
    const trustedTypes = directives['require-trusted-types-for'];
    if (trustedTypes && trustedTypes.includes("'script'")) {
      strengths.push("Trusted Types enforced via require-trusted-types-for 'script'");
    }
  } else {
    vulnerabilities.push({
      severity: 'Critical',
      issue: 'Content-Security-Policy (CSP) header is completely missing',
      recommendation: "Deploy a strict Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; to eliminate entire classes of XSS attacks."
    });
    missingHeaders.push('Content-Security-Policy');
  }

  // Check X-Content-Type-Options
  const xcto = headers['x-content-type-options'] || headers['X-Content-Type-Options'];
  if (!xcto || String(xcto).toLowerCase() !== 'nosniff') {
    vulnerabilities.push({
      severity: 'Medium',
      issue: "X-Content-Type-Options: nosniff is missing or invalid",
      recommendation: "Set 'X-Content-Type-Options: nosniff' to prevent browsers from MIME-sniffing non-executable files (e.g. images, text) as executable JavaScript."
    });
    missingHeaders.push('X-Content-Type-Options');
  } else {
    strengths.push("MIME-sniffing protection enforced (X-Content-Type-Options: nosniff)");
  }

  // Check Cookie security
  const setCookie = headers['set-cookie'] || headers['Set-Cookie'];
  let httpOnlyMissing = false;
  let secureMissing = false;
  let sameSiteMissing = false;

  if (setCookie) {
    const cookieString = Array.isArray(setCookie) ? setCookie.join('; ') : String(setCookie);
    httpOnlyMissing = !/httponly/i.test(cookieString);
    secureMissing = !/secure/i.test(cookieString);
    sameSiteMissing = !/samesite=(?:lax|strict)/i.test(cookieString);

    if (httpOnlyMissing) {
      vulnerabilities.push({
        severity: 'High',
        issue: "Session cookies lack the 'HttpOnly' flag",
        recommendation: "Flag session cookies with 'HttpOnly' so client-side JavaScript cannot read document.cookie if an XSS vulnerability occurs."
      });
    } else {
      strengths.push("Cookies protected against JavaScript extraction via HttpOnly");
    }
  }

  // Calculate Policy Grade
  let grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' = 'F';
  if (!hasCsp) {
    grade = 'F';
  } else {
    const criticalCount = vulnerabilities.filter(v => v.severity === 'Critical').length;
    const highCount = vulnerabilities.filter(v => v.severity === 'High').length;
    const mediumCount = vulnerabilities.filter(v => v.severity === 'Medium').length;

    if (criticalCount === 0 && highCount === 0 && mediumCount === 0) {
      grade = 'A+';
    } else if (criticalCount === 0 && highCount === 0) {
      grade = 'A';
    } else if (criticalCount === 0 && highCount <= 1) {
      grade = 'B';
    } else if (criticalCount <= 1) {
      grade = 'C';
    } else {
      grade = 'D';
    }
  }

  return {
    grade,
    hasCsp,
    rawPolicy: rawCsp,
    directives,
    strengths,
    vulnerabilities,
    missingHeaders,
    cookieSecurity: {
      httpOnlyMissing,
      secureMissing,
      sameSiteMissing
    }
  };
}

// Generate comprehensive OWASP remediation guidance recipes
export function generateRemediationRecipes(): RemediationRecipe[] {
  return [
    {
      title: 'Contextual HTML Entity Encoding (Defense-in-Depth)',
      category: 'Reflected & Stored XSS Mitigation',
      description: 'Encode all untrusted data before inserting it into HTML body or attribute contexts. Use modern browser textContent or tested libraries.',
      language: 'javascript',
      code: `// Safe contextual encoding utility
function encodeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\\//g, '&#x2F;');
}

// Always assign to textContent, never innerHTML:
element.textContent = userSuppliedInput;`
    },
    {
      title: 'Client-Side HTML Sanitization with DOMPurify',
      category: 'DOM & Stored XSS Mitigation',
      description: 'Purify user-controlled markup (rich text, markdown preview, comments) through DOMPurify to strip dangerous tags, attributes, and protocol schemes.',
      language: 'javascript',
      code: `import DOMPurify from 'dompurify';

// Strict sanitization with tag allowlisting
const cleanHtml = DOMPurify.sanitize(userContent, {
  ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p', 'ul', 'ol', 'li', 'code', 'pre'],
  ALLOWED_ATTR: ['href', 'title', 'target'],
  ALLOW_DATA_ATTR: false
});

// In React:
<div dangerouslySetInnerHTML={{ __html: cleanHtml }} />`
    },
    {
      title: 'Strict Content Security Policy (CSP v3) Configuration',
      category: 'Comprehensive Defense & Containment',
      description: 'Enforce a strict nonce-based or hash-based CSP header on the HTTP server to neutralize inline scripts and restrict resource loading.',
      language: 'nginx',
      code: `# Nginx HTTP Response Header Configuration
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'nonce-$request_id'; object-src 'none'; base-uri 'self'; require-trusted-types-for 'script'; frame-ancestors 'none';" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;`
    },
    {
      title: 'W3C Trusted Types Policy Enforcement',
      category: 'DOM-Based XSS Prevention',
      description: 'Lock down dangerous browser DOM sinks (innerHTML, document.write) by enforcing Trusted Types policies across your JavaScript bundle.',
      language: 'javascript',
      code: `// Enable Trusted Types in your application bootstrap:
if (window.trustedTypes && window.trustedTypes.createPolicy) {
  window.trustedTypes.createPolicy('default', {
    createHTML: (string) => DOMPurify.sanitize(string, { RETURN_TRUSTED_TYPE: false }),
    createScriptURL: (string) => {
      const url = new URL(string, window.location.origin);
      if (url.origin === window.location.origin) return string;
      throw new Error('Untrusted script URL blocked: ' + string);
    }
  });
}`
    }
  ];
}

// Main comprehensive XSS assessment orchestrator
export async function scanXss(targetUrl: string): Promise<ScanResult> {
  const scanStartTime = new Date().toISOString();
  const crawledUrls: string[] = [];
  const vulnerabilities: XssVulnerability[] = [];
  const domFindings: DomSinkFinding[] = [];
  const storedRisks: StoredXssRisk[] = [];
  let cspEvaluation: CspEvaluation = {
    grade: 'F',
    hasCsp: false,
    directives: {},
    strengths: [],
    vulnerabilities: [],
    missingHeaders: [],
    cookieSecurity: { httpOnlyMissing: false, secureMissing: false, sameSiteMissing: false }
  };

  try {
    // 1. Crawl discovered pages
    const pages = await crawl(targetUrl, 5);
    crawledUrls.push(...pages);

    // 2. Fetch baseline page and evaluate CSP / Security Headers
    try {
      const baseResponse = await axios.get(targetUrl, {
        timeout: 5000,
        validateStatus: () => true,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSec-XssAudit/3.0'
        }
      });

      cspEvaluation = evaluateCspAndHeaders(baseResponse.headers);

      if (typeof baseResponse.data === 'string') {
        const baseHtml = baseResponse.data;

        // 3. Stored XSS persistent surfaces audit
        const sRisks = await auditStoredXssSurfaces(targetUrl, baseHtml);
        storedRisks.push(...sRisks);

        // 4. DOM XSS static analysis on inline scripts
        const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
        let scriptMatch;
        let scriptBlockIndex = 0;
        while ((scriptMatch = scriptRegex.exec(baseHtml)) !== null && scriptBlockIndex < 10) {
          scriptBlockIndex++;
          const scriptContent = scriptMatch[1];
          if (scriptContent.trim().length > 10) {
            const findings = analyzeDomSourcesAndSinks(scriptContent);
            domFindings.push(...findings);
          }
        }
      }
    } catch {}

    // 5. Reflected XSS active parameter audits across crawled URLs
    for (const pageUrl of pages.slice(0, 3)) {
      const reflected = await auditReflectedXss(pageUrl);
      vulnerabilities.push(...reflected);
    }

    // 6. Calculate Overall Vulnerability Score (0 to 100)
    let score = 0;
    vulnerabilities.forEach(v => {
      if (v.severity === 'Critical') score += 30;
      else if (v.severity === 'High') score += 20;
      else if (v.severity === 'Medium') score += 10;
      else score += 5;
    });

    domFindings.forEach(d => {
      if (d.severity === 'Critical') score += 25;
      else if (d.severity === 'High') score += 15;
      else if (d.severity === 'Medium') score += 8;
      else score += 3;
    });

    storedRisks.forEach(s => {
      if (s.severity === 'High') score += 15;
      else if (s.severity === 'Medium') score += 10;
      else score += 5;
    });

    if (cspEvaluation.grade === 'F') score += 20;
    else if (cspEvaluation.grade === 'D') score += 15;
    else if (cspEvaluation.grade === 'C') score += 10;

    const normalizedScore = Math.min(100, Math.max(0, score));

    let overallSeverity: XssSeverity | 'Clean' = 'Clean';
    if (normalizedScore >= 70) overallSeverity = 'Critical';
    else if (normalizedScore >= 50) overallSeverity = 'High';
    else if (normalizedScore >= 25) overallSeverity = 'Medium';
    else if (normalizedScore > 0) overallSeverity = 'Low';

    return {
      target: targetUrl,
      scanTime: scanStartTime,
      overallScore: normalizedScore,
      overallSeverity,
      summary: {
        reflectedCount: vulnerabilities.length,
        storedCount: storedRisks.length,
        domCount: domFindings.length,
        cspIssuesCount: cspEvaluation.vulnerabilities.length,
        totalScannedPages: crawledUrls.length
      },
      crawledUrls,
      vulnerabilities,
      domFindings,
      storedRisks,
      cspEvaluation,
      remediationGuidance: generateRemediationRecipes()
    };
  } catch (err: any) {
    return {
      target: targetUrl,
      scanTime: scanStartTime,
      overallScore: 0,
      overallSeverity: 'Clean',
      summary: {
        reflectedCount: 0,
        storedCount: 0,
        domCount: 0,
        cspIssuesCount: 0,
        totalScannedPages: 0
      },
      crawledUrls: [],
      vulnerabilities: [],
      domFindings: [],
      storedRisks: [],
      cspEvaluation,
      remediationGuidance: generateRemediationRecipes(),
      error: err.message || 'XSS scan execution failed'
    };
  }
}
