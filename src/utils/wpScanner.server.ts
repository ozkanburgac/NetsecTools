import axios from 'axios';

export interface WpUser {
  id: number | string;
  slug: string;
  name: string;
  sources: string[];
  isDefaultAdmin: boolean;
  isId1: boolean;
  riskLevel: 'Critical' | 'High' | 'Medium' | 'Low';
  notes: string;
  avatar?: string;
  url?: string;
  description?: string;
}

export interface WpPlugin {
  slug: string;
  name: string;
  version: string;
  location: string;
  detectionMethod: 'HTML Asset' | 'Readme Probe' | 'Direct Link';
  isOutdated?: boolean;
  readmeUrl?: string;
  vulnerabilities: any[];
}

export interface WpTheme {
  slug: string;
  name: string;
  version: string;
  author?: string;
  authorUri?: string;
  description?: string;
  isChildTheme?: boolean;
  parentTheme?: string;
  vulnerabilities: any[];
}

export interface WpAdminInterface {
  loginUrl: string;
  loginAccessible: boolean;
  loginStatusCode: number;
  isDefaultLoginPath: boolean;
  registrationOpen: boolean;
  lostPasswordAccessible: boolean;
  adminDashboardAccessible: boolean;
  adminRedirectsToLogin: boolean;
  xmlrpcStatus: 'Enabled' | 'Disabled' | 'Blocked' | 'Not Found';
  xmlrpcDetails: string;
  directoryListingEnabled: boolean;
  directoryListingPath: string;
  debugLogExposed: boolean;
  installScriptExposed: boolean;
  exposedBackups: Array<{ path: string; severity: string; description: string }>;
  securityHeaders: {
    xFrameOptions: boolean;
    contentSecurityPolicy: boolean;
    strictTransportSecurity: boolean;
    xContentTypeOptions: boolean;
    referrerPolicy: boolean;
  };
  score: number;
  rating: 'Critical' | 'Warning' | 'Good' | 'Optimal';
}

export interface WpHardeningRecommendation {
  title: string;
  category: 'Admin Security' | 'User Enumeration' | 'XML-RPC & API' | 'Sensitive Files' | 'Updates & Patches';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  description: string;
  snippet?: string;
  snippetLang?: string;
}

// Curated verified CVE database for WordPress core, plugins, and themes
const KNOWN_WP_VULNS: Array<{
  targetType: 'core' | 'plugin' | 'theme';
  targetSlug: string; // 'core' or plugin/theme slug
  affectedMaxVersion?: string; // inclusive max version or comparison helper
  title: string;
  cve: string;
  cwe?: string;
  cvss: number;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  fixed_in: string;
  description: string;
  references: string[];
}> = [
  // WordPress Core
  {
    targetType: 'core',
    targetSlug: 'core',
    affectedMaxVersion: '6.5.4',
    title: 'WordPress Core - SSRF via Template Parts',
    cve: 'CVE-2024-31210',
    cwe: 'CWE-918',
    cvss: 7.5,
    severity: 'High',
    fixed_in: '6.5.5',
    description: 'Server-Side Request Forgery vulnerability in WordPress Core template parts handling.',
    references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-31210', 'https://wordpress.org/news/category/security/']
  },
  {
    targetType: 'core',
    targetSlug: 'core',
    affectedMaxVersion: '6.4.2',
    title: 'WordPress Core - Stored XSS in Avatar Popover',
    cve: 'CVE-2024-4439',
    cwe: 'CWE-79',
    cvss: 7.2,
    severity: 'High',
    fixed_in: '6.4.3',
    description: 'Cross-Site Scripting vulnerability via user avatar popovers in WordPress administration.',
    references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-4439']
  },
  {
    targetType: 'core',
    targetSlug: 'core',
    affectedMaxVersion: '6.4.1',
    title: 'WordPress Core - Remote Code Execution via Property Injection',
    cve: 'CVE-2023-38000',
    cwe: 'CWE-502',
    cvss: 8.8,
    severity: 'High',
    fixed_in: '6.4.2',
    description: 'PHP Object Injection in WP_HTML_Token that can lead to remote code execution in conjunction with certain plugins.',
    references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-38000']
  },
  {
    targetType: 'core',
    targetSlug: 'core',
    affectedMaxVersion: '6.2.1',
    title: 'WordPress Core - Directory Traversal via wp_lang_dir',
    cve: 'CVE-2023-2745',
    cwe: 'CWE-22',
    cvss: 6.5,
    severity: 'Medium',
    fixed_in: '6.2.2',
    description: 'Directory traversal flaw allowing unauthorized translation file path resolution.',
    references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-2745']
  },
  {
    targetType: 'core',
    targetSlug: 'core',
    affectedMaxVersion: '5.8.2',
    title: 'WordPress Core - SQL Injection in WP_Query',
    cve: 'CVE-2022-21661',
    cwe: 'CWE-89',
    cvss: 8.8,
    severity: 'High',
    fixed_in: '5.8.3',
    description: 'High severity SQL injection vulnerability in WP_Query class handling.',
    references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-21661']
  },
  // Plugins
  {
    targetType: 'plugin',
    targetSlug: 'litespeed-cache',
    affectedMaxVersion: '6.3.0',
    title: 'LiteSpeed Cache - Unauthenticated Privilege Escalation to Administrator',
    cve: 'CVE-2024-28000',
    cwe: 'CWE-287',
    cvss: 9.8,
    severity: 'Critical',
    fixed_in: '6.4.0',
    description: 'Allows unauthenticated attackers to gain full WordPress administrator privileges via brute-forcing hash simulation.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-28000']
  },
  {
    targetType: 'plugin',
    targetSlug: 'really-simple-ssl',
    affectedMaxVersion: '9.1.1',
    title: 'Really Simple SSL - Two-Factor Authentication Bypass to Administrator',
    cve: 'CVE-2024-10924',
    cwe: 'CWE-306',
    cvss: 9.8,
    severity: 'Critical',
    fixed_in: '9.1.2',
    description: 'Flaw in REST API login authentication check allows remote unauthenticated attackers to log in as administrator.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-10924']
  },
  {
    targetType: 'plugin',
    targetSlug: 'elementor',
    affectedMaxVersion: '3.18.1',
    title: 'Elementor Website Builder - Remote Code Execution (RCE)',
    cve: 'CVE-2023-48777',
    cwe: 'CWE-434',
    cvss: 8.8,
    severity: 'High',
    fixed_in: '3.18.2',
    description: 'Arbitrary file upload leading to code execution via template file handling.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-48777']
  },
  {
    targetType: 'plugin',
    targetSlug: 'woocommerce',
    affectedMaxVersion: '8.7.0',
    title: 'WooCommerce - Unauthenticated Account Impersonation',
    cve: 'CVE-2023-28121',
    cwe: 'CWE-287',
    cvss: 9.8,
    severity: 'Critical',
    fixed_in: '8.8.0',
    description: 'Improper authentication validation in checkout flow allowing user impersonation.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-28121']
  },
  {
    targetType: 'plugin',
    targetSlug: 'contact-form-7',
    affectedMaxVersion: '5.3.1',
    title: 'Contact Form 7 - Unrestricted File Upload Remote Code Execution',
    cve: 'CVE-2020-35489',
    cwe: 'CWE-434',
    cvss: 9.8,
    severity: 'Critical',
    fixed_in: '5.3.2',
    description: 'Arbitrary file upload flaw that enables attackers to bypass filename sanitization and execute malicious PHP code.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-35489']
  },
  {
    targetType: 'plugin',
    targetSlug: 'wp-file-manager',
    affectedMaxVersion: '6.8',
    title: 'WP File Manager - Unauthenticated Remote Code Execution',
    cve: 'CVE-2020-25213',
    cwe: 'CWE-434',
    cvss: 9.8,
    severity: 'Critical',
    fixed_in: '6.9',
    description: 'Unauthenticated file upload endpoint in elFinder connector library.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-25213']
  },
  {
    targetType: 'plugin',
    targetSlug: 'updraftplus',
    affectedMaxVersion: '1.22.2',
    title: 'UpdraftPlus - Backup Disclosure & Privilege Escalation',
    cve: 'CVE-2022-0633',
    cwe: 'CWE-284',
    cvss: 8.5,
    severity: 'High',
    fixed_in: '1.22.3',
    description: 'Subscribers can download full database backups containing administrator credentials.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-0633']
  },
  {
    targetType: 'plugin',
    targetSlug: 'wordfence',
    affectedMaxVersion: '7.5.7',
    title: 'Wordfence Security - Stored Cross-Site Scripting (XSS)',
    cve: 'CVE-2021-24875',
    cwe: 'CWE-79',
    cvss: 6.1,
    severity: 'Medium',
    fixed_in: '7.5.8',
    description: 'Stored XSS vulnerability in live traffic logging views.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-24875']
  },
  {
    targetType: 'plugin',
    targetSlug: 'all-in-one-seo-pack',
    affectedMaxVersion: '4.1.5.2',
    title: 'All in One SEO - Authenticated SQL Injection & Privilege Escalation',
    cve: 'CVE-2021-25036',
    cwe: 'CWE-89',
    cvss: 9.9,
    severity: 'Critical',
    fixed_in: '4.1.5.3',
    description: 'Flaws in REST API endpoints allow authenticated users to execute SQL commands and escalate privileges.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-25036']
  },
  // Themes
  {
    targetType: 'theme',
    targetSlug: 'astra',
    affectedMaxVersion: '3.7.5',
    title: 'Astra Theme - Server-Side Request Forgery (SSRF)',
    cve: 'CVE-2021-24956',
    cwe: 'CWE-918',
    cvss: 7.5,
    severity: 'High',
    fixed_in: '3.7.6',
    description: 'SSRF vulnerability in starter templates import functionality.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-24956']
  },
  {
    targetType: 'theme',
    targetSlug: 'divi',
    affectedMaxVersion: '4.14.8',
    title: 'Divi Theme - Authenticated Remote Code Execution',
    cve: 'CVE-2022-29437',
    cwe: 'CWE-94',
    cvss: 8.8,
    severity: 'High',
    fixed_in: '4.14.9',
    description: 'Improper input sanitation in builder layouts leading to PHP execution.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-29437']
  }
];

// Helper to compare version numbers (e.g. 6.4.1 vs 6.4.2)
function compareVersions(v1: string, v2: string): number {
  const p1 = v1.split('.').map(n => parseInt(n, 10) || 0);
  const p2 = v2.split('.').map(n => parseInt(n, 10) || 0);
  const maxLen = Math.max(p1.length, p2.length);
  for (let i = 0; i < maxLen; i++) {
    const num1 = p1[i] || 0;
    const num2 = p2[i] || 0;
    if (num1 > num2) return 1;
    if (num1 < num2) return -1;
  }
  return 0;
}

export async function executeWordPressScan(targetInput: string, wpScanApiKey?: string) {
  const cleanInput = targetInput.trim();
  const targetUrl = cleanInput.startsWith('http://') || cleanInput.startsWith('https://') 
    ? cleanInput.replace(/\/+$/, '') 
    : `https://${cleanInput.replace(/\/+$/, '')}`;

  const client = axios.create({
    timeout: 5000,
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 NetSecTool/WordPress-Auditor',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7'
    },
    validateStatus: () => true
  });

  const results: Record<string, any> = {
    url: targetUrl,
    isWordPress: false,
    version: 'Unknown',
    isVersionExact: false,
    themes: [] as string[],
    themesDetailed: [] as WpTheme[],
    plugins: [] as string[],
    pluginsDetailed: [] as WpPlugin[],
    users: [] as Array<{ id: number | string; name: string; slug: string }>,
    adminUsers: {
      totalDisclosed: 0,
      defaultAdminFound: false,
      defaultAdminUsers: [] as string[],
      id1Disclosed: false,
      enumerationVectors: [] as string[],
      users: [] as WpUser[],
      hardeningRecommendations: [] as WpHardeningRecommendation[]
    },
    adminInterface: {
      loginUrl: `${targetUrl}/wp-login.php`,
      loginAccessible: false,
      loginStatusCode: 0,
      isDefaultLoginPath: true,
      registrationOpen: false,
      lostPasswordAccessible: false,
      adminDashboardAccessible: false,
      adminRedirectsToLogin: false,
      xmlrpcStatus: 'Not Found' as 'Enabled' | 'Disabled' | 'Blocked' | 'Not Found',
      xmlrpcDetails: 'XML-RPC endpoint was not found or was blocked.',
      directoryListingEnabled: false,
      directoryListingPath: '',
      debugLogExposed: false,
      installScriptExposed: false,
      exposedBackups: [] as Array<{ path: string; severity: string; description: string }>,
      securityHeaders: {
        xFrameOptions: false,
        contentSecurityPolicy: false,
        strictTransportSecurity: false,
        xContentTypeOptions: false,
        referrerPolicy: false
      },
      score: 100,
      rating: 'Optimal' as 'Critical' | 'Warning' | 'Good' | 'Optimal'
    },
    backups: [] as string[],
    headers: {} as Record<string, string>,
    findings: [] as Array<{ name: string; path: string; status: string; severity: string; description?: string }>,
    vulnerabilities: [] as any[],
    scanSummary: {
      scannedAt: new Date().toISOString(),
      coreOutdated: false,
      criticalVulnsCount: 0,
      highVulnsCount: 0,
      mediumVulnsCount: 0,
      lowVulnsCount: 0,
      overallPosture: 'Secure' as 'Critical Risk' | 'High Risk' | 'Moderate Risk' | 'Low Risk' | 'Secure'
    }
  };

  // 1. Fetch Main Page
  let html = '';
  try {
    const mainRes = await client.get(targetUrl, { maxRedirects: 3 });
    results.headers = {
      server: mainRes.headers['server'] || 'Unknown',
      xPoweredBy: mainRes.headers['x-powered-by'] || 'Unknown',
      contentSecurityPolicy: mainRes.headers['content-security-policy'] ? 'Configured' : 'Missing',
      xFrameOptions: mainRes.headers['x-frame-options'] || 'Missing',
      strictTransportSecurity: mainRes.headers['strict-transport-security'] ? 'Configured' : 'Missing'
    };

    // Analyze Security Headers for Admin Interface
    if (mainRes.headers['x-frame-options']) results.adminInterface.securityHeaders.xFrameOptions = true;
    if (mainRes.headers['content-security-policy']) results.adminInterface.securityHeaders.contentSecurityPolicy = true;
    if (mainRes.headers['strict-transport-security']) results.adminInterface.securityHeaders.strictTransportSecurity = true;
    if (mainRes.headers['x-content-type-options']) results.adminInterface.securityHeaders.xContentTypeOptions = true;
    if (mainRes.headers['referrer-policy']) results.adminInterface.securityHeaders.referrerPolicy = true;

    if (typeof mainRes.data === 'string') {
      html = mainRes.data;
      if (html.includes('wp-content') || html.includes('wp-includes') || html.includes('/wp-json/')) {
        results.isWordPress = true;
      }
    }
  } catch (err: any) {
    // If target fails root connection, try continuing or return error
  }

  // 2. Extract Core Version
  if (html) {
    const genMatch = html.match(/<meta name="generator" content="WordPress ([\d.]+)"/i);
    if (genMatch && genMatch[1]) {
      results.version = genMatch[1];
      results.isVersionExact = true;
      results.isWordPress = true;
      results.findings.push({
        name: 'Generator Meta Tag Version Disclosure',
        path: '/',
        status: 'Exposed',
        severity: 'Low',
        description: `WordPress version ${genMatch[1]} exposed in HTML source code.`
      });
    }
  }

  // Fallback checks for WordPress Version: /feed/, /readme.html, /license.txt
  const versionProbes = await Promise.allSettled([
    client.get(`${targetUrl}/feed/`),
    client.get(`${targetUrl}/readme.html`),
    client.get(`${targetUrl}/wp-links-opml.php`)
  ]);

  if (results.version === 'Unknown' && versionProbes[0].status === 'fulfilled') {
    const feedData = versionProbes[0].value.data;
    if (typeof feedData === 'string') {
      const feedMatch = feedData.match(/<generator>https:\/\/wordpress\.org\/\?v=([\d.]+)<\/generator>/i);
      if (feedMatch && feedMatch[1]) {
        results.version = feedMatch[1];
        results.isWordPress = true;
      }
    }
  }

  if (versionProbes[1].status === 'fulfilled') {
    const readmeData = versionProbes[1].value.data;
    if (typeof readmeData === 'string' && readmeData.includes('WordPress')) {
      results.isWordPress = true;
      const vMatch = readmeData.match(/Version ([\d.]+)/i) || readmeData.match(/WordPress ([\d.]+)/i);
      if (vMatch && vMatch[1] && results.version === 'Unknown') {
        results.version = vMatch[1];
      }
      results.findings.push({
        name: 'Exposed Readme File',
        path: '/readme.html',
        status: 'Accessible',
        severity: 'Low',
        description: 'Default WordPress readme.html is publicly readable, exposing software details.'
      });
    }
  }

  // 3. Collect Data: Admin Interface Details
  const adminProbePaths = [
    { key: 'login', path: '/wp-login.php', name: 'Login Page' },
    { key: 'admin', path: '/wp-admin/', name: 'Admin Dashboard' },
    { key: 'register', path: '/wp-login.php?action=register', name: 'User Registration' },
    { key: 'lostpw', path: '/wp-login.php?action=lostpassword', name: 'Password Reset' },
    { key: 'xmlrpc', path: '/xmlrpc.php', name: 'XML-RPC Interface' },
    { key: 'debug', path: '/wp-content/debug.log', name: 'Debug Log' },
    { key: 'install', path: '/wp-admin/install.php', name: 'Install Script' },
    { key: 'uploads', path: '/wp-content/uploads/', name: 'Uploads Directory' }
  ];

  const adminProbeResults = await Promise.allSettled(
    adminProbePaths.map(p => client.get(`${targetUrl}${p.path}`, { maxRedirects: 0 }))
  );

  adminProbePaths.forEach((probe, idx) => {
    const resItem = adminProbeResults[idx];
    if (resItem.status === 'fulfilled') {
      const resp = resItem.value;
      const status = resp.status;
      const dataStr = typeof resp.data === 'string' ? resp.data : '';

      if (probe.key === 'login') {
        results.adminInterface.loginStatusCode = status;
        if (status === 200 && (dataStr.includes('loginform') || dataStr.includes('user_login') || dataStr.includes('wp-login'))) {
          results.adminInterface.loginAccessible = true;
          results.isWordPress = true;
          results.findings.push({
            name: 'Standard Admin Login Interface Exposed',
            path: '/wp-login.php',
            status: 'Accessible',
            severity: 'Medium',
            description: 'Default /wp-login.php endpoint is reachable without IP restrictions or custom URL masking.'
          });
        } else if (status === 301 || status === 302 || status === 404) {
          results.adminInterface.isDefaultLoginPath = false;
        }
      }

      if (probe.key === 'admin') {
        if (status === 301 || status === 302) {
          results.adminInterface.adminRedirectsToLogin = true;
        } else if (status === 200) {
          results.adminInterface.adminDashboardAccessible = true;
          results.findings.push({
            name: 'Publicly Reachable Admin Dashboard',
            path: '/wp-admin/',
            status: 'Accessible',
            severity: 'High',
            description: '/wp-admin/ is returning HTTP 200 directly.'
          });
        }
      }

      if (probe.key === 'register') {
        if (status === 200 && (dataStr.includes('name="user_email"') || dataStr.includes('Register') || dataStr.includes('registerform'))) {
          results.adminInterface.registrationOpen = true;
          results.findings.push({
            name: 'Open User Registration Enabled',
            path: '/wp-login.php?action=register',
            status: 'Open to Public',
            severity: 'High',
            description: 'Anyone can register a subscriber account. Subscriber accounts frequently serve as the launchpad for authenticated privilege escalation exploits.'
          });
        }
      }

      if (probe.key === 'lostpw') {
        if (status === 200 && (dataStr.includes('lostpasswordform') || dataStr.includes('user_login'))) {
          results.adminInterface.lostPasswordAccessible = true;
        }
      }

      if (probe.key === 'xmlrpc') {
        if (status === 200 || status === 405) {
          if (dataStr.includes('XML-RPC server accepts POST requests only') || status === 405 || status === 200) {
            results.adminInterface.xmlrpcStatus = 'Enabled';
            results.adminInterface.xmlrpcDetails = 'Active. Susceptible to XML-RPC pingback DDoS amplification and multicall password brute-forcing.';
            results.findings.push({
              name: 'XML-RPC Interface Active',
              path: '/xmlrpc.php',
              status: 'Enabled',
              severity: 'High',
              description: 'XML-RPC enables legacy remote publishing. Attackers frequently abuse it for rapid password guessing (system.multicall) and amplified DDoS reflection.'
            });
          }
        } else if (status === 403) {
          results.adminInterface.xmlrpcStatus = 'Blocked';
          results.adminInterface.xmlrpcDetails = 'Blocked (HTTP 403 Forbidden).';
        }
      }

      if (probe.key === 'debug') {
        if (status === 200 && (dataStr.includes('PHP Fatal error') || dataStr.includes('PHP Notice') || dataStr.includes('WordPress database error') || dataStr.includes('['))) {
          results.adminInterface.debugLogExposed = true;
          results.findings.push({
            name: 'Sensitive Debug Log Exposed',
            path: '/wp-content/debug.log',
            status: 'Exposed',
            severity: 'Critical',
            description: 'WordPress debug.log contains internal system paths, database connection queries, and application stack traces.'
          });
        }
      }

      if (probe.key === 'install') {
        if (status === 200 && dataStr.includes('wp-admin/install.php')) {
          results.adminInterface.installScriptExposed = true;
          results.findings.push({
            name: 'Exposed Installation Script',
            path: '/wp-admin/install.php',
            status: 'Accessible',
            severity: 'Medium',
            description: '/wp-admin/install.php is exposed to visitors.'
          });
        }
      }

      if (probe.key === 'uploads') {
        if (status === 200 && (dataStr.includes('Index of /wp-content/uploads') || dataStr.includes('<title>Index of') || dataStr.includes('Parent Directory'))) {
          results.adminInterface.directoryListingEnabled = true;
          results.adminInterface.directoryListingPath = '/wp-content/uploads/';
          results.findings.push({
            name: 'Directory Indexing Enabled on Uploads',
            path: '/wp-content/uploads/',
            status: 'Directory Listing',
            severity: 'High',
            description: 'Apache/Nginx directory listing is enabled on wp-content/uploads/, allowing anyone to browse, scrape, and download private uploaded files and invoices.'
          });
        }
      }
    }
  });

  // Sensitive backup file probes
  const backupFiles = [
    { path: '/wp-config.php.bak', name: 'wp-config backup (.bak)' },
    { path: '/wp-config.php.save', name: 'wp-config backup (.save)' },
    { path: '/wp-config.php~', name: 'wp-config editor swap (~)' },
    { path: '/wp-config.txt', name: 'wp-config text copy' },
    { path: '/.env', name: 'Environment variables (.env)' }
  ];

  const backupResults = await Promise.allSettled(
    backupFiles.map(b => client.get(`${targetUrl}${b.path}`, { maxRedirects: 0 }))
  );

  backupFiles.forEach((bf, i) => {
    const res = backupResults[i];
    if (res.status === 'fulfilled' && res.value.status === 200) {
      const dataStr = typeof res.value.data === 'string' ? res.value.data : '';
      if (dataStr.includes('DB_PASSWORD') || dataStr.includes('DB_NAME') || bf.path === '/.env') {
        results.backups.push(bf.path);
        results.adminInterface.exposedBackups.push({
          path: bf.path,
          severity: 'Critical',
          description: `Database credentials and secret keys exposed in ${bf.name}.`
        });
        results.findings.push({
          name: `Critical Configuration File Exposed: ${bf.path}`,
          path: bf.path,
          status: 'Exposed',
          severity: 'Critical',
          description: 'Direct disclosure of WordPress database connection credentials and auth salts.'
        });
      }
    }
  });

  // Calculate Admin Security Posture Score (0 - 100)
  let adminScore = 100;
  if (results.adminInterface.xmlrpcStatus === 'Enabled') adminScore -= 20;
  if (results.adminInterface.registrationOpen) adminScore -= 25;
  if (results.adminInterface.debugLogExposed) adminScore -= 30;
  if (results.adminInterface.directoryListingEnabled) adminScore -= 20;
  if (results.adminInterface.loginAccessible && results.adminInterface.isDefaultLoginPath) adminScore -= 10;
  if (results.adminInterface.exposedBackups.length > 0) adminScore -= 40;
  if (!results.adminInterface.securityHeaders.xFrameOptions) adminScore -= 5;
  if (!results.adminInterface.securityHeaders.contentSecurityPolicy) adminScore -= 5;
  if (!results.adminInterface.securityHeaders.strictTransportSecurity) adminScore -= 5;

  results.adminInterface.score = Math.max(10, Math.min(100, adminScore));
  if (results.adminInterface.score < 40) results.adminInterface.rating = 'Critical';
  else if (results.adminInterface.score < 70) results.adminInterface.rating = 'Warning';
  else if (results.adminInterface.score < 90) results.adminInterface.rating = 'Good';
  else results.adminInterface.rating = 'Optimal';

  // 4. Collect Data: Admin & User Accounts (Multi-vector Enumeration)
  const usersMap = new Map<string, WpUser>();

  // Vector A: REST API /wp-json/wp/v2/users
  try {
    const restUsersRes = await client.get(`${targetUrl}/wp-json/wp/v2/users?per_page=20`);
    if (restUsersRes.status === 200 && Array.isArray(restUsersRes.data)) {
      results.adminUsers.enumerationVectors.push('REST API (/wp-json/wp/v2/users)');
      results.findings.push({
        name: 'REST API User Enumeration Active',
        path: '/wp-json/wp/v2/users',
        status: 'Accessible',
        severity: 'Medium',
        description: 'WordPress REST API exposes user account usernames, IDs, and avatars to unauthenticated visitors.'
      });

      restUsersRes.data.forEach((u: any) => {
        const slug = (u.slug || u.username || '').toLowerCase();
        if (!slug) return;
        const id = u.id || 'N/A';
        const isDefault = ['admin', 'administrator', 'root', 'webmaster', 'test'].includes(slug);
        const isId1 = Number(id) === 1;

        let risk: 'Critical' | 'High' | 'Medium' | 'Low' = 'Low';
        let notes = 'Public user account disclosed via REST API.';
        if (isDefault) {
          risk = 'Critical';
          notes = 'Default administrative username detected. High risk of targeted dictionary and credential-stuffing attacks.';
        } else if (isId1) {
          risk = 'High';
          notes = 'Primary installation account (User ID 1) disclosed. Typically holds Super Administrator privileges.';
        }

        usersMap.set(slug, {
          id,
          slug,
          name: u.name || slug,
          sources: ['WP REST API'],
          isDefaultAdmin: isDefault,
          isId1,
          riskLevel: risk,
          notes,
          avatar: u.avatar_urls?.['48'] || u.avatar_urls?.['96'] || undefined,
          url: u.url || undefined,
          description: u.description || undefined
        });
      });
    }
  } catch (e) {}

  // Vector B: Author Archive Query Redirects (/?author=1..5)
  const authorAuthorProbes = [1, 2, 3, 4, 5];
  const authorResults = await Promise.allSettled(
    authorAuthorProbes.map(authorId => client.get(`${targetUrl}/?author=${authorId}`, { maxRedirects: 0 }))
  );

  authorAuthorProbes.forEach((authorId, i) => {
    const res = authorResults[i];
    if (res.status === 'fulfilled') {
      const resp = res.value;
      if (resp.status === 301 || resp.status === 302) {
        const loc = resp.headers['location'] || '';
        const match = loc.match(/\/author\/([^/?#]+)/i);
        if (match && match[1]) {
          const slug = decodeURIComponent(match[1]).toLowerCase();
          if (!results.adminUsers.enumerationVectors.includes('Author Redirect (/?author=N)')) {
            results.adminUsers.enumerationVectors.push('Author Redirect (/?author=N)');
            results.findings.push({
              name: 'Author Parameter Redirection Enumeration',
              path: '/?author=1',
              status: 'Disclosing',
              severity: 'Medium',
              description: 'Querying /?author=N redirects to author archive URLs disclosing login usernames.'
            });
          }

          const isDefault = ['admin', 'administrator', 'root', 'webmaster'].includes(slug);
          const isId1 = authorId === 1;

          if (usersMap.has(slug)) {
            const existing = usersMap.get(slug)!;
            if (!existing.sources.includes('Author Archive Redirect')) {
              existing.sources.push('Author Archive Redirect');
            }
            if (isId1) existing.isId1 = true;
          } else {
            let risk: 'Critical' | 'High' | 'Medium' | 'Low' = isDefault ? 'Critical' : isId1 ? 'High' : 'Medium';
            usersMap.set(slug, {
              id: authorId,
              slug,
              name: slug,
              sources: ['Author Archive Redirect'],
              isDefaultAdmin: isDefault,
              isId1,
              riskLevel: risk,
              notes: isDefault 
                ? 'Default administrative account discovered through author query redirection.' 
                : isId1 
                  ? 'User ID 1 (Site Founder / Super Admin) discovered via author query redirection.'
                  : 'Account disclosed via author archive redirection.'
            });
          }
        }
      }
    }
  });

  // Vector C: Core XML Sitemap Users Enumeration
  try {
    const sitemapRes = await client.get(`${targetUrl}/wp-sitemap-users-1.xml`);
    if (sitemapRes.status === 200 && typeof sitemapRes.data === 'string') {
      const authorMatches = [...sitemapRes.data.matchAll(/<loc>.*?\/author\/([^/<]+)\/?<\/loc>/g)];
      if (authorMatches.length > 0) {
        if (!results.adminUsers.enumerationVectors.includes('XML User Sitemap (/wp-sitemap-users-1.xml)')) {
          results.adminUsers.enumerationVectors.push('XML User Sitemap (/wp-sitemap-users-1.xml)');
          results.findings.push({
            name: 'XML User Sitemap Discloses Accounts',
            path: '/wp-sitemap-users-1.xml',
            status: 'Accessible',
            severity: 'Low',
            description: 'Core WordPress user sitemap provides an automated index of all active author accounts.'
          });
        }

        authorMatches.forEach(m => {
          const slug = decodeURIComponent(m[1]).toLowerCase();
          const isDefault = ['admin', 'administrator', 'root', 'webmaster'].includes(slug);
          if (usersMap.has(slug)) {
            const existing = usersMap.get(slug)!;
            if (!existing.sources.includes('XML Sitemap')) existing.sources.push('XML Sitemap');
          } else {
            usersMap.set(slug, {
              id: 'Disclosed',
              slug,
              name: slug,
              sources: ['XML Sitemap'],
              isDefaultAdmin: isDefault,
              isId1: false,
              riskLevel: isDefault ? 'Critical' : 'Medium',
              notes: isDefault 
                ? 'Default administrator account indexed in XML sitemap.' 
                : 'Account indexed in public XML sitemap.'
            });
          }
        });
      }
    }
  } catch (e) {}

  // Vector D: RSS Feed Creators
  if (versionProbes[0].status === 'fulfilled' && typeof versionProbes[0].value.data === 'string') {
    const creatorMatches = [...versionProbes[0].value.data.matchAll(/<dc:creator><!\[CDATA\[(.*?)\]\]><\/dc:creator>/gi)];
    creatorMatches.forEach(cm => {
      const authorRaw = cm[1].trim().toLowerCase();
      if (authorRaw) {
        if (!usersMap.has(authorRaw)) {
          const isDefault = ['admin', 'administrator', 'root', 'webmaster'].includes(authorRaw);
          usersMap.set(authorRaw, {
            id: 'Feed',
            slug: authorRaw,
            name: cm[1].trim(),
            sources: ['RSS Feed Creator'],
            isDefaultAdmin: isDefault,
            isId1: false,
            riskLevel: isDefault ? 'Critical' : 'Low',
            notes: 'Author name identified from published post RSS feed.'
          });
        }
      }
    });
  }

  // Populate users & adminUsers structures
  const allUsersArray = Array.from(usersMap.values());
  results.adminUsers.users = allUsersArray;
  results.adminUsers.totalDisclosed = allUsersArray.length;
  results.adminUsers.defaultAdminUsers = allUsersArray.filter(u => u.isDefaultAdmin).map(u => u.slug);
  results.adminUsers.defaultAdminFound = results.adminUsers.defaultAdminUsers.length > 0;
  results.adminUsers.id1Disclosed = allUsersArray.some(u => u.isId1);

  // Compatible flat array for older views
  results.users = allUsersArray.map(u => ({ id: u.id, name: u.name, slug: u.slug }));

  // Generate Admin Hardening Recommendations
  const hardeningRecs: WpHardeningRecommendation[] = [];

  if (results.adminUsers.defaultAdminFound) {
    hardeningRecs.push({
      title: "Rename or Eliminate Default 'admin' Username",
      category: 'Admin Security',
      severity: 'Critical',
      description: "Default usernames ('admin', 'administrator') are the primary target for automated brute force and dictionary credential attacks. Create a new administrative account with a custom username, transfer content, and delete the default user.",
      snippet: "# In WP-CLI:\nwp user create secure_admin admin@example.com --role=administrator\nwp user delete admin --reassign=secure_admin",
      snippetLang: 'bash'
    });
  }

  if (results.adminUsers.enumerationVectors.some(v => v.includes('REST API'))) {
    hardeningRecs.push({
      title: 'Restrict REST API User Enumeration',
      category: 'User Enumeration',
      severity: 'High',
      description: 'Block unauthenticated access to /wp-json/wp/v2/users so visitors cannot enumerate registered user accounts.',
      snippet: `// Add to functions.php or a security must-use plugin:
add_filter('rest_endpoints', function($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users']);
        unset($endpoints['/wp/v2/users/(?P<id>[\\d]+)']);
    }
    return $endpoints;
});`,
      snippetLang: 'php'
    });
  }

  if (results.adminUsers.enumerationVectors.some(v => v.includes('Author Redirect'))) {
    hardeningRecs.push({
      title: 'Block Author Query String Scans (/?author=N)',
      category: 'User Enumeration',
      severity: 'Medium',
      description: 'Stop attackers from looping through /?author=1..N to uncover login slugs.',
      snippet: `# Add to .htaccess:
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteCond %{QUERY_STRING} ^author=([0-9]*) [NC]
RewriteRule .* - [F,L]
</IfModule>`,
      snippetLang: 'apache'
    });
  }

  if (results.adminInterface.xmlrpcStatus === 'Enabled') {
    hardeningRecs.push({
      title: 'Disable XML-RPC Interface',
      category: 'XML-RPC & API',
      severity: 'High',
      description: 'Unless utilizing the legacy Jetpack or mobile app without REST API, disable xmlrpc.php to prevent multicall password guessing and DDoS pingback reflection.',
      snippet: `# Add to .htaccess:
<Files xmlrpc.php>
order deny,allow
deny from all
</Files>

// Or in functions.php:
add_filter('xmlrpc_enabled', '__return_false');`,
      snippetLang: 'apache'
    });
  }

  if (results.adminInterface.directoryListingEnabled) {
    hardeningRecs.push({
      title: 'Disable Server Directory Indexing',
      category: 'Sensitive Files',
      severity: 'High',
      description: 'Prevent web servers from displaying directory listings of wp-content/uploads/ and other media folders.',
      snippet: `# Add to your root or uploads .htaccess:
Options -Indexes`,
      snippetLang: 'apache'
    });
  }

  if (results.adminInterface.registrationOpen) {
    hardeningRecs.push({
      title: 'Disable Open User Registration (Anyone Can Register)',
      category: 'Admin Security',
      severity: 'High',
      description: 'Navigate to WordPress Settings -> General -> Membership, and uncheck "Anyone can register" if this is not a public membership community.',
      snippet: `# In WP-CLI:
wp option update users_can_register 0`,
      snippetLang: 'bash'
    });
  }

  // 5. Collect Data: Themes Data Collection
  const themesFound = new Map<string, WpTheme>();

  // Extract from HTML
  if (html) {
    const invalidThemeSlugs = new Set(['css', 'js', 'images', 'assets', 'fonts', 'languages', 'vendor', 'includes', 'dist', 'src']);
    const themeMatches = [...html.matchAll(/\/wp-content\/themes\/([a-zA-Z0-9_-]+)\//g)];
    themeMatches.forEach(m => {
      const slug = m[1].toLowerCase();
      if (!slug || slug.length < 2 || invalidThemeSlugs.has(slug) || !/^[a-z0-9][a-z0-9_-]*[a-z0-9]$/i.test(slug)) {
        return;
      }
      if (!themesFound.has(slug)) {
        themesFound.set(slug, {
          slug,
          name: slug.replace(/-/g, ' ').replace(/\b\w/g, l => l.toUpperCase()),
          version: 'Detected',
          vulnerabilities: []
        });
      }
    });
  }

  // Common popular themes to check if not detected
  const topThemes = ['twentytwentyfour', 'twentytwentythree', 'twentytwentytwo', 'astra', 'hello-elementor', 'generatepress', 'divi', 'oceanwp', 'neve'];
  const themeProbes = Array.from(new Set([...Array.from(themesFound.keys()), ...topThemes.slice(0, 5)]));

  const themeStyleResults = await Promise.allSettled(
    themeProbes.map(ts => client.get(`${targetUrl}/wp-content/themes/${ts}/style.css`, { maxRedirects: 2 }))
  );

  themeProbes.forEach((ts, idx) => {
    const res = themeStyleResults[idx];
    if (res.status === 'fulfilled' && res.value.status === 200 && typeof res.value.data === 'string') {
      const cssData = res.value.data;
      if (cssData.includes('Theme Name:') || cssData.includes('Theme URI:')) {
        results.isWordPress = true;
        const nameMatch = cssData.match(/Theme Name:\s*(.+)/i);
        const versionMatch = cssData.match(/Version:\s*(.+)/i);
        const authorMatch = cssData.match(/Author:\s*(.+)/i);
        const authorUriMatch = cssData.match(/Author URI:\s*(.+)/i);
        const templateMatch = cssData.match(/Template:\s*(.+)/i);
        const descMatch = cssData.match(/Description:\s*(.+)/i);

        const themeName = nameMatch ? nameMatch[1].trim() : ts;
        const themeVersion = versionMatch ? versionMatch[1].trim() : 'Detected';

        themesFound.set(ts, {
          slug: ts,
          name: themeName,
          version: themeVersion,
          author: authorMatch ? authorMatch[1].trim() : undefined,
          authorUri: authorUriMatch ? authorUriMatch[1].trim() : undefined,
          description: descMatch ? descMatch[1].trim() : undefined,
          isChildTheme: !!templateMatch,
          parentTheme: templateMatch ? templateMatch[1].trim() : undefined,
          vulnerabilities: []
        });
      }
    }
  });

  results.themes = Array.from(themesFound.keys());
  results.themesDetailed = Array.from(themesFound.values());

  // 6. Collect Data: Plugins Data Collection
  const pluginsFound = new Map<string, WpPlugin>();

  // Extract from HTML scripts/styles/links
  if (html) {
    const invalidSlugs = new Set(['css', 'js', 'images', 'assets', 'fonts', 'languages', 'vendor', 'includes', 'dist', 'src']);
    const pluginMatches = [...html.matchAll(/\/wp-content\/plugins\/([a-zA-Z0-9_-]+)\//g)];
    pluginMatches.forEach(m => {
      const slug = m[1].toLowerCase();
      if (!slug || slug.length < 2 || invalidSlugs.has(slug) || !/^[a-z0-9][a-z0-9_-]*[a-z0-9]$/i.test(slug)) {
        return;
      }

      // Check nearby for version string within the same asset tag
      let version = 'Detected';
      if (m.index !== undefined) {
        const snippet = html.slice(m.index, m.index + 180);
        const verMatch = snippet.match(/[?&]ver=([0-9.]+)/i);
        if (verMatch && verMatch[1]) {
          version = verMatch[1];
        }
      }

      if (!pluginsFound.has(slug)) {
        pluginsFound.set(slug, {
          slug,
          name: slug.replace(/-/g, ' ').replace(/\b\w/g, l => l.toUpperCase()),
          version,
          location: `/wp-content/plugins/${slug}/`,
          detectionMethod: 'HTML Asset',
          vulnerabilities: []
        });
      } else if (version !== 'Detected' && pluginsFound.get(slug)!.version === 'Detected') {
        pluginsFound.get(slug)!.version = version;
      }
    });
  }

  // Top popular WordPress plugins to actively audit for presence and versions
  const candidatePlugins = [
    'woocommerce',
    'elementor',
    'contact-form-7',
    'wordpress-seo',
    'wordfence',
    'wpforms-lite',
    'litespeed-cache',
    'all-in-one-seo-pack',
    'really-simple-ssl',
    'updraftplus',
    'wp-super-cache',
    'jetpack',
    'wp-file-manager',
    'advanced-custom-fields',
    'cookie-law-info'
  ];

  // Combine already found plugins with candidate probes
  const pluginsToProbe = Array.from(new Set([...Array.from(pluginsFound.keys()), ...candidatePlugins]));

  const pluginReadmeResults = await Promise.allSettled(
    pluginsToProbe.map(slug => client.get(`${targetUrl}/wp-content/plugins/${slug}/readme.txt`, { maxRedirects: 2 }))
  );

  pluginsToProbe.forEach((slug, idx) => {
    const res = pluginReadmeResults[idx];
    if (res.status === 'fulfilled' && res.value.status === 200 && typeof res.value.data === 'string') {
      const readme = res.value.data;
      if (readme.includes('===') || readme.includes('Stable tag:') || readme.includes('Contributors:')) {
        results.isWordPress = true;
        const nameMatch = readme.match(/===\s*(.+?)\s*===/);
        const versionMatch = readme.match(/Stable tag:\s*([0-9.]+)/i);

        const pluginName = nameMatch ? nameMatch[1].trim() : slug;
        const pluginVersion = versionMatch ? versionMatch[1].trim() : 'Detected';

        pluginsFound.set(slug, {
          slug,
          name: pluginName,
          version: pluginVersion,
          location: `/wp-content/plugins/${slug}/`,
          detectionMethod: 'Readme Probe',
          readmeUrl: `${targetUrl}/wp-content/plugins/${slug}/readme.txt`,
          vulnerabilities: []
        });
      }
    }
  });

  results.plugins = Array.from(pluginsFound.keys());
  results.pluginsDetailed = Array.from(pluginsFound.values());

  // 7. Collect Data: Vulnerability Scans (Offline Database + WPScan API)
  const discoveredVulns: any[] = [];

  // Match Core Vulnerabilities against local CVE database
  if (results.version !== 'Unknown') {
    KNOWN_WP_VULNS.filter(v => v.targetType === 'core').forEach(v => {
      if (!v.affectedMaxVersion || compareVersions(results.version, v.affectedMaxVersion) <= 0) {
        discoveredVulns.push({
          title: `[Core ${results.version}] ${v.title}`,
          type: 'Core Vulnerability',
          fixed_in: v.fixed_in,
          cvss: v.cvss,
          severity: v.severity,
          cve: v.cve,
          cwe: v.cwe,
          description: v.description,
          references: {
            cve: [v.cve],
            cwe: v.cwe ? [v.cwe] : [],
            url: v.references
          }
        });
      }
    });
  }

  // Match Plugin Vulnerabilities against local CVE database
  results.pluginsDetailed.forEach(plugin => {
    KNOWN_WP_VULNS.filter(v => v.targetType === 'plugin' && v.targetSlug === plugin.slug).forEach(v => {
      const isAffected = plugin.version === 'Detected' || !v.affectedMaxVersion || compareVersions(plugin.version, v.affectedMaxVersion) <= 0;
      if (isAffected) {
        const vulnObj = {
          title: `[Plugin: ${plugin.name}] ${v.title}`,
          type: 'Plugin Vulnerability',
          component: plugin.name,
          fixed_in: v.fixed_in,
          cvss: v.cvss,
          severity: v.severity,
          cve: v.cve,
          cwe: v.cwe,
          description: v.description,
          references: {
            cve: [v.cve],
            cwe: v.cwe ? [v.cwe] : [],
            url: v.references
          }
        };
        discoveredVulns.push(vulnObj);
        plugin.vulnerabilities.push(vulnObj);
      }
    });
  });

  // Match Theme Vulnerabilities against local CVE database
  results.themesDetailed.forEach(theme => {
    KNOWN_WP_VULNS.filter(v => v.targetType === 'theme' && v.targetSlug === theme.slug).forEach(v => {
      const isAffected = theme.version === 'Detected' || !v.affectedMaxVersion || compareVersions(theme.version, v.affectedMaxVersion) <= 0;
      if (isAffected) {
        const vulnObj = {
          title: `[Theme: ${theme.name}] ${v.title}`,
          type: 'Theme Vulnerability',
          component: theme.name,
          fixed_in: v.fixed_in,
          cvss: v.cvss,
          severity: v.severity,
          cve: v.cve,
          cwe: v.cwe,
          description: v.description,
          references: {
            cve: [v.cve],
            cwe: v.cwe ? [v.cwe] : [],
            url: v.references
          }
        };
        discoveredVulns.push(vulnObj);
        theme.vulnerabilities.push(vulnObj);
      }
    });
  });

  // 8. WPScan API Integration (if API key is supplied)
  const wpKeyToUse = wpScanApiKey || process.env.WPSCAN_API_KEY;
  if (wpKeyToUse && results.isWordPress) {
    try {
      if (results.version !== 'Unknown') {
        const formattedVer = results.version.replace(/\./g, '');
        const wpRes = await client.get(`https://wpscan.com/api/v3/wordpresses/${formattedVer}`, {
          headers: { 'Authorization': `Token token=${wpKeyToUse}` },
          timeout: 4000
        });
        if (wpRes.status === 200 && wpRes.data && wpRes.data[formattedVer]?.vulnerabilities) {
          wpRes.data[formattedVer].vulnerabilities.forEach((v: any) => {
            discoveredVulns.push({
              title: `[Core ${results.version}] ${v.title}`,
              type: v.vuln_type || 'Core Vulnerability',
              fixed_in: v.fixed_in,
              references: v.references,
              cvss: v.cvss?.score || v.cvss || 7.0,
              severity: (v.cvss?.score || 7.0) >= 9 ? 'Critical' : (v.cvss?.score || 7.0) >= 7 ? 'High' : 'Medium'
            });
          });
        }
      }

      // Query plugins via WPScan API
      for (const p of results.plugins.slice(0, 8)) {
        try {
          const pRes = await client.get(`https://wpscan.com/api/v3/plugins/${p}`, {
            headers: { 'Authorization': `Token token=${wpKeyToUse}` },
            timeout: 3000
          });
          if (pRes.status === 200 && pRes.data?.[p]?.vulnerabilities) {
            pRes.data[p].vulnerabilities.forEach((v: any) => {
              discoveredVulns.push({
                title: `[Plugin: ${p}] ${v.title}`,
                type: v.vuln_type || 'Plugin Vulnerability',
                fixed_in: v.fixed_in,
                references: v.references,
                cvss: v.cvss?.score || 7.0,
                severity: (v.cvss?.score || 7.0) >= 9 ? 'Critical' : 'High'
              });
            });
          }
        } catch (e) {}
      }
    } catch (e) {}
  }

  // Deduplicate discovered vulnerabilities by title or CVE
  const seenVuln = new Set<string>();
  const uniqueVulns: any[] = [];
  discoveredVulns.forEach(v => {
    const key = v.cve || v.title;
    if (!seenVuln.has(key)) {
      seenVuln.add(key);
      uniqueVulns.push(v);
    }
  });

  results.vulnerabilities = uniqueVulns;

  // Scan Summary & Posture
  const critCount = uniqueVulns.filter(v => v.severity === 'Critical').length + (results.adminInterface.exposedBackups.length > 0 ? 1 : 0);
  const highCount = uniqueVulns.filter(v => v.severity === 'High').length + (results.adminUsers.defaultAdminFound ? 1 : 0) + (results.adminInterface.xmlrpcStatus === 'Enabled' ? 1 : 0);
  const medCount = uniqueVulns.filter(v => v.severity === 'Medium').length + (results.adminInterface.loginAccessible ? 1 : 0);
  const lowCount = uniqueVulns.filter(v => v.severity === 'Low').length;

  results.scanSummary.criticalVulnsCount = critCount;
  results.scanSummary.highVulnsCount = highCount;
  results.scanSummary.mediumVulnsCount = medCount;
  results.scanSummary.lowVulnsCount = lowCount;

  if (critCount > 0) results.scanSummary.overallPosture = 'Critical Risk';
  else if (highCount > 0) results.scanSummary.overallPosture = 'High Risk';
  else if (medCount > 0) results.scanSummary.overallPosture = 'Moderate Risk';
  else if (lowCount > 0) results.scanSummary.overallPosture = 'Low Risk';
  else results.scanSummary.overallPosture = 'Secure';

  return results;
}
