import React, { useState, useMemo } from 'react';
import {
  Search, ShieldAlert, ExternalLink, Filter, Database, Globe,
  Check, Copy, ShieldCheck, AlertTriangle, FileCode, CheckCircle2, Lock
} from 'lucide-react';

export interface CveEntry {
  cveId: string;
  vendor: string;
  product: string;
  affectedVersions: string;
  cvssScore: number;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  publishedDate: string;
  summary: string;
  nvdUrl: string;
  exploitDbUrl?: string;
  mitigation: string;
}

export const CVE_DATABASE: CveEntry[] = [
  {
    cveId: 'CVE-2023-48777',
    vendor: 'Elementor Ltd.',
    product: 'Elementor Website Builder',
    affectedVersions: '<= 3.18.1',
    cvssScore: 8.8,
    severity: 'High',
    publishedDate: '2023-11-20',
    summary: 'DOM-based Cross-Site Scripting (XSS) vulnerability via SVG file upload handlers allowing execution of arbitrary scripts.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-48777',
    exploitDbUrl: 'https://www.exploit-db.com/search?cve=2023-48777',
    mitigation: 'Upgrade Elementor plugin to version 3.18.2 or higher.'
  },
  {
    cveId: 'CVE-2023-28121',
    vendor: 'WooCommerce',
    product: 'WooCommerce E-Commerce Core',
    affectedVersions: '3.0.0 - 7.2.0',
    cvssScore: 9.8,
    severity: 'Critical',
    publishedDate: '2023-03-23',
    summary: 'Unauthenticated privilege escalation vulnerability via User-Agent header injection in order management endpoints.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-28121',
    mitigation: 'Update WooCommerce to version 7.2.1, 7.3.1, or 7.4.1.'
  },
  {
    cveId: 'CVE-2022-21661',
    vendor: 'WordPress Foundation',
    product: 'WordPress Core',
    affectedVersions: '4.7 - 5.8.2',
    cvssScore: 9.8,
    severity: 'Critical',
    publishedDate: '2022-01-06',
    summary: 'SQL injection vulnerability in WP_Query class when parsing taxonomies in database queries.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2022-21661',
    mitigation: 'Upgrade WordPress core to 5.8.3, 5.9, or higher.'
  },
  {
    cveId: 'CVE-2020-25213',
    vendor: 'mndpsingh287',
    product: 'WP File Manager',
    affectedVersions: '6.0 - 6.8',
    cvssScore: 10.0,
    severity: 'Critical',
    publishedDate: '2020-09-09',
    summary: 'Unauthenticated arbitrary file upload via connector.minimal.php allowing remote code execution (RCE).',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2020-25213',
    exploitDbUrl: 'https://www.exploit-db.com/exploits/48780',
    mitigation: 'Upgrade WP File Manager to version 6.9 or remove the plugin.'
  },
  {
    cveId: 'CVE-2021-34646',
    vendor: 'WooCommerce',
    product: 'WooCommerce Orders',
    affectedVersions: '< 5.5.1',
    cvssScore: 8.5,
    severity: 'High',
    publishedDate: '2021-08-30',
    summary: 'SQL Injection in Order Search endpoint permitting database data exfiltration.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2021-34646',
    mitigation: 'Update WooCommerce to version 5.5.1.'
  },
  {
    cveId: 'CVE-2020-35489',
    vendor: 'Takayuki Miyoshi',
    product: 'Contact Form 7',
    affectedVersions: '< 5.3.2',
    cvssScore: 8.8,
    severity: 'High',
    publishedDate: '2020-12-17',
    summary: 'Unrestricted file upload vulnerability allowing attackers to upload executable PHP files via form file inputs.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2020-35489',
    mitigation: 'Upgrade Contact Form 7 to version 5.3.2.'
  },
  {
    cveId: 'CVE-2021-44228',
    vendor: 'Apache Software Foundation',
    product: 'Log4j / Java Logging Framework',
    affectedVersions: '2.0-beta9 to 2.14.1',
    cvssScore: 10.0,
    severity: 'Critical',
    publishedDate: '2021-12-10',
    summary: 'Remote Code Execution (Log4Shell) via JNDI injection in logged headers.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
    mitigation: 'Upgrade Log4j to 2.17.1 or higher.'
  },
  {
    cveId: 'CVE-2023-40000',
    vendor: 'ServMask',
    product: 'All-in-One WP Migration',
    affectedVersions: '<= 7.77',
    cvssScore: 6.1,
    severity: 'Medium',
    publishedDate: '2023-08-18',
    summary: 'Unauthenticated Reflected Cross-Site Scripting (XSS) in migration export settings.',
    nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-40000',
    mitigation: 'Update All-in-One WP Migration to 7.78 or higher.'
  }
];

export default function CveSearchExplorer() {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const filteredCves = useMemo(() => {
    return CVE_DATABASE.filter((entry) => {
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        entry.cveId.toLowerCase().includes(q) ||
        entry.product.toLowerCase().includes(q) ||
        entry.vendor.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q);

      const matchesSev = selectedSeverity === 'ALL' || entry.severity === selectedSeverity;

      return matchesSearch && matchesSev;
    });
  }, [searchQuery, selectedSeverity]);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-gradient-to-r from-purple-950 via-zinc-900 to-indigo-950 border border-purple-500/30 rounded-2xl p-6 shadow-md">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-purple-500/20 text-purple-400 border border-purple-500/30 flex items-center gap-1">
                <Database size={13} /> NVD & CVE Reference Index
              </span>
              <span className="px-2.5 py-1 text-xs font-medium rounded-md bg-zinc-800 text-zinc-300">
                Common Vulnerabilities & Exposures Database
              </span>
            </div>
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <ShieldAlert className="text-purple-400" size={26} />
              CVE Database Explorer & Vulnerability Lookup
            </h2>
            <p className="text-xs text-zinc-300 mt-1 max-w-2xl leading-relaxed">
              Explore documented Common Vulnerabilities and Exposures (CVEs) across WordPress Cores, Plugins, Themes, MySQL, and Web Application Frameworks with CVSS v3.1 scoring and direct NVD links.
            </p>
          </div>
        </div>
      </div>

      {/* Search Bar */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 shadow-sm flex flex-col md:flex-row items-center justify-between gap-3 text-xs">
        <div className="relative w-full md:w-96">
          <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
          <input
            type="text"
            placeholder="Search CVE ID, plugin name, vendor, or keyword..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-purple-500"
          />
        </div>

        <div className="flex items-center gap-2 w-full md:w-auto">
          <Filter size={13} className="text-zinc-400" />
          <span className="text-zinc-500 dark:text-zinc-400 font-semibold">Severity:</span>
          {['ALL', 'Critical', 'High', 'Medium'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSelectedSeverity(sev)}
              className={`px-3 py-1 rounded-lg font-semibold transition-colors ${
                selectedSeverity === sev
                  ? 'bg-purple-600 text-white'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* CVE Grid Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {filteredCves.map((cve) => {
          const sevColor =
            cve.severity === 'Critical'
              ? 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30'
              : cve.severity === 'High'
              ? 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/30'
              : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30';

          return (
            <div
              key={cve.cveId}
              className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3 hover:border-purple-500/40 transition-all flex flex-col justify-between"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-extrabold font-mono text-purple-600 dark:text-purple-400">
                      {cve.cveId}
                    </span>
                    <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${sevColor}`}>
                      {cve.severity}
                    </span>
                  </div>

                  <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-mono font-bold text-zinc-600 dark:text-zinc-400">
                    CVSS {cve.cvssScore.toFixed(1)}
                  </span>
                </div>

                <div>
                  <h3 className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                    {cve.product} ({cve.vendor})
                  </h3>
                  <div className="text-[11px] font-mono text-zinc-500 mt-0.5">
                    Affected Versions: <span className="text-amber-600 dark:text-amber-400">{cve.affectedVersions}</span>
                  </div>
                </div>

                <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">
                  {cve.summary}
                </p>

                <div className="bg-purple-50/50 dark:bg-purple-950/20 p-2.5 rounded-xl border border-purple-200 dark:border-purple-900/40 text-[11px] text-purple-900 dark:text-purple-300">
                  <span className="font-bold">Recommended Mitigation:</span> {cve.mitigation}
                </div>
              </div>

              <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3 flex items-center justify-between text-[11px]">
                <span className="text-zinc-400">Published: {cve.publishedDate}</span>
                <div className="flex items-center gap-2">
                  {cve.exploitDbUrl && (
                    <a
                      href={cve.exploitDbUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-amber-600 dark:text-amber-400 hover:underline flex items-center gap-1 font-semibold"
                    >
                      Exploit-DB <ExternalLink size={10} />
                    </a>
                  )}
                  <a
                    href={cve.nvdUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1 font-bold"
                  >
                    NVD Entry <ExternalLink size={10} />
                  </a>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
