import React, { useState } from 'react';
import { apiClient } from '../utils/api';
import { Globe, Loader2, Play, ShieldCheck, ShieldAlert, ShieldX, Info, AlertTriangle } from 'lucide-react';
import { isValidUrl, isValidHostname } from '../utils/validation';
import XssVulnerabilityAssessment from './XssVulnerabilityAssessment';

const SECURITY_HEADERS_INFO: Record<string, { purpose: string, recommended: string }> = {
  'strict-transport-security': {
    purpose: 'Enforces secure (HTTP over SSL/TLS) connections to the server.',
    recommended: 'max-age=31536000; includeSubDomains; preload'
  },
  'content-security-policy': {
    purpose: 'Prevents cross-site scripting (XSS), clickjacking, and other code injection attacks by specifying allowed content sources.',
    recommended: "default-src 'self'; (customize based on app needs)"
  },
  'x-frame-options': {
    purpose: 'Protects against clickjacking by controlling whether the site can be framed.',
    recommended: 'DENY or SAMEORIGIN'
  },
  'x-content-type-options': {
    purpose: 'Prevents MIME-sniffing, forcing the browser to stick with the declared content-type.',
    recommended: 'nosniff'
  },
  'referrer-policy': {
    purpose: 'Controls how much referrer information (sent via the Referer header) should be included with requests.',
    recommended: 'strict-origin-when-cross-origin'
  },
  'permissions-policy': {
    purpose: 'Allows fine-grained control over which browser features and APIs can be used.',
    recommended: 'geolocation=(), microphone=(), camera=() (restrict unused features)'
  },
  'x-xss-protection': {
    purpose: 'Stops pages from loading when they detect reflected cross-site scripting (XSS) attacks. (Largely superseded by CSP but still good for older browsers).',
    recommended: '1; mode=block'
  },
  'cross-origin-embedder-policy': {
    purpose: 'Prevents a document from loading any cross-origin resources that do not explicitly grant the document permission.',
    recommended: 'require-corp'
  },
  'cross-origin-opener-policy': {
    purpose: 'Ensures a top-level document does not share a browsing context group with cross-origin documents.',
    recommended: 'same-origin'
  },
  'cross-origin-resource-policy': {
    purpose: 'Prevents other domains from reading the response of the resources to which this header is applied.',
    recommended: 'same-origin'
  }
};

const isHeaderMisconfigured = (header: string, value: string): boolean => {
  const h = header.toLowerCase();
  const v = value.toLowerCase();
  
  if (h === 'strict-transport-security') {
    return !v.includes('max-age=') || (parseInt(v.match(/max-age=(\d+)/)?.[1] || '0') < 31536000);
  }
  if (h === 'x-frame-options') {
    return !['deny', 'sameorigin'].includes(v.trim());
  }
  if (h === 'x-content-type-options') {
    return v.trim() !== 'nosniff';
  }
  if (h === 'x-xss-protection') {
    return !v.includes('1; mode=block');
  }
  if (h === 'referrer-policy') {
    return v.includes('unsafe-url');
  }
  return false;
};

export default function WebAnalysis() {
  const [target, setTarget] = useState('https://example.com');
  const [tool, setTool] = useState('domain_categorization');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    
    if (!isValidUrl(target) && !isValidHostname(target)) {
      setError('Invalid target. Please enter a valid URL or hostname.');
      return;
    }

    setLoading(true);
    setError('');
    setResult(null);

    try {
      const vtApiKey = localStorage.getItem('vtApiKey');
      const shodanApiKey = localStorage.getItem('shodanApiKey');

      const res = await apiClient.post('/api/webanalysis', { 
        target, 
        tool,
        vtApiKey,
        shodanApiKey
      });
      setResult(res.data);
    } catch (err: any) {
      setError(err.response?.data?.error || err.message);
    } finally {
      setLoading(false);
    }
  };

  const tools = [
    { id: 'domain_categorization', name: 'Domain Categorization' },
    { id: 'http_transactions', name: 'HTTP Transactions' },
    { id: 'http_methods', name: 'HTTP Methods Query' },
    { id: 'security_headers', name: 'Security Headers' },
    { id: 'xss_scanner', name: 'XSS & Vulnerability Assessment' },
    { id: 'performance', name: 'Performance Navigation Timing' },
    { id: 'related_scans', name: 'Related Scans' },
    { id: 'security_violations', name: 'Security Violations' },
    { id: 'certificates', name: 'Certificates' },
    { id: 'subdomain_scanner', name: 'Subdomain Scanner' },
    { id: 'virustotal', name: 'VirusTotal Lookup' },
    { id: 'shodan', name: 'Shodan IP Lookup' },
  ];

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <h3 className="text-lg font-medium mb-4">Web Analysis</h3>
        <form onSubmit={handleRun} className="flex flex-col sm:flex-row gap-4">
          <div className="flex-1">
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Enter URL (e.g., https://example.com)"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              title="Target URL for web analysis"
              required
            />
          </div>
          <select
            value={tool}
            onChange={(e) => setTool(e.target.value)}
            className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
            title="Select the analysis tool to run"
          >
            {tools.map(t => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </select>
          {tool !== 'xss_scanner' && (
            <button
              type="submit"
              disabled={loading}
              className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
              title="Execute the selected analysis tool"
            >
              {loading ? <Loader2 className="animate-spin" size={18} /> : <Play size={18} />}
              Analyze
            </button>
          )}
        </form>
      </div>

      {tool === 'xss_scanner' && (
        <XssVulnerabilityAssessment initialTarget={target} onTargetChange={setTarget} />
      )}

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm">
          {error}
        </div>
      )}

      {result && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
          <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex justify-between items-center">
            <h4 className="font-medium text-sm text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 flex items-center gap-2">
              <ShieldCheck size={16} />
              {tools.find(t => t.id === result.tool)?.name} Results for {result.target}
            </h4>
          </div>
          
          <div className="p-6 bg-zinc-50 dark:bg-[#0c0c0c] overflow-x-auto">
            {result.tool === 'certificates' && !result.output.error ? (
              <div className="space-y-4 text-sm">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl">
                    <h5 className="font-medium text-zinc-700 dark:text-zinc-300 mb-2">Subject</h5>
                    <pre className="font-mono text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap text-xs">
                      {JSON.stringify(result.output.subject, null, 2)}
                    </pre>
                  </div>
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl">
                    <h5 className="font-medium text-zinc-700 dark:text-zinc-300 mb-2">Issuer</h5>
                    <pre className="font-mono text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap text-xs">
                      {JSON.stringify(result.output.issuer, null, 2)}
                    </pre>
                  </div>
                </div>
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl space-y-3">
                  <div className="flex flex-col sm:flex-row sm:justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3 gap-1">
                    <span className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400">Valid From</span>
                    <span className="font-mono text-emerald-600 dark:text-emerald-400 break-all">{result.output.valid_from}</span>
                  </div>
                  <div className="flex flex-col sm:flex-row sm:justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3 gap-1">
                    <span className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400">Valid To</span>
                    <span className="font-mono text-emerald-600 dark:text-emerald-400 break-all">{result.output.valid_to}</span>
                  </div>
                  <div className="flex flex-col sm:flex-row sm:justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3 gap-1">
                    <span className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400">Fingerprint</span>
                    <span className="font-mono text-emerald-600 dark:text-emerald-400 break-all">{result.output.fingerprint}</span>
                  </div>
                  <div className="flex flex-col sm:flex-row sm:justify-between gap-1">
                    <span className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400">Serial Number</span>
                    <span className="font-mono text-emerald-600 dark:text-emerald-400 break-all">{result.output.serialNumber}</span>
                  </div>
                </div>
              </div>
            ) : result.tool === 'security_violations' ? (
              <div className="space-y-4">
                <h5 className="font-medium text-zinc-700 dark:text-zinc-300">Security Violations Check</h5>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {Object.entries(result.output).map(([key, data]: [string, any]) => {
                    const isPass = data.status === 'Pass';
                    const title = key.split('_').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
                    return (
                      <div key={key} className={`bg-white dark:bg-zinc-900 border ${isPass ? 'border-zinc-200 dark:border-zinc-800' : 'border-red-500/30'} p-4 rounded-xl flex items-start gap-3`}>
                        <div className={`mt-0.5 ${isPass ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}`}>
                          {isPass ? <ShieldCheck size={20} /> : <ShieldAlert size={20} />}
                        </div>
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <h6 className="font-medium text-zinc-800 dark:text-zinc-200">{title}</h6>
                            <span className={`text-[10px] uppercase tracking-wider font-bold px-1.5 py-0.5 rounded ${isPass ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' : 'bg-red-500/10 text-red-600 dark:text-red-400'}`}>
                              {data.status}
                            </span>
                          </div>
                          <p className="text-sm text-zinc-500">{data.details}</p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : result.tool === 'subdomain_scanner' && result.output.subdomains ? (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h5 className="font-medium text-zinc-700 dark:text-zinc-300">Discovered Subdomains</h5>
                  <span className="bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 px-2 py-1 rounded text-xs font-medium">
                    {result.output.subdomains.length} found
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                  {result.output.subdomains.map((sub: any, i: number) => (
                    <div key={i} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl flex flex-col gap-1">
                      <span className="font-mono text-emerald-600 dark:text-emerald-400 text-sm break-all">{sub.domain}</span>
                      {sub.ip && <span className="text-xs text-zinc-500 font-mono">{sub.ip}</span>}
                    </div>
                  ))}
                </div>
                {result.output.note && (
                  <p className="text-xs text-zinc-500 italic mt-4">{result.output.note}</p>
                )}
              </div>
            ) : result.tool === 'security_headers' && result.output.found ? (
              <div className="space-y-6">
                <div className="space-y-3">
                  <h5 className="font-medium text-emerald-600 dark:text-emerald-400 flex items-center gap-2">
                    <ShieldCheck size={16} /> Present Headers
                  </h5>
                  {Object.keys(result.output.found).length > 0 ? (
                    <div className="grid gap-3">
                      {Object.entries(result.output.found).map(([header, value]) => {
                        const info = SECURITY_HEADERS_INFO[header.toLowerCase()];
                        const misconfigured = isHeaderMisconfigured(header, value as string);
                        return (
                        <div key={header} className={`bg-white dark:bg-zinc-900 border ${misconfigured ? 'border-amber-500/50' : 'border-zinc-200 dark:border-zinc-800'} p-4 rounded-xl group relative`}>
                          <div className="flex items-center justify-between mb-1">
                            <div className="flex items-center gap-2">
                              {misconfigured && <AlertTriangle size={14} className="text-amber-500" />}
                              <div className={`font-medium ${misconfigured ? 'text-amber-600 dark:text-amber-500' : 'text-zinc-800 dark:text-zinc-200'}`}>{header}</div>
                            </div>
                            {info && (
                              <div className="text-zinc-400 hover:text-emerald-500 cursor-help transition-colors">
                                <Info size={16} />
                                <div className="absolute right-0 top-full mt-2 w-72 p-3 bg-zinc-800 text-zinc-200 text-xs rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-10 border border-zinc-700">
                                  <div className="font-semibold text-emerald-400 mb-1">Purpose</div>
                                  <p className="mb-2 leading-relaxed">{info.purpose}</p>
                                  <div className="font-semibold text-emerald-400 mb-1">Recommended</div>
                                  <code className="bg-zinc-900 px-1 py-0.5 rounded text-zinc-300 break-all">{info.recommended}</code>
                                  {misconfigured && (
                                    <div className="mt-2 text-amber-400 font-medium">
                                      Warning: Value may be misconfigured based on best practices.
                                    </div>
                                  )}
                                </div>
                              </div>
                            )}
                          </div>
                          <div className={`font-mono text-xs break-all ${misconfigured ? 'text-amber-600/80 dark:text-amber-500/80' : 'text-zinc-500'}`}>{value as string}</div>
                        </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="text-sm text-zinc-500 italic">No common security headers found.</div>
                  )}
                </div>
                
                <div className="space-y-3">
                  <h5 className="font-medium text-red-600 dark:text-red-400 flex items-center gap-2">
                    <ShieldAlert size={16} /> Missing Headers
                  </h5>
                  {result.output.missing.length > 0 ? (
                    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                      {result.output.missing.map((header: string) => {
                        const info = SECURITY_HEADERS_INFO[header.toLowerCase()];
                        return (
                        <div key={header} className="bg-red-500/5 border border-red-500/10 p-3 rounded-xl flex items-center justify-between gap-2 group relative">
                          <div className="flex items-center gap-2">
                            <ShieldX size={14} className="text-red-600 dark:text-red-400/50" />
                            <div className="font-medium text-red-600 dark:text-red-400 text-sm">{header}</div>
                          </div>
                          {info && (
                            <div className="text-red-400 hover:text-red-600 cursor-help transition-colors">
                              <Info size={14} />
                              <div className="absolute right-0 top-full mt-2 w-72 p-3 bg-zinc-800 text-zinc-200 text-xs rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-10 border border-zinc-700">
                                <div className="font-semibold text-emerald-400 mb-1">Purpose</div>
                                <p className="mb-2 leading-relaxed">{info.purpose}</p>
                                <div className="font-semibold text-emerald-400 mb-1">Recommended</div>
                                <code className="bg-zinc-900 px-1 py-0.5 rounded text-zinc-300 break-all">{info.recommended}</code>
                              </div>
                            </div>
                          )}
                        </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="text-sm text-zinc-500 italic">All common security headers are present.</div>
                  )}
                </div>
              </div>
            ) : result.tool === 'virustotal' ? (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h5 className="font-medium text-zinc-700 dark:text-zinc-300">VirusTotal Report</h5>
                  {result.output.data?.attributes?.last_analysis_stats && (
                    <div className="flex gap-2 text-xs">
                      <span className="bg-red-500/10 text-red-600 dark:text-red-400 px-2 py-1 rounded">
                        Malicious: {result.output.data.attributes.last_analysis_stats.malicious}
                      </span>
                      <span className="bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 px-2 py-1 rounded">
                        Harmless: {result.output.data.attributes.last_analysis_stats.harmless}
                      </span>
                    </div>
                  )}
                </div>
                
                {result.output.error ? (
                  <div className="text-red-600 dark:text-red-400 text-sm">{result.output.error}</div>
                ) : (
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl space-y-3 text-sm">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <span className="text-zinc-500 block mb-1">Reputation</span>
                        <span className={`font-mono ${result.output.data?.attributes?.reputation < 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                          {result.output.data?.attributes?.reputation || 0}
                        </span>
                      </div>
                      <div>
                        <span className="text-zinc-500 block mb-1">Last Analysis Date</span>
                        <span className="font-mono text-zinc-700 dark:text-zinc-300">
                          {result.output.data?.attributes?.last_analysis_date 
                            ? new Date(result.output.data.attributes.last_analysis_date * 1000).toLocaleString() 
                            : 'N/A'}
                        </span>
                      </div>
                    </div>
                    
                    {result.output.data?.attributes?.last_analysis_results && (
                      <div className="mt-4">
                        <h6 className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mb-2 text-xs uppercase tracking-wider">Engine Detections</h6>
                        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 max-h-60 overflow-y-auto">
                          {Object.entries(result.output.data.attributes.last_analysis_results)
                            .filter(([, val]: [string, any]) => val.category === 'malicious' || val.category === 'suspicious')
                            .map(([engine, val]: [string, any]) => (
                              <div key={engine} className="bg-red-500/5 border border-red-500/10 p-2 rounded text-xs">
                                <div className="font-medium text-red-600 dark:text-red-400">{engine}</div>
                                <div className="text-red-300/70">{val.result}</div>
                              </div>
                            ))}
                          {Object.entries(result.output.data.attributes.last_analysis_results)
                            .filter(([, val]: [string, any]) => val.category === 'malicious' || val.category === 'suspicious').length === 0 && (
                              <div className="col-span-full text-zinc-500 italic">No malicious detections found.</div>
                            )}
                        </div>
                      </div>
                    )}
                    
                    <div className="mt-4 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                      <a 
                        href={`https://www.virustotal.com/gui/domain/${result.target}`} 
                        target="_blank" 
                        rel="noopener noreferrer"
                        className="text-emerald-600 dark:text-emerald-400 hover:underline text-xs flex items-center gap-1"
                      >
                        View full report on VirusTotal <Globe size={12} />
                      </a>
                    </div>
                  </div>
                )}
              </div>
            ) : result.tool === 'shodan' ? (
              <div className="space-y-4">
                <h5 className="font-medium text-zinc-700 dark:text-zinc-300">Shodan Host Info</h5>
                {result.output.error ? (
                  <div className="text-red-600 dark:text-red-400 text-sm">{result.output.error}</div>
                ) : (
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl space-y-4 text-sm">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <span className="text-zinc-500 block mb-1">Organization</span>
                        <span className="font-mono text-zinc-700 dark:text-zinc-300">{result.output.org || 'N/A'}</span>
                      </div>
                      <div>
                        <span className="text-zinc-500 block mb-1">ISP</span>
                        <span className="font-mono text-zinc-700 dark:text-zinc-300">{result.output.isp || 'N/A'}</span>
                      </div>
                      <div>
                        <span className="text-zinc-500 block mb-1">Country</span>
                        <span className="font-mono text-zinc-700 dark:text-zinc-300">{result.output.country_name || 'N/A'}</span>
                      </div>
                      <div>
                        <span className="text-zinc-500 block mb-1">Operating System</span>
                        <span className="font-mono text-zinc-700 dark:text-zinc-300">{result.output.os || 'N/A'}</span>
                      </div>
                    </div>

                    {result.output.ports && result.output.ports.length > 0 && (
                      <div>
                        <h6 className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mb-2 text-xs uppercase tracking-wider">Open Ports</h6>
                        <div className="flex flex-wrap gap-2">
                          {result.output.ports.map((port: number) => (
                            <span key={port} className="bg-zinc-100 dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 px-2 py-1 rounded font-mono text-xs">
                              {port}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                    
                    {result.output.vulns && result.output.vulns.length > 0 && (
                      <div>
                        <h6 className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mb-2 text-xs uppercase tracking-wider">Vulnerabilities</h6>
                        <div className="flex flex-wrap gap-2">
                          {result.output.vulns.map((vuln: string) => (
                            <span key={vuln} className="bg-red-500/10 text-red-600 dark:text-red-400 px-2 py-1 rounded font-mono text-xs">
                              {vuln}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="mt-4 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                      <a 
                        href={`https://www.shodan.io/host/${result.output.ip_str}`} 
                        target="_blank" 
                        rel="noopener noreferrer"
                        className="text-emerald-600 dark:text-emerald-400 hover:underline text-xs flex items-center gap-1"
                      >
                        View full report on Shodan <Globe size={12} />
                      </a>
                    </div>
                  </div>
                )}
              </div>
            ) : result.tool === 'xss_scanner' ? (
              <XssVulnerabilityAssessment initialTarget={result.target || target} />
            ) : result.tool === 'http_transactions' ? (
              <div className="space-y-4">
                <h5 className="font-medium text-zinc-700 dark:text-zinc-300">HTTP Transactions</h5>
                <div className="space-y-3">
                  {result.output.transactions.map((tx: any, idx: number) => (
                    <div key={idx} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded uppercase ${tx.method === 'GET' ? 'bg-blue-500/10 text-blue-600' : 'bg-zinc-500/10 text-zinc-500'}`}>
                            {tx.method}
                          </span>
                          <span className={`text-xs font-mono font-medium ${tx.status >= 200 && tx.status < 300 ? 'text-emerald-600' : 'text-amber-600'}`}>
                            {tx.status}
                          </span>
                          <span className="text-xs text-zinc-400 font-mono truncate max-w-[200px] sm:max-w-md" title={tx.url}>
                            {tx.url}
                          </span>
                        </div>
                        <div className="text-[10px] text-zinc-400 font-mono">
                          {tx.time}
                        </div>
                      </div>
                      <div className="flex items-center gap-4 text-[10px] text-zinc-500 uppercase tracking-wider">
                        <span>Type: <span className="text-zinc-700 dark:text-zinc-300">{tx.type}</span></span>
                        <span>Size: <span className="text-zinc-700 dark:text-zinc-300">{tx.size}</span></span>
                      </div>
                    </div>
                  ))}
                </div>
                <p className="text-[10px] text-zinc-500 italic">{result.output.note}</p>
              </div>
            ) : result.tool === 'http_methods' ? (
              <div className="space-y-4">
                <h5 className="font-medium text-zinc-700 dark:text-zinc-300">HTTP Methods Query Results</h5>
                {result.output.error ? (
                  <div className="text-red-600 dark:text-red-400 text-sm">{result.output.error}</div>
                ) : (
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl space-y-4 text-sm">
                    {result.output.supported_methods ? (
                      <div>
                        <h6 className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mb-2 text-xs uppercase tracking-wider">Supported Methods ({result.output.source})</h6>
                        <div className="flex flex-wrap gap-2">
                          {result.output.supported_methods.map((method: string) => (
                            <span key={method} className="bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 px-2 py-1 rounded font-mono text-xs font-medium">
                              {method}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : result.output.active_probing ? (
                      <div>
                        <h6 className="text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mb-2 text-xs uppercase tracking-wider">Active Probing Results</h6>
                        <p className="text-zinc-500 text-xs mb-3">{result.output.note}</p>
                        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                          {result.output.active_probing.map((probe: any) => (
                            <div key={probe.method} className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-2 rounded flex justify-between items-center">
                              <span className="font-mono text-zinc-700 dark:text-zinc-300 text-xs font-medium">{probe.method}</span>
                              <span className={`text-xs ${probe.status >= 200 && probe.status < 300 ? 'text-emerald-600 dark:text-emerald-400' : probe.status >= 300 && probe.status < 400 ? 'text-blue-600 dark:text-blue-400' : 'text-amber-600 dark:text-amber-400'}`}>
                                {probe.status}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <div className="text-amber-600 dark:text-amber-400">{result.output.note}</div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <pre className="font-mono text-sm text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap">
                {JSON.stringify(result.output, null, 2)}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
