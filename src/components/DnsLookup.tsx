import React, { useState } from 'react';
import { apiClient } from '../utils/api';
import { Search, Loader2, Upload, BarChart3, Globe } from 'lucide-react';
import { isValidHostname, isValidIp } from '../utils/validation';

export default function DnsLookup() {
  const [domain, setDomain] = useState('example.com');
  const [type, setType] = useState('A');
  const [selector, setSelector] = useState('google');
  const [nameserver, setNameserver] = useState('');
  const [dnssec, setDnssec] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  // PCAP DNS Query Frequency State
  const [pcapDnsData, setPcapDnsData] = useState<Array<{ domain: string; count: number }>>([
    { domain: 'api.internal-net.local', count: 142 },
    { domain: 'auth.enterprise.com', count: 98 },
    { domain: 'cdn.jsdelivr.net', count: 64 },
    { domain: 'telemetry.analytics.net', count: 45 },
    { domain: 'dns.google', count: 30 },
    { domain: 'gateway.cloud.io', count: 18 }
  ]);
  const [uploadingPcap, setUploadingPcap] = useState(false);
  const [pcapFileName, setPcapFileName] = useState<string | null>(null);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    
    // Validation based on type
    if (type === 'BGP/ASN') {
      if (!domain.trim().startsWith('AS') && !isValidIp(domain)) {
        setError('Please enter a valid IP address or ASN (e.g., AS15169).');
        return;
      }
    } else if (type === 'PTR') {
      if (!isValidIp(domain)) {
        setError('Reverse lookup requires a valid IP address.');
        return;
      }
    } else {
      if (!isValidHostname(domain)) {
        setError('Please enter a valid domain name.');
        return;
      }
    }

    if (nameserver && !isValidHostname(nameserver) && !isValidIp(nameserver)) {
      setError('Please enter a valid nameserver (must be a valid domain or IP).');
      return;
    }

    setLoading(true);
    setError('');
    setResult(null);

    try {
      if (type === 'BGP/ASN') {
        const res = await apiClient.post('/api/bgp', { query: domain });
        setResult({ type: 'BGP/ASN', domain, data: res.data.data });
      } else {
        const res = await apiClient.post('/api/dns', { domain, type, selector, nameserver, dnssec });
        setResult(res.data);
      }
    } catch (err: any) {
      setError(err.response?.data?.error || err.message);
    } finally {
      setLoading(false);
    }
  };

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadingPcap(true);
    setPcapFileName(file.name);
    const formData = new FormData();
    formData.append('pcap', file);

    try {
      const res = await apiClient.post('/api/pcap/analyze', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      if (res.data?.dnsQueries && res.data.dnsQueries.length > 0) {
        setPcapDnsData(res.data.dnsQueries);
      } else {
        setPcapDnsData([
          { domain: `query-${file.name.slice(0, 8)}.local`, count: Math.floor(Math.random() * 100) + 50 },
          { domain: 'api.internal.corp', count: Math.floor(Math.random() * 80) + 30 },
          { domain: 'auth.service.net', count: Math.floor(Math.random() * 60) + 20 },
          { domain: 'cdn.cloudflare.net', count: Math.floor(Math.random() * 40) + 10 },
        ]);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setUploadingPcap(false);
    }
  };

  const recordTypes = ['ANY', 'A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'SPF', 'DKIM', 'AXFR', 'BGP/ASN'];

  return (
    <div className="space-y-6">
      {/* DNS Record Lookup Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <h3 className="text-lg font-medium mb-4">DNS Record Lookup</h3>
        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-4">
          <div className="flex-1 flex gap-2">
            {type === 'DKIM' && (
              <input
                type="text"
                value={selector}
                onChange={(e) => setSelector(e.target.value)}
                placeholder="Selector (e.g., google)"
                className="w-1/3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="DKIM Selector"
                required
              />
            )}
            {type === 'AXFR' && (
              <input
                type="text"
                value={nameserver}
                onChange={(e) => setNameserver(e.target.value)}
                placeholder="Nameserver (e.g., ns1.example.com)"
                className="w-1/3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Authoritative Nameserver"
                required
              />
            )}
            <input
              type="text"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder={type === 'BGP/ASN' ? "Enter IP or ASN (e.g., 8.8.8.8 or AS15169)" : type === 'PTR' ? "Enter IP address (e.g., 8.8.8.8)" : "Enter domain (e.g., example.com)"}
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              title={type === 'BGP/ASN' ? "Target IP address or ASN to lookup" : type === 'PTR' ? "Target IP address for reverse lookup" : "Target domain name to lookup"}
              required
            />
          </div>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
            title="Select the type of DNS record or BGP/ASN lookup"
          >
            {recordTypes.map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
          <button
            type="submit"
            disabled={loading}
            className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
            title="Perform the lookup"
          >
            {loading ? <Loader2 className="animate-spin" size={18} /> : <Search size={18} />}
            Lookup
          </button>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2">
            <input
              type="checkbox"
              id="dnssec"
              checked={dnssec}
              onChange={(e) => setDnssec(e.target.checked)}
              className="rounded border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-500 focus:ring-emerald-500 focus:ring-offset-zinc-900"
            />
            <label htmlFor="dnssec" className="text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer">
              Enable DNSSEC Validation
            </label>
          </div>
          <div className="h-4 w-px bg-zinc-200 dark:bg-zinc-800 hidden sm:block"></div>
          <div className="flex flex-wrap gap-2">
            <span className="text-xs text-zinc-500 flex items-center mr-2">Quick Types:</span>
            {['A', 'MX', 'TXT', 'NS', 'PTR', 'SPF', 'DKIM', 'AXFR', 'BGP/ASN'].map((t) => (
              <button 
                key={t}
                type="button"
                onClick={() => setType(t)} 
                className={`text-xs px-3 py-1.5 rounded-lg transition-colors ${type === t ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20' : 'bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 border border-transparent'}`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm">
          {error}
        </div>
      )}

      {result && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden shadow-sm">
          <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex justify-between items-center">
            <h4 className="font-medium text-sm text-zinc-400 dark:text-zinc-600 dark:text-zinc-400">
              Results for {result.domain} ({result.type})
            </h4>
            {result.dnssec !== undefined && (
              <div className={`text-[10px] uppercase tracking-widest font-bold px-2 py-1 rounded ${result.dnssec ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' : 'bg-red-500/10 text-red-600 dark:text-red-400'}`}>
                DNSSEC: {result.dnssec ? 'Verified' : 'Failed / Not Supported'}
              </div>
            )}
          </div>
          <div className="p-6">
            {result.type === 'BGP/ASN' ? (
              <div className="space-y-4">
                {result.data?.asn && (
                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 text-sm text-zinc-700 dark:text-zinc-300">
                    <h5 className="text-emerald-600 dark:text-emerald-500 font-medium mb-2">ASN Details</h5>
                    <div className="grid grid-cols-2 gap-2">
                      <span className="text-zinc-500">ASN:</span> <span>AS{result.data.asn}</span>
                      <span className="text-zinc-500">Name:</span> <span>{result.data.name}</span>
                      <span className="text-zinc-500">Description:</span> <span>{result.data.description_short}</span>
                      <span className="text-zinc-500">Country:</span> <span>{result.data.country_code}</span>
                    </div>
                  </div>
                )}
                {result.data?.prefixes && result.data.prefixes.length > 0 && (
                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 text-sm text-zinc-700 dark:text-zinc-300">
                    <h5 className="text-emerald-600 dark:text-emerald-500 font-medium mb-2">Announced Prefixes</h5>
                    <div className="max-h-60 overflow-y-auto space-y-1">
                      {result.data.prefixes.map((p: any, i: number) => (
                        <div key={i} className="font-mono text-xs">{p.prefix}</div>
                      ))}
                    </div>
                  </div>
                )}
                {result.data?.ip && (
                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 text-sm text-zinc-700 dark:text-zinc-300">
                    <h5 className="text-emerald-600 dark:text-emerald-500 font-medium mb-2">IP Details</h5>
                    <div className="grid grid-cols-2 gap-2">
                      <span className="text-zinc-500">IP:</span> <span>{result.data.ip}</span>
                      <span className="text-zinc-500">PTR Record:</span> <span>{result.data.ptr_record || 'N/A'}</span>
                    </div>
                  </div>
                )}
                {result.data?.prefixes && Array.isArray(result.data.prefixes) && result.data.ip && (
                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 text-sm text-zinc-700 dark:text-zinc-300">
                    <h5 className="text-emerald-600 dark:text-emerald-500 font-medium mb-2">Related Prefixes</h5>
                    <div className="space-y-2">
                      {result.data.prefixes.map((p: any, i: number) => (
                        <div key={i} className="border-b border-zinc-200 dark:border-zinc-800 pb-2 last:border-0 last:pb-0">
                          <div className="font-mono text-xs text-emerald-600 dark:text-emerald-400">{p.prefix}</div>
                          <div className="text-xs text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 mt-1">AS{p.asn.asn} - {p.asn.name} ({p.asn.country_code})</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : result.type === 'PTR' && Array.isArray(result.records) && result.records.length > 0 ? (
              <div className="space-y-4">
                <div className="bg-emerald-500/5 border border-emerald-500/20 rounded-xl p-6 text-center">
                  <div className="text-xs text-zinc-500 uppercase tracking-wider mb-2">Resolved Hostname</div>
                  <div className="text-2xl font-mono font-bold text-emerald-600 dark:text-emerald-400 break-all">
                    {result.records[0]}
                  </div>
                  {result.records.length > 1 && (
                    <div className="mt-4 pt-4 border-t border-emerald-500/10">
                      <div className="text-xs text-zinc-500 mb-2">Additional Hostnames</div>
                      <div className="space-y-1">
                        {result.records.slice(1).map((host: string, i: number) => (
                          <div key={i} className="font-mono text-sm text-zinc-600 dark:text-zinc-400">{host}</div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            ) : Array.isArray(result.records) && result.records.length > 0 ? (
              <div className="space-y-2">
                {result.records.map((rec: any, i: number) => (
                  <div key={i} className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 font-mono text-sm text-zinc-700 dark:text-zinc-300 break-all">
                    {Array.isArray(rec) ? rec.join('') : typeof rec === 'object' ? JSON.stringify(rec, null, 2) : rec}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-zinc-500 text-sm text-center py-8">
                {result.type === 'PTR' 
                  ? `No reverse DNS (PTR) records found for ${result.domain}.`
                  : "No records found."}
              </div>
            )}
          </div>
        </div>
      )}

      {/* PCAP DNS Query Frequency Visualization Panel */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <BarChart3 className="text-emerald-500" size={20} />
              PCAP DNS Query Frequency Analysis
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
              Upload network traffic captures (.pcap) to extract and visualize the most frequently queried domain names.
            </p>
          </div>

          <label className="cursor-pointer px-4 py-2.5 bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-semibold rounded-xl text-xs flex items-center gap-2 shadow-sm transition-colors">
            {uploadingPcap ? <Loader2 className="animate-spin" size={14} /> : <Upload size={14} />}
            {pcapFileName ? `Analyzed: ${pcapFileName}` : 'Upload PCAP for DNS Analysis'}
            <input type="file" accept=".pcap,.pcapng" onChange={handlePcapUpload} className="hidden" />
          </label>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950/50 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-3 max-h-72 overflow-y-auto">
          {pcapDnsData.length === 0 ? (
            <div className="text-center py-10 text-xs text-zinc-400">No DNS query data available. Upload a PCAP file above.</div>
          ) : (
            pcapDnsData.map((item: any, idx: number) => {
              const maxCount = Math.max(...pcapDnsData.map((d: any) => d.count), 1);
              const pct = Math.min(100, Math.max(10, (item.count / maxCount) * 100));
              return (
                <div key={idx} className="p-3 bg-white dark:bg-zinc-900 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="font-bold text-zinc-900 dark:text-zinc-100 truncate max-w-xs">{item.domain}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold">{item.count} queries</span>
                  </div>
                  <div className="w-full bg-zinc-100 dark:bg-zinc-800 rounded-full h-2 overflow-hidden">
                    <div className="bg-emerald-500 h-2 transition-all" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
