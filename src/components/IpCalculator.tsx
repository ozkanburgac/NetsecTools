import React, { useState, useEffect, useRef, useMemo } from 'react';
import { 
  Calculator, 
  Copy, 
  Check, 
  MapPin, 
  Globe, 
  Server, 
  Radio, 
  Shield, 
  ExternalLink, 
  RefreshCw, 
  Upload, 
  FileText, 
  Download, 
  Layers, 
  Search, 
  Filter, 
  Sparkles, 
  CheckCircle2, 
  X
} from 'lucide-react';
import { isValidIp } from '../utils/validation';
import { getApiUrl } from '../utils/api';
import { useToast } from './Toast';
import IpGeoWorldMap from './IpGeoWorldMap';

export interface IpGeoData {
  ip: string;
  isPrivate: boolean;
  country: string;
  countryCode: string;
  city: string;
  region: string;
  isp: string;
  asn: string;
  lat: number;
  lon: number;
  timezone: string;
  flag: string;
  provider?: string;
}

export default function IpCalculator({ initialTarget }: { initialTarget?: string | null }) {
  const { showToast } = useToast();

  const [activeTab, setActiveTab] = useState<'single' | 'batch'>('single');

  // Single IP & Subnet State
  const [ip, setIp] = useState(initialTarget || '8.8.8.8');
  const [cidr, setCidr] = useState('24');
  const [result, setResult] = useState<any>(null);
  const [geoData, setGeoData] = useState<IpGeoData | null>(null);
  const [isGeoLoading, setIsGeoLoading] = useState(false);
  const [error, setError] = useState('');
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Batch Mode State
  const [batchText, setBatchText] = useState<string>(
    '1.1.1.1\n8.8.8.8\n198.51.100.24\n10.0.0.1\n142.250.190.46'
  );
  const [batchResults, setBatchResults] = useState<IpGeoData[]>([]);
  const [isBatchLoading, setIsBatchLoading] = useState(false);
  const [batchSearchTerm, setBatchSearchTerm] = useState('');
  const [uploadedBatchFileName, setUploadedBatchFileName] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialTarget && isValidIp(initialTarget)) {
      setIp(initialTarget);
    }
  }, [initialTarget]);

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedField(label);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const handleCidrChange = (val: string) => {
    if (val === '') {
      setCidr('');
      return;
    }
    const num = parseInt(val, 10);
    if (!isNaN(num)) {
      if (num < 0) setCidr('0');
      else if (num > 32) setCidr('32');
      else setCidr(val);
    } else {
      setCidr('');
    }
  };

  // Helper: Check Private IP
  const checkIsPrivateIp = (ipStr: string): boolean => {
    const parts = ipStr.split('.').map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    return false;
  };

  const getCountryEmoji = (code: string) => {
    if (!code || code.length !== 2) return '🌐';
    const char1 = code.toUpperCase().charCodeAt(0) + 127397;
    const char2 = code.toUpperCase().charCodeAt(1) + 127397;
    return String.fromCodePoint(char1, char2);
  };

  // Single IP Geolocation fetcher using server-side free Geo-IP API proxy (ipwho.is / ip-api.com / ipapi.co / geoip-lite)
  const fetchIpGeolocation = async (targetIp: string): Promise<IpGeoData> => {
    const isPrivate = checkIsPrivateIp(targetIp);

    if (isPrivate) {
      return {
        ip: targetIp,
        isPrivate: true,
        country: 'Private Network (RFC 1918)',
        countryCode: 'INTERNAL',
        city: 'Local Network',
        region: 'LAN Intranet',
        isp: 'Private Router / Switch',
        asn: 'AS-PRIVATE',
        lat: 0.0,
        lon: 0.0,
        timezone: 'Local Time',
        flag: '🏠',
        provider: 'RFC 1918'
      };
    }

    try {
      const apiResp = await fetch(getApiUrl(`/api/geoip/${encodeURIComponent(targetIp)}`));
      if (apiResp.ok) {
        const d = await apiResp.json();
        return {
          ip: targetIp,
          isPrivate: Boolean(d.isPrivate),
          country: d.country || 'Unknown',
          countryCode: d.countryCode || '',
          city: d.city || 'Unknown',
          region: d.region || '',
          isp: d.isp || 'Unknown ISP',
          asn: d.asn || 'Unknown ASN',
          lat: Number(d.lat) || 0,
          lon: Number(d.lon) || 0,
          timezone: d.timezone || 'UTC',
          flag: d.isPrivate ? '🏠' : getCountryEmoji(d.countryCode || ''),
          provider: d.provider || 'Geo-IP API'
        };
      }
    } catch {
      // Fall through to direct HTTPS Geo-IP check
    }

    try {
      const resp = await fetch(`https://ipwho.is/${encodeURIComponent(targetIp)}`);
      if (resp.ok) {
        const d = await resp.json();
        if (d && d.success !== false && typeof d.latitude === 'number') {
          return {
            ip: targetIp,
            isPrivate: false,
            country: d.country || 'Unknown',
            countryCode: d.country_code || '',
            city: d.city || 'Unknown',
            region: d.region || '',
            isp: d.connection?.isp || d.connection?.org || 'Unknown ISP',
            asn: d.connection?.asn ? `AS${d.connection.asn}` : 'Unknown ASN',
            lat: d.latitude,
            lon: d.longitude,
            timezone: d.timezone?.id || 'UTC',
            flag: getCountryEmoji(d.country_code || ''),
            provider: 'ipwho.is'
          };
        }
      }
    } catch {}

    throw new Error(`Unable to resolve Geo-IP location for ${targetIp}.`);
  };

  // Process Batch List
  const handleRunBatchProcess = async () => {
    const rawIps = batchText.split(/[\s,\n\r]+/).map(s => s.trim()).filter(Boolean);
    const validIps: string[] = Array.from(new Set(rawIps.filter((item): item is string => isValidIp(item))));

    if (validIps.length === 0) {
      showToast('No valid IPv4 addresses detected in input list.', 'error');
      return;
    }

    setIsBatchLoading(true);
    showToast(`Processing batch geolocation for ${validIps.length} IP addresses...`, 'info');

    const results: IpGeoData[] = [];
    for (const targetIp of validIps) {
      try {
        const geo = await fetchIpGeolocation(targetIp);
        results.push(geo);
      } catch {
        // Skip unresolvable IP
      }
    }

    setBatchResults(results);
    setIsBatchLoading(false);
    showToast(`Batch processing completed! ${results.length} IPs resolved.`, 'success');
  };

  // Handle File Upload for Batch Mode
  const handleBatchFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadedBatchFileName(file.name);
    const reader = new FileReader();
    reader.onload = (evt) => {
      const text = evt.target?.result as string || '';
      setBatchText(text);
      showToast(`Loaded IP list from "${file.name}"!`, 'success');
    };
    reader.readAsText(file);
  };

  // Single Subnet Calculation
  const calculateSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    
    try {
      if (!isValidIp(ip)) {
        throw new Error('Invalid IP address format. Please enter a valid IPv4 address (e.g. 198.51.100.24)');
      }
      const ipParts = ip.split('.').map(Number);
      const maskBits = parseInt(cidr, 10);
      if (isNaN(maskBits) || maskBits < 0 || maskBits > 32) {
        throw new Error('Invalid CIDR notation (must be 0-32)');
      }

      const ipInt = (ipParts[0] << 24) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3];
      const maskInt = maskBits === 0 ? 0 : ~((1 << (32 - maskBits)) - 1);
      const networkInt = ipInt & maskInt;
      const broadcastInt = networkInt | ~maskInt;
      
      const intToIp = (int: number) => {
        return [
          (int >>> 24) & 255,
          (int >>> 16) & 255,
          (int >>> 8) & 255,
          int & 255
        ].map(octet => octet.toString().padStart(3, '0')).join('.');
      };

      const toBinary = (int: number) => {
        return (int >>> 0).toString(2).padStart(32, '0').match(/.{8}/g)?.join('.') || '';
      };

      const numHosts = maskBits === 32 ? 1 : maskBits === 31 ? 2 : Math.pow(2, 32 - maskBits) - 2;
      const firstHostInt = maskBits >= 31 ? networkInt : networkInt + 1;
      const lastHostInt = maskBits >= 31 ? broadcastInt : broadcastInt - 1;

      setResult({
        ip,
        ipBinary: toBinary(ipInt),
        maskBinary: toBinary(maskInt),
        netmask: intToIp(maskInt),
        network: intToIp(networkInt),
        networkBinary: toBinary(networkInt),
        broadcast: intToIp(broadcastInt),
        firstHost: intToIp(firstHostInt),
        lastHost: intToIp(lastHostInt),
        numHosts: numHosts > 0 ? numHosts : 0,
        cidr: `/${maskBits}`,
        maskBits,
        wildcard: intToIp(~maskInt)
      });

      setIsGeoLoading(true);
      try {
        const geo = await fetchIpGeolocation(ip);
        setGeoData(geo);
      } catch (geoErr: any) {
        setGeoData(null);
        showToast(geoErr?.message || 'Geo-IP lookup unavailable for this IP.', 'error');
      } finally {
        setIsGeoLoading(false);
      }

    } catch (err: any) {
      setError(err.message);
      setResult(null);
      setGeoData(null);
    }
  };

  const filteredBatchResults = useMemo(() => {
    return batchResults.filter(item => {
      const query = batchSearchTerm.toLowerCase();
      return (
        item.ip.toLowerCase().includes(query) ||
        item.country.toLowerCase().includes(query) ||
        item.city.toLowerCase().includes(query) ||
        item.isp.toLowerCase().includes(query) ||
        item.asn.toLowerCase().includes(query)
      );
    });
  }, [batchResults, batchSearchTerm]);

  const exportBatchToJson = () => {
    const dataStr = JSON.stringify(batchResults, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ip_batch_summary_${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const exportBatchToCsv = () => {
    const headers = ['IP Address', 'Private/Public', 'Country', 'City', 'ISP', 'ASN', 'Latitude', 'Longitude'];
    const rows = batchResults.map(r => [
      r.ip,
      r.isPrivate ? 'Private LAN' : 'Public Routable',
      r.country,
      r.city,
      `"${r.isp.replace(/"/g, '""')}"`,
      `"${r.asn.replace(/"/g, '""')}"`,
      r.lat,
      r.lon
    ]);

    const csvContent = [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ip_batch_summary_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header Container */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-5">
          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 flex items-center gap-1">
                <Globe size={13} /> Subnet & Batch Geolocation Engine
              </span>
            </div>
            <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Calculator className="text-emerald-500" size={24} />
              IP Subnet Calculator & Batch Geolocation Summarizer
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl leading-relaxed">
              Calculate CIDR subnet details or process bulk lists of IP addresses to generate summarized tables of geolocation, ISP, and organization data.
            </p>
          </div>

          {/* Tab Switcher */}
          <div className="bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-2xl flex items-center gap-1 self-start md:self-auto text-xs font-bold">
            <button
              type="button"
              onClick={() => setActiveTab('single')}
              className={`px-4 py-2 rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'single'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <Calculator size={15} /> Single IP Calculator
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('batch')}
              className={`px-4 py-2 rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'batch'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <Layers size={15} /> Batch Processing
            </button>
          </div>
        </div>

        {/* TAB 1: SINGLE IP & SUBNET CALCULATOR */}
        {activeTab === 'single' && (
          <div className="mt-5 space-y-3">
            <form onSubmit={calculateSubnet} className="flex flex-col sm:flex-row gap-4">
              <div className="flex-1 flex gap-2">
                <input
                  type="text"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  placeholder="IP Address (e.g., 8.8.8.8)"
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl px-4 py-3.5 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                  required
                />
                <div className="flex items-center text-zinc-500 font-bold">/</div>
                <input
                  type="number"
                  value={cidr}
                  onChange={(e) => handleCidrChange(e.target.value)}
                  placeholder="CIDR"
                  min="0"
                  max="32"
                  className="w-24 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl px-4 py-3.5 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                  required
                />
              </div>
              <button
                type="submit"
                className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold px-6 py-3.5 rounded-2xl transition-all flex items-center justify-center gap-2 shadow-md shadow-emerald-500/20 whitespace-nowrap shrink-0"
              >
                <Calculator size={18} /> Analyze Subnet & Geolocation
              </button>
            </form>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-zinc-500">Quick IP Presets:</span>
              {[
                { label: 'Google DNS (8.8.8.8)', val: '8.8.8.8' },
                { label: 'Cloudflare (1.1.1.1)', val: '1.1.1.1' },
                { label: 'Quad9 (9.9.9.9)', val: '9.9.9.9' },
                { label: 'Google Web (142.250.190.46)', val: '142.250.190.46' },
                { label: 'Private LAN (192.168.1.10)', val: '192.168.1.10' },
              ].map((preset) => (
                <button
                  key={preset.val}
                  type="button"
                  onClick={() => setIp(preset.val)}
                  className="text-xs px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/10 hover:text-emerald-600 dark:hover:text-emerald-400 text-zinc-700 dark:text-zinc-300 font-mono transition-colors"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* TAB 2: BATCH PROCESSING MODE */}
        {activeTab === 'batch' && (
          <div className="mt-5 space-y-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 uppercase tracking-wider">
                  <Layers size={13} className="text-emerald-500" /> Paste IP Address List or Upload File
                </label>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".txt,.csv,.lst"
                  onChange={handleBatchFileUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-3 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors"
                >
                  <Upload size={12} /> {uploadedBatchFileName ? uploadedBatchFileName : 'Upload IP File (.txt/.csv)'}
                </button>
              </div>

              <textarea
                rows={5}
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
                placeholder="1.1.1.1\n8.8.8.8\n198.51.100.24\n10.0.0.1"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 text-sm font-mono focus:outline-none focus:border-emerald-500 transition-colors leading-relaxed"
              />
            </div>

            <button
              type="button"
              onClick={handleRunBatchProcess}
              disabled={isBatchLoading}
              className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold px-6 py-3.5 rounded-2xl transition-all flex items-center justify-center gap-2 shadow-md shadow-emerald-500/20 disabled:opacity-50"
            >
              {isBatchLoading ? <RefreshCw className="animate-spin" size={18} /> : <Sparkles size={18} />}
              {isBatchLoading ? 'Analyzing Batch Geolocation...' : 'Summarize Batch Geolocation & ISP Data'}
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-2xl p-4 text-sm font-semibold">
          {error}
        </div>
      )}

      {/* SINGLE RESULT VIEW */}
      {activeTab === 'single' && result && (
        <div className="space-y-6">
          <div className="bg-gradient-to-r from-emerald-950/40 via-zinc-900 to-indigo-950 border border-emerald-500/30 rounded-3xl p-6 shadow-md">
            <div className="flex items-center justify-between border-b border-zinc-700/60 pb-3 mb-4">
              <div className="flex items-center gap-2">
                <MapPin className="text-emerald-400" size={20} />
                <h4 className="font-bold text-white text-sm uppercase tracking-wider">
                  Estimated Geolocation & ISP Profile
                </h4>
              </div>
              {isGeoLoading ? (
                <span className="text-xs text-emerald-400 flex items-center gap-1 font-mono">
                  <RefreshCw size={12} className="animate-spin" /> Resolving Location...
                </span>
              ) : (
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold font-mono bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">
                  {geoData?.isPrivate ? 'PRIVATE RANGE' : 'PUBLIC ROUTABLE'}
                </span>
              )}
            </div>

            {geoData && (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                <div className="bg-zinc-900/80 p-3.5 rounded-2xl border border-zinc-800">
                  <div className="text-[10px] uppercase font-bold text-zinc-400 flex items-center gap-1">
                    <span>{geoData.flag}</span> Country & Region
                  </div>
                  <div className="font-bold text-white text-sm mt-1">{geoData.country}</div>
                  <div className="text-zinc-400 text-[11px] mt-0.5">{geoData.city}, {geoData.region}</div>
                </div>

                <div className="bg-zinc-900/80 p-3.5 rounded-2xl border border-zinc-800">
                  <div className="text-[10px] uppercase font-bold text-zinc-400 flex items-center gap-1">
                    <Server size={12} className="text-emerald-400" /> ISP / Organization
                  </div>
                  <div className="font-bold text-white text-sm mt-1 truncate" title={geoData.isp}>
                    {geoData.isp}
                  </div>
                  <div className="text-emerald-400 font-mono text-[11px] mt-0.5">{geoData.asn}</div>
                </div>

                <div className="bg-zinc-900/80 p-3.5 rounded-2xl border border-zinc-800">
                  <div className="text-[10px] uppercase font-bold text-zinc-400 flex items-center gap-1">
                    <Radio size={12} className="text-emerald-400" /> Coordinates & Timezone
                  </div>
                  <div className="font-mono font-bold text-white text-xs mt-1">
                    {geoData.lat.toFixed(4)}, {geoData.lon.toFixed(4)}
                  </div>
                  <div className="text-zinc-400 text-[11px] mt-0.5">{geoData.timezone}</div>
                </div>

                <div className="bg-zinc-900/80 p-3.5 rounded-2xl border border-zinc-800">
                  <div className="text-[10px] uppercase font-bold text-zinc-400 flex items-center gap-1">
                    <Shield size={12} className="text-emerald-400" /> Subnet Scope Geolocation
                  </div>
                  <div className="font-bold text-emerald-400 text-xs mt-1">
                    {result.numHosts.toLocaleString()} Usable Hosts
                  </div>
                  <div className="text-zinc-400 text-[11px] mt-0.5">
                    Range: {result.firstHost} - {result.lastHost}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Visual World Map Pinning Calculated IP */}
          <IpGeoWorldMap primaryGeo={geoData} loading={isGeoLoading} />

          {/* Subnet Calculation Details Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
              <div className="flex items-center gap-2">
                <Calculator size={18} className="text-emerald-500" />
                <h4 className="font-bold text-sm text-zinc-900 dark:text-zinc-100">
                  CIDR Subnet Breakdown ({result.ip}{result.cidr})
                </h4>
              </div>
              <span className="text-xs font-mono text-zinc-500">
                /{result.maskBits} Mask
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
              {[
                { label: 'Network Address', value: result.network, binary: result.networkBinary },
                { label: 'Subnet Mask', value: result.netmask, binary: result.maskBinary },
                { label: 'Broadcast Address', value: result.broadcast },
                { label: 'First Usable Host', value: result.firstHost },
                { label: 'Last Usable Host', value: result.lastHost },
                { label: 'Wildcard Mask', value: result.wildcard },
              ].map((row) => (
                <div
                  key={row.label}
                  className="p-3.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl flex items-start justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-[10px] uppercase font-bold text-zinc-400 tracking-wider">
                      {row.label}
                    </div>
                    <div className="font-mono font-bold text-sm text-zinc-900 dark:text-zinc-100 mt-1">
                      {row.value}
                    </div>
                    {row.binary && (
                      <div className="font-mono text-[10px] text-zinc-500 mt-1 truncate" title={row.binary}>
                        {row.binary}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(row.value, row.label)}
                    className="p-1.5 text-zinc-400 hover:text-emerald-500 rounded-lg transition-colors shrink-0"
                    title={`Copy ${row.label}`}
                  >
                    {copiedField === row.label ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* BATCH SUMMARIZED TABLE VIEW */}
      {activeTab === 'batch' && batchResults.length > 0 && (
        <div className="space-y-4">
          <IpGeoWorldMap batchGeos={batchResults} loading={isBatchLoading} />
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl overflow-hidden shadow-sm">
            <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h4 className="font-bold text-sm text-zinc-800 dark:text-zinc-200 flex items-center gap-2">
                  <Layers size={16} className="text-emerald-500" />
                  Summarized IP Geolocation & ISP Table ({batchResults.length} IPs)
                </h4>
                <p className="text-xs text-zinc-500">
                  {batchResults.filter(r => !r.isPrivate).length} Public Routable IPs, {batchResults.filter(r => r.isPrivate).length} Private LAN IPs
                </p>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={exportBatchToJson}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold"
                >
                  <Download size={14} /> JSON
                </button>
                <button
                  onClick={exportBatchToCsv}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold"
                >
                  <Download size={14} /> CSV
                </button>
              </div>
            </div>

            <div className="p-4 space-y-3">
              <div className="relative">
                <Search size={14} className="absolute left-3 top-3 text-zinc-400" />
                <input
                  type="text"
                  placeholder="Search IP, Country, ISP, or ASN in batch results..."
                  value={batchSearchTerm}
                  onChange={(e) => setBatchSearchTerm(e.target.value)}
                  className="w-full pl-9 pr-4 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
                <table className="w-full text-xs text-left">
                  <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                    <tr>
                      <th className="px-4 py-3 font-medium">IP Address</th>
                      <th className="px-4 py-3 font-medium">Country / Region</th>
                      <th className="px-4 py-3 font-medium">ISP & Organization</th>
                      <th className="px-4 py-3 font-medium">ASN</th>
                      <th className="px-4 py-3 font-medium text-right">Scope</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                    {filteredBatchResults.map((item) => (
                      <tr key={item.ip} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/50 transition-colors">
                        <td className="px-4 py-3 font-mono font-bold text-zinc-900 dark:text-zinc-100">
                          {item.ip}
                        </td>
                        <td className="px-4 py-3 font-medium">
                          <span className="mr-1.5">{item.flag}</span>
                          {item.country} ({item.city})
                        </td>
                        <td className="px-4 py-3 text-zinc-700 dark:text-zinc-300 max-w-xs truncate" title={item.isp}>
                          {item.isp}
                        </td>
                        <td className="px-4 py-3 font-mono text-emerald-600 dark:text-emerald-400">
                          {item.asn}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                            item.isPrivate
                              ? 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
                              : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'
                          }`}>
                            {item.isPrivate ? 'PRIVATE' : 'PUBLIC'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
