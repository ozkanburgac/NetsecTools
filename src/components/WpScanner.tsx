import React, { useState, useEffect } from 'react';
import { apiClient } from '../utils/api';
import { 
  Search, Loader2, ShieldAlert, CheckCircle2, AlertTriangle, Server, 
  Users, Package, LayoutTemplate, ExternalLink, Shield, Lock, Unlock, 
  FileText, Download, Copy, AlertOctagon, Key, Eye, HelpCircle, 
  Sparkles, Check, ChevronRight, SlidersHorizontal, Terminal
} from 'lucide-react';
import { clsx } from 'clsx';
import { isValidUrl } from '../utils/validation';
import { useToast } from './Toast';

type ActiveTabType = 'admin' | 'users' | 'plugins' | 'themes' | 'vulns' | 'hardening';

export default function WpScanner() {
  const [url, setUrl] = useState('https://wordpress.org');
  const [loading, setLoading] = useState(false);
  const [scanElapsed, setScanElapsed] = useState(0);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [hasApiKey, setHasApiKey] = useState(false);
  const [activeTab, setActiveTab] = useState<ActiveTabType>('admin');
  const [vulnFilter, setVulnFilter] = useState<'all' | 'Critical' | 'High' | 'Medium' | 'Low'>('all');
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  const { showToast } = useToast();

  useEffect(() => {
    const key = localStorage.getItem('wpScanApiKey');
    setHasApiKey(!!key);
  }, []);

  // Timer for scan duration feedback
  useEffect(() => {
    let interval: any;
    if (loading) {
      setScanElapsed(0);
      interval = setInterval(() => {
        setScanElapsed(prev => prev + 1);
      }, 1000);
    } else {
      clearInterval(interval);
    }
    return () => clearInterval(interval);
  }, [loading]);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    
    if (!isValidUrl(url)) {
      setError('Invalid URL. Please enter a valid WordPress site URL (e.g., https://example.com)');
      return;
    }

    setLoading(true);
    setError('');
    setResult(null);

    try {
      const wpScanApiKey = localStorage.getItem('wpScanApiKey') || undefined;
      const res = await apiClient.post('/api/wpscan', { url, wpScanApiKey });
      setResult(res.data);
      
      const adminUsersCount = res.data.adminUsers?.users?.length || res.data.users?.length || 0;
      const vulnCount = res.data.vulnerabilities?.length || 0;
      showToast(`Scan complete: ${res.data.isWordPress ? 'WordPress Detected' : 'Site checked'}. ${vulnCount} known CVEs, ${adminUsersCount} user accounts analyzed.`, 'success');
      
      // Default to the most informative tab
      if (res.data.adminUsers?.users?.length > 0) {
        setActiveTab('users');
      } else if (res.data.adminInterface?.loginAccessible) {
        setActiveTab('admin');
      }
    } catch (err: any) {
      const msg = err.response?.data?.error || err.message || 'WordPress scan failed';
      setError(msg);
      showToast(msg, 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyCode = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCode(id);
    showToast('Code snippet copied to clipboard', 'info');
    setTimeout(() => setCopiedCode(null), 2500);
  };

  const handleExportJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = `wp-audit-${new URL(result.url).hostname}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(blobUrl);
    showToast('Scan report exported as JSON', 'success');
  };

  // Filter vulnerabilities
  const filteredVulns = result?.vulnerabilities?.filter((v: any) => {
    if (vulnFilter === 'all') return true;
    return v.severity === vulnFilter;
  }) || [];

  return (
    <div className="space-y-6">
      {/* Search & Config Header */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Shield className="text-emerald-500" size={20} />
              WordPress Security Scanner & Deep Auditor
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
              Multi-source reconnaissance: plugins, themes, CVE vulnerability database, admin interfaces, and admin user account disclosure.
            </p>
          </div>
          
          <div className="flex items-center gap-2">
            <span className={clsx(
              "px-2.5 py-1 rounded-full text-xs font-medium border flex items-center gap-1.5",
              hasApiKey 
                ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-600 dark:text-emerald-400" 
                : "bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400"
            )}>
              <Key size={12} />
              {hasApiKey ? 'WPScan API Active' : 'Offline CVE DB Active'}
            </span>
          </div>
        </div>

        {!hasApiKey && (
          <div className="mb-5 bg-amber-500/10 border border-amber-500/20 text-amber-800 dark:text-amber-300 rounded-xl p-3.5 text-xs flex items-start gap-2.5">
            <AlertTriangle size={16} className="mt-0.5 shrink-0 text-amber-500" />
            <div className="flex-1">
              <span className="font-semibold">Local CVE Database active:</span> Comprehensive built-in vulnerability detection is enabled for WordPress Core, top plugins, and themes. You can also add an optional free WPScan API token in <strong>Settings</strong> for live cloud vulnerability feeds.
            </div>
          </div>
        )}

        <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-3">
          <div className="flex-1 relative">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Target URL (e.g., https://wordpress.org or https://example.com)"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
              required
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="bg-emerald-500 hover:bg-emerald-600 active:scale-[0.98] text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-all flex items-center justify-center gap-2 disabled:opacity-50 shrink-0 shadow-sm"
          >
            {loading ? (
              <>
                <Loader2 className="animate-spin" size={18} />
                <span>Auditing... ({scanElapsed}s)</span>
              </>
            ) : (
              <>
                <Search size={18} />
                <span>Scan Site</span>
              </>
            )}
          </button>
        </form>

        {/* Quick Target Presets */}
        <div className="flex flex-wrap items-center gap-2 mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-800/60 text-xs text-zinc-500">
          <span className="font-medium">Quick Targets:</span>
          {['https://wordpress.org', 'https://developer.wordpress.org', 'https://make.wordpress.org'].map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => setUrl(preset)}
              className="px-2.5 py-1 rounded-md bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 transition-colors font-mono text-[11px]"
            >
              {preset.replace('https://', '')}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm flex items-start gap-3">
          <ShieldAlert size={18} className="shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Scan Encountered an Issue</p>
            <p className="mt-0.5 text-xs opacity-90">{error}</p>
          </div>
        </div>
      )}

      {/* Results View */}
      {result && (
        <div className="space-y-6">
          {/* Executive Summary Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-zinc-800">
              <div className="flex items-center gap-4">
                <div className={clsx(
                  "w-12 h-12 rounded-2xl flex items-center justify-center shrink-0 shadow-inner",
                  result.isWordPress ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400" : "bg-zinc-100 dark:bg-zinc-800 text-zinc-500"
                )}>
                  {result.isWordPress ? <CheckCircle2 size={26} /> : <ShieldAlert size={26} />}
                </div>
                <div>
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <h4 className="font-semibold text-lg text-zinc-900 dark:text-zinc-100">
                      {result.url}
                    </h4>
                    {result.isWordPress ? (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                        WordPress Detected (v{result.version})
                      </span>
                    ) : (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                        Non-Standard / Hidden WordPress
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-zinc-500 mt-1 flex items-center gap-2">
                    <span>Server: <code className="text-zinc-700 dark:text-zinc-300">{result.headers?.server || 'Hidden'}</code></span>
                    <span>•</span>
                    <span>X-Powered-By: <code className="text-zinc-700 dark:text-zinc-300">{result.headers?.xPoweredBy || 'None'}</code></span>
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportJson}
                  className="px-3.5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800 text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  <Download size={14} /> Export JSON
                </button>
              </div>
            </div>

            {/* KPI Metric Grid */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3.5 mt-5">
              {/* Metric 1: Admin Interface Posture */}
              <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                <span className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider block">Admin Surface</span>
                <div className="flex items-baseline gap-1.5 mt-1.5">
                  <span className={clsx(
                    "text-xl font-bold",
                    result.adminInterface?.score >= 80 ? "text-emerald-500" :
                    result.adminInterface?.score >= 60 ? "text-amber-500" : "text-red-500"
                  )}>
                    {result.adminInterface?.score ?? 85}/100
                  </span>
                  <span className="text-xs text-zinc-400">Score</span>
                </div>
                <div className="mt-2 text-[11px] text-zinc-500 flex items-center gap-1">
                  {result.adminInterface?.loginAccessible ? (
                    <span className="text-amber-600 dark:text-amber-400 flex items-center gap-1">
                      <Unlock size={11} /> Login Exposed
                    </span>
                  ) : (
                    <span className="text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                      <Lock size={11} /> Masked/Protected
                    </span>
                  )}
                </div>
              </div>

              {/* Metric 2: User Accounts */}
              <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                <span className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider block">Admin & Users</span>
                <div className="flex items-baseline gap-1.5 mt-1.5">
                  <span className="text-xl font-bold text-zinc-900 dark:text-zinc-100">
                    {result.adminUsers?.totalDisclosed ?? result.users?.length ?? 0}
                  </span>
                  <span className="text-xs text-zinc-400">Disclosed</span>
                </div>
                <div className="mt-2 text-[11px]">
                  {result.adminUsers?.defaultAdminFound ? (
                    <span className="text-red-600 dark:text-red-400 font-semibold flex items-center gap-1">
                      <AlertOctagon size={11} /> Default 'admin'
                    </span>
                  ) : (
                    <span className="text-zinc-500">
                      {result.adminUsers?.id1Disclosed ? 'ID 1 Exposed' : 'No default admin'}
                    </span>
                  )}
                </div>
              </div>

              {/* Metric 3: Plugins */}
              <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                <span className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider block">Plugins</span>
                <div className="flex items-baseline gap-1.5 mt-1.5">
                  <span className="text-xl font-bold text-indigo-500">
                    {result.pluginsDetailed?.length ?? result.plugins?.length ?? 0}
                  </span>
                  <span className="text-xs text-zinc-400">Detected</span>
                </div>
                <div className="mt-2 text-[11px] text-zinc-500">
                  {result.pluginsDetailed?.filter((p: any) => p.vulnerabilities?.length > 0).length || 0} with known CVEs
                </div>
              </div>

              {/* Metric 4: Themes */}
              <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                <span className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider block">Themes</span>
                <div className="flex items-baseline gap-1.5 mt-1.5">
                  <span className="text-xl font-bold text-emerald-500">
                    {result.themesDetailed?.length ?? result.themes?.length ?? 0}
                  </span>
                  <span className="text-xs text-zinc-400">Identified</span>
                </div>
                <div className="mt-2 text-[11px] text-zinc-500 truncate" title={result.themesDetailed?.[0]?.name || 'Default'}>
                  Active: {result.themesDetailed?.[0]?.name || result.themes?.[0] || 'Default'}
                </div>
              </div>

              {/* Metric 5: Known CVEs */}
              <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                <span className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider block">Vulnerabilities</span>
                <div className="flex items-baseline gap-1.5 mt-1.5">
                  <span className={clsx(
                    "text-xl font-bold",
                    (result.vulnerabilities?.length || 0) > 0 ? "text-red-500" : "text-emerald-500"
                  )}>
                    {result.vulnerabilities?.length || 0}
                  </span>
                  <span className="text-xs text-zinc-400">CVEs</span>
                </div>
                <div className="mt-2 text-[11px] text-zinc-500">
                  {result.scanSummary?.criticalVulnsCount || 0} Critical • {result.scanSummary?.highVulnsCount || 0} High
                </div>
              </div>
            </div>
          </div>

          {/* Navigation Tabs */}
          <div className="flex items-center gap-1.5 border-b border-zinc-200 dark:border-zinc-800 pb-px overflow-x-auto">
            {[
              { id: 'admin', label: 'Admin Interface Details', icon: Shield, badge: result.adminInterface?.loginAccessible ? 'Exposed' : undefined },
              { id: 'users', label: 'Admin & User Accounts', icon: Users, count: result.adminUsers?.users?.length || result.users?.length || 0 },
              { id: 'plugins', label: 'Installed Plugins', icon: Package, count: result.pluginsDetailed?.length || result.plugins?.length || 0 },
              { id: 'themes', label: 'Themes & Templates', icon: LayoutTemplate, count: result.themesDetailed?.length || result.themes?.length || 0 },
              { id: 'vulns', label: 'Vulnerability Scans', icon: ShieldAlert, count: result.vulnerabilities?.length || 0 },
              { id: 'hardening', label: 'Hardening & Remediation', icon: Lock }
            ].map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id as ActiveTabType)}
                  className={clsx(
                    "px-4 py-2.5 rounded-xl font-medium text-xs flex items-center gap-2 transition-all whitespace-nowrap",
                    isActive
                      ? "bg-zinc-900 dark:bg-white text-white dark:text-zinc-950 shadow-sm"
                      : "text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                  )}
                >
                  <Icon size={15} />
                  <span>{tab.label}</span>
                  {typeof tab.count === 'number' && (
                    <span className={clsx(
                      "px-1.5 py-0.5 rounded-md text-[10px] font-bold",
                      isActive ? "bg-white/20 dark:bg-zinc-900/20 text-white dark:text-zinc-950" : "bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400"
                    )}>
                      {tab.count}
                    </span>
                  )}
                  {tab.badge && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-600 dark:text-amber-400">
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {/* TAB 1: ADMIN INTERFACE DETAILS */}
          {activeTab === 'admin' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Panel 1: Login & Administrative Endpoints */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800/80">
                    <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                      <Lock size={16} className="text-emerald-500" />
                      Login & Admin Access Points
                    </h5>
                    <span className={clsx(
                      "px-2 py-0.5 rounded text-[11px] font-bold",
                      result.adminInterface?.loginAccessible ? "bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20" : "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20"
                    )}>
                      {result.adminInterface?.loginAccessible ? 'Publicly Reachable' : 'Protected / Masked'}
                    </span>
                  </div>

                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex items-center gap-2">
                        <code className="text-zinc-700 dark:text-zinc-300 font-mono">/wp-login.php</code>
                      </div>
                      <span className={clsx(
                        "font-semibold",
                        result.adminInterface?.loginAccessible ? "text-amber-500" : "text-emerald-500"
                      )}>
                        {result.adminInterface?.loginAccessible ? `Exposed (HTTP ${result.adminInterface?.loginStatusCode || 200})` : 'Hidden / Filtered'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex items-center gap-2">
                        <code className="text-zinc-700 dark:text-zinc-300 font-mono">/wp-admin/</code>
                      </div>
                      <span className="text-zinc-600 dark:text-zinc-400 font-medium">
                        {result.adminInterface?.adminDashboardAccessible ? 'Exposed Directly (200)' : 'Redirects to Login (302)'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div>
                        <span className="text-zinc-700 dark:text-zinc-300 font-medium">User Registration</span>
                        <p className="text-[11px] text-zinc-500">Allows visitors to self-register subscriber accounts</p>
                      </div>
                      <span className={clsx(
                        "font-bold px-2 py-0.5 rounded text-[11px]",
                        result.adminInterface?.registrationOpen ? "bg-red-500/10 text-red-500 border border-red-500/20" : "bg-emerald-500/10 text-emerald-500 border border-emerald-500/20"
                      )}>
                        {result.adminInterface?.registrationOpen ? 'OPEN (Risky)' : 'Disabled'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex items-center gap-2">
                        <code className="text-zinc-700 dark:text-zinc-300 font-mono">/wp-login.php?action=lostpassword</code>
                      </div>
                      <span className="text-zinc-500">
                        {result.adminInterface?.lostPasswordAccessible ? 'Active' : 'Custom Flow'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Panel 2: Remote Protocols & APIs */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800/80">
                    <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                      <Server size={16} className="text-indigo-500" />
                      Remote Protocols & Services
                    </h5>
                    <span className={clsx(
                      "px-2 py-0.5 rounded text-[11px] font-bold",
                      result.adminInterface?.xmlrpcStatus === 'Enabled' ? "bg-red-500/10 text-red-500 border border-red-500/20" : "bg-emerald-500/10 text-emerald-500 border border-emerald-500/20"
                    )}>
                      XML-RPC: {result.adminInterface?.xmlrpcStatus || 'Unknown'}
                    </span>
                  </div>

                  <div className="space-y-2.5 text-xs">
                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex justify-between items-center">
                        <span className="font-semibold text-zinc-800 dark:text-zinc-200">XML-RPC Endpoint (/xmlrpc.php)</span>
                        <span className={clsx(
                          "font-bold",
                          result.adminInterface?.xmlrpcStatus === 'Enabled' ? "text-red-500" : "text-emerald-500"
                        )}>
                          {result.adminInterface?.xmlrpcStatus === 'Enabled' ? 'High Risk' : 'Secure'}
                        </span>
                      </div>
                      <p className="text-[11px] text-zinc-500 mt-1">
                        {result.adminInterface?.xmlrpcDetails || 'XML-RPC handles remote API calls. When enabled, attackers can launch multicall brute-force attacks and pingback amplification DDoS.'}
                      </p>
                    </div>

                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex justify-between items-center">
                        <span className="font-semibold text-zinc-800 dark:text-zinc-200">Uploads Directory Indexing (/wp-content/uploads/)</span>
                        <span className={clsx(
                          "font-bold",
                          result.adminInterface?.directoryListingEnabled ? "text-red-500" : "text-emerald-500"
                        )}>
                          {result.adminInterface?.directoryListingEnabled ? 'Exposed (High Risk)' : 'Protected'}
                        </span>
                      </div>
                      <p className="text-[11px] text-zinc-500 mt-1">
                        {result.adminInterface?.directoryListingEnabled 
                          ? 'Server allows directory browsing. Attackers can view, scrape, and download uploaded media, customer documents, and backup files.' 
                          : 'Directory browsing is disabled on uploads folder.'}
                      </p>
                    </div>

                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-100 dark:border-zinc-800/50">
                      <div className="flex justify-between items-center">
                        <span className="font-semibold text-zinc-800 dark:text-zinc-200">Debug Logging (/wp-content/debug.log)</span>
                        <span className={clsx(
                          "font-bold",
                          result.adminInterface?.debugLogExposed ? "text-red-500" : "text-emerald-500"
                        )}>
                          {result.adminInterface?.debugLogExposed ? 'Exposed (Critical)' : 'Not Exposed'}
                        </span>
                      </div>
                      <p className="text-[11px] text-zinc-500 mt-1">
                        {result.adminInterface?.debugLogExposed 
                          ? 'Sensitive debug.log is accessible. Often leaks database queries, file paths, and credentials.'
                          : 'No exposed debug logs detected.'}
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Panel 3: Administrative Security Headers Checklist */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm">
                <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 mb-3 flex items-center gap-2">
                  <Shield size={16} className="text-emerald-500" />
                  Administrative Security Headers Audit
                </h5>
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                  {[
                    { name: 'X-Frame-Options', active: result.adminInterface?.securityHeaders?.xFrameOptions, desc: 'Prevents clickjacking login overlays' },
                    { name: 'Content-Security-Policy', active: result.adminInterface?.securityHeaders?.contentSecurityPolicy, desc: 'Mitigates administrative XSS vectors' },
                    { name: 'Strict-Transport-Security', active: result.adminInterface?.securityHeaders?.strictTransportSecurity, desc: 'Enforces HTTPS encryption' },
                    { name: 'X-Content-Type-Options', active: result.adminInterface?.securityHeaders?.xContentTypeOptions, desc: 'Blocks MIME-sniffing exploits' }
                  ].map((header, idx) => (
                    <div key={idx} className="p-3 rounded-xl border border-zinc-100 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 flex flex-col justify-between">
                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-mono font-semibold text-zinc-800 dark:text-zinc-200">{header.name}</span>
                          {header.active ? (
                            <span className="w-5 h-5 rounded-full bg-emerald-500/10 text-emerald-500 flex items-center justify-center shrink-0">
                              <Check size={12} />
                            </span>
                          ) : (
                            <span className="w-5 h-5 rounded-full bg-red-500/10 text-red-500 flex items-center justify-center shrink-0">
                              <AlertTriangle size={12} />
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-zinc-500">{header.desc}</p>
                      </div>
                      <span className={clsx(
                        "mt-2 text-[10px] font-bold uppercase",
                        header.active ? "text-emerald-600 dark:text-emerald-400" : "text-zinc-400"
                      )}>
                        {header.active ? 'Present' : 'Missing'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Panel 4: Exposed Backups & Sensitive Findings List */}
              {result.findings && result.findings.length > 0 && (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm">
                  <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 mb-3 flex items-center gap-2">
                    <FileText size={16} className="text-zinc-500" />
                    Detected System Paths & Exposure Catalog
                  </h5>
                  <div className="space-y-2">
                    {result.findings.map((item: any, i: number) => {
                      const isCrit = item.severity === 'Critical';
                      const isHigh = item.severity === 'High';
                      const isMed = item.severity === 'Medium';
                      return (
                        <div key={i} className="flex flex-col sm:flex-row sm:items-center justify-between p-3 rounded-xl border border-zinc-100 dark:border-zinc-800/80 bg-zinc-50/70 dark:bg-zinc-950/50 gap-2">
                          <div className="flex items-start gap-2.5">
                            <span className={clsx(
                              "mt-0.5 shrink-0",
                              isCrit ? "text-red-600" : isHigh ? "text-red-500" : isMed ? "text-amber-500" : "text-blue-500"
                            )}>
                              {isCrit || isHigh ? <AlertOctagon size={16} /> : <AlertTriangle size={16} />}
                            </span>
                            <div>
                              <span className="font-semibold text-xs text-zinc-800 dark:text-zinc-200">{item.name}</span>
                              <div className="text-[11px] font-mono text-zinc-500 mt-0.5">{item.path}</div>
                              {item.description && (
                                <p className="text-[11px] text-zinc-500 mt-1">{item.description}</p>
                              )}
                            </div>
                          </div>
                          <span className={clsx(
                            "px-2.5 py-1 rounded text-[11px] font-bold shrink-0 self-start sm:self-center border",
                            isCrit ? "bg-red-500/10 text-red-600 border-red-500/20" :
                            isHigh ? "bg-red-500/10 text-red-500 border-red-500/20" :
                            isMed ? "bg-amber-500/10 text-amber-500 border-amber-500/20" :
                            "bg-blue-500/10 text-blue-500 border-blue-500/20"
                          )}>
                            {item.severity || 'Info'}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: ADMIN & USER ACCOUNTS */}
          {activeTab === 'users' && (
            <div className="space-y-6">
              {/* Disclosure Vectors Overview Banner */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-zinc-100 dark:border-zinc-800">
                  <div>
                    <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                      <Users size={16} className="text-emerald-500" />
                      Disclosed Admin & User Accounts ({result.adminUsers?.users?.length || result.users?.length || 0})
                    </h5>
                    <p className="text-xs text-zinc-500 mt-0.5">
                      Audits unauthenticated accounts enumeration via REST API, author archive redirection, XML user sitemaps, and RSS feeds.
                    </p>
                  </div>
                  
                  {result.adminUsers?.defaultAdminFound && (
                    <span className="px-3 py-1 rounded-full text-xs font-bold bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20 flex items-center gap-1.5 self-start">
                      <AlertOctagon size={14} /> High Risk: Default 'admin' user active
                    </span>
                  )}
                </div>

                {/* Vectors Badges */}
                <div className="flex flex-wrap items-center gap-2 mt-3.5">
                  <span className="text-xs font-medium text-zinc-500">Active Enumeration Vectors:</span>
                  {(result.adminUsers?.enumerationVectors && result.adminUsers.enumerationVectors.length > 0) ? (
                    result.adminUsers.enumerationVectors.map((v: string, idx: number) => (
                      <span key={idx} className="px-2.5 py-1 rounded-md text-[11px] font-mono bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700">
                        {v}
                      </span>
                    ))
                  ) : (
                    <span className="text-xs text-zinc-400">None detected or user enumeration blocked.</span>
                  )}
                </div>
              </div>

              {/* Users Catalog Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {(result.adminUsers?.users && result.adminUsers.users.length > 0 ? result.adminUsers.users : result.users || []).map((u: any, idx: number) => {
                  const isDefault = u.isDefaultAdmin || ['admin', 'administrator', 'root'].includes(u.slug?.toLowerCase());
                  const isId1 = u.isId1 || Number(u.id) === 1;

                  return (
                    <div 
                      key={idx}
                      className={clsx(
                        "p-5 rounded-2xl border bg-white dark:bg-zinc-900 shadow-sm relative overflow-hidden flex flex-col justify-between transition-all",
                        isDefault ? "border-red-500/40 bg-red-500/[0.02]" :
                        isId1 ? "border-amber-500/40 bg-amber-500/[0.02]" :
                        "border-zinc-200 dark:border-zinc-800"
                      )}
                    >
                      {/* Top Badges */}
                      <div>
                        <div className="flex items-center justify-between mb-3">
                          <div className="flex items-center gap-2.5">
                            {u.avatar ? (
                              <img src={u.avatar} alt={u.name} className="w-9 h-9 rounded-full bg-zinc-200 dark:bg-zinc-800 object-cover" />
                            ) : (
                              <div className={clsx(
                                "w-9 h-9 rounded-full flex items-center justify-center text-xs font-bold font-mono",
                                isDefault ? "bg-red-500/10 text-red-600" :
                                isId1 ? "bg-amber-500/10 text-amber-600" :
                                "bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300"
                              )}>
                                {u.slug?.slice(0, 2).toUpperCase() || 'U'}
                              </div>
                            )}
                            <div>
                              <span className="font-bold text-sm text-zinc-900 dark:text-zinc-100 block">
                                {u.name || u.slug}
                              </span>
                              <span className="font-mono text-xs text-zinc-500">
                                @{u.slug}
                              </span>
                            </div>
                          </div>

                          <span className={clsx(
                            "px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider",
                            isDefault ? "bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400 border border-red-200 dark:border-red-800/40" :
                            isId1 ? "bg-amber-100 dark:bg-amber-900/30 text-amber-700 dark:text-amber-400 border border-amber-200 dark:border-amber-800/40" :
                            "bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 border border-zinc-200 dark:border-zinc-700"
                          )}>
                            {isDefault ? 'Default Admin' : isId1 ? 'Primary (ID 1)' : 'User Account'}
                          </span>
                        </div>

                        {/* Account Details */}
                        <div className="space-y-1.5 text-xs text-zinc-600 dark:text-zinc-400 mt-2 pt-2 border-t border-zinc-100 dark:border-zinc-800/60">
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Internal ID:</span>
                            <span className="font-mono font-medium text-zinc-800 dark:text-zinc-200">{u.id ?? 'N/A'}</span>
                          </div>
                          
                          {u.sources && u.sources.length > 0 && (
                            <div className="flex justify-between items-start gap-2">
                              <span className="text-zinc-500 shrink-0">Source:</span>
                              <div className="flex flex-wrap gap-1 justify-end">
                                {u.sources.map((s: string, si: number) => (
                                  <span key={si} className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-mono">
                                    {s}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}

                          {u.notes && (
                            <p className="text-[11px] text-zinc-500 pt-1 italic">
                              {u.notes}
                            </p>
                          )}
                        </div>
                      </div>

                      {/* Brute-force Risk Notice */}
                      <div className="mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-800/60">
                        <span className="text-[11px] text-zinc-500 flex items-center gap-1.5">
                          <AlertTriangle size={12} className={isDefault ? "text-red-500" : "text-amber-500"} />
                          Brute-force exposure: <strong className="font-semibold text-zinc-700 dark:text-zinc-300">Username Disclosed</strong>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Hardening Blueprint for Admin Accounts */}
              <div className="bg-zinc-900 text-white rounded-2xl p-6 shadow-sm border border-zinc-800">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <Terminal size={18} className="text-emerald-400" />
                    <h5 className="font-semibold text-sm">How to Block Admin Account Enumeration</h5>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopyCode(`// Add to functions.php:
add_filter('rest_endpoints', function($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users']);
        unset($endpoints['/wp/v2/users/(?P<id>[\\d]+)']);
    }
    return $endpoints;
});`, 'users-code')}
                    className="px-3 py-1 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-200 transition-colors flex items-center gap-1.5"
                  >
                    {copiedCode === 'users-code' ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                    <span>{copiedCode === 'users-code' ? 'Copied' : 'Copy Filter'}</span>
                  </button>
                </div>
                <p className="text-xs text-zinc-400 mb-3">
                  Add this snippet to your theme's <code>functions.php</code> or a custom security plugin to prevent unauthenticated visitors from harvesting usernames via <code>/wp-json/wp/v2/users</code>:
                </p>
                <pre className="p-3.5 bg-black/50 rounded-xl text-xs font-mono text-emerald-400 overflow-x-auto">
{`add_filter('rest_endpoints', function($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users']);
        unset($endpoints['/wp/v2/users/(?P<id>[\\d]+)']);
    }
    return $endpoints;
});`}
                </pre>
              </div>
            </div>
          )}

          {/* TAB 3: PLUGINS */}
          {activeTab === 'plugins' && (
            <div className="space-y-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <Package size={16} className="text-indigo-500" />
                    Installed & Detected Plugins ({result.pluginsDetailed?.length || result.plugins?.length || 0})
                  </h5>
                  <p className="text-xs text-zinc-500 mt-0.5">
                    Identified via HTML link tags, script references, query strings, and direct readme.txt probes.
                  </p>
                </div>

                <a 
                  href="https://wordpress.org/plugins/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-indigo-600 dark:text-indigo-400 hover:underline flex items-center gap-1 self-start sm:self-center"
                >
                  WordPress Plugin Directory <ExternalLink size={12} />
                </a>
              </div>

              {(!result.pluginsDetailed || result.pluginsDetailed.length === 0) && (!result.plugins || result.plugins.length === 0) ? (
                <div className="p-8 text-center rounded-2xl border border-dashed border-zinc-300 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/50">
                  <Package size={32} className="mx-auto text-zinc-400 mb-2" />
                  <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">No plugins detected on the public interface</p>
                  <p className="text-xs text-zinc-500 mt-1 max-w-md mx-auto">
                    The target site might utilize server-side caching, minification, or custom asset URLs that mask plugin folder structures.
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {(result.pluginsDetailed && result.pluginsDetailed.length > 0 ? result.pluginsDetailed : result.plugins.map((p: string) => ({
                    slug: p,
                    name: p.replace(/-/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase()),
                    version: 'Detected',
                    detectionMethod: 'HTML Asset',
                    vulnerabilities: []
                  }))).map((plugin: any, i: number) => {
                    const hasVulns = plugin.vulnerabilities && plugin.vulnerabilities.length > 0;
                    return (
                      <div 
                        key={i} 
                        className={clsx(
                          "p-4 rounded-xl border bg-white dark:bg-zinc-900 shadow-sm flex flex-col justify-between transition-all",
                          hasVulns ? "border-red-500/40 bg-red-500/[0.02]" : "border-zinc-200 dark:border-zinc-800"
                        )}
                      >
                        <div>
                          <div className="flex items-start justify-between gap-2 mb-2">
                            <div>
                              <h6 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">{plugin.name}</h6>
                              <span className="font-mono text-[11px] text-zinc-500">/plugins/{plugin.slug}/</span>
                            </div>
                            <span className={clsx(
                              "px-2 py-0.5 rounded text-[10px] font-bold font-mono shrink-0",
                              plugin.version !== 'Detected' ? "bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20" : "bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400"
                            )}>
                              v{plugin.version}
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 mt-3 text-[11px]">
                            <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                              Method: {plugin.detectionMethod || 'HTML Asset'}
                            </span>
                            {hasVulns && (
                              <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 font-bold border border-red-500/20">
                                {plugin.vulnerabilities.length} CVEs
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-800 flex items-center justify-between text-xs">
                          <a
                            href={`https://wordpress.org/plugins/${plugin.slug}/`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-zinc-500 hover:text-indigo-600 dark:hover:text-indigo-400 flex items-center gap-1 text-[11px]"
                          >
                            Repository Info <ExternalLink size={10} />
                          </a>
                          {plugin.readmeUrl && (
                            <a
                              href={plugin.readmeUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-emerald-600 dark:text-emerald-400 hover:underline text-[11px]"
                            >
                              View Readme
                            </a>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 4: THEMES */}
          {activeTab === 'themes' && (
            <div className="space-y-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <LayoutTemplate size={16} className="text-emerald-500" />
                    Detected Themes & Templates ({result.themesDetailed?.length || result.themes?.length || 0})
                  </h5>
                  <p className="text-xs text-zinc-500 mt-0.5">
                    Extracted from HTML templates, asset links, and active style.css metadata.
                  </p>
                </div>

                <a 
                  href="https://wordpress.org/themes/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-emerald-600 dark:text-emerald-400 hover:underline flex items-center gap-1 self-start sm:self-center"
                >
                  WordPress Theme Directory <ExternalLink size={12} />
                </a>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {(result.themesDetailed && result.themesDetailed.length > 0 ? result.themesDetailed : result.themes.map((t: string) => ({
                  slug: t,
                  name: t.replace(/-/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase()),
                  version: 'Detected',
                  vulnerabilities: []
                }))).map((theme: any, i: number) => (
                  <div key={i} className="p-5 rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-sm flex flex-col justify-between">
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <span className="text-[10px] uppercase font-bold text-emerald-600 dark:text-emerald-400 tracking-wider">
                            {i === 0 ? 'Active Theme' : 'Detected Theme'}
                          </span>
                          <h6 className="font-bold text-base text-zinc-900 dark:text-zinc-100 mt-0.5">{theme.name}</h6>
                          <span className="font-mono text-xs text-zinc-500">/wp-content/themes/{theme.slug}/</span>
                        </div>
                        <span className="px-2.5 py-1 rounded-md text-xs font-mono font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                          v{theme.version}
                        </span>
                      </div>

                      {theme.description && (
                        <p className="text-xs text-zinc-500 mt-3 line-clamp-2">
                          {theme.description}
                        </p>
                      )}

                      <div className="mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-800/80 space-y-1.5 text-xs text-zinc-600 dark:text-zinc-400">
                        {theme.author && (
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Author:</span>
                            <span className="font-medium text-zinc-800 dark:text-zinc-200">
                              {theme.authorUri ? (
                                <a href={theme.authorUri} target="_blank" rel="noopener noreferrer" className="hover:underline text-emerald-600 dark:text-emerald-400">
                                  {theme.author}
                                </a>
                              ) : theme.author}
                            </span>
                          </div>
                        )}
                        {theme.isChildTheme && (
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Template Hierarchy:</span>
                            <span className="font-mono text-zinc-800 dark:text-zinc-200">Child theme of {theme.parentTheme}</span>
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-800 flex items-center justify-between">
                      <a
                        href={`https://wordpress.org/themes/${theme.slug}/`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-xs text-zinc-500 hover:text-emerald-600 dark:hover:text-emerald-400 flex items-center gap-1"
                      >
                        Theme Details <ExternalLink size={11} />
                      </a>
                      {theme.vulnerabilities?.length > 0 && (
                        <span className="text-xs font-bold text-red-500">
                          {theme.vulnerabilities.length} Known CVEs
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 5: VULNERABILITY SCANS */}
          {activeTab === 'vulns' && (
            <div className="space-y-4">
              {/* Filter Bar */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <ShieldAlert size={16} className="text-red-500" />
                    Known Security Vulnerabilities & CVE Cross-References ({result.vulnerabilities?.length || 0})
                  </h5>
                  <p className="text-xs text-zinc-500 mt-0.5">
                    Cross-referenced against verified CVE advisories for WordPress Core, installed plugins, and theme versions.
                  </p>
                </div>

                {/* Filter Pills */}
                <div className="flex flex-wrap items-center gap-1.5">
                  {(['all', 'Critical', 'High', 'Medium', 'Low'] as const).map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      onClick={() => setVulnFilter(lvl)}
                      className={clsx(
                        "px-2.5 py-1 rounded-lg text-xs font-semibold transition-all",
                        vulnFilter === lvl 
                          ? "bg-zinc-900 dark:bg-white text-white dark:text-zinc-950" 
                          : "bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200"
                      )}
                    >
                      {lvl === 'all' ? 'All Severities' : lvl}
                    </button>
                  ))}
                </div>
              </div>

              {filteredVulns.length === 0 ? (
                <div className="p-8 text-center rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-sm">
                  <CheckCircle2 size={36} className="mx-auto text-emerald-500 mb-2" />
                  <p className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">No known vulnerabilities detected for the active filter</p>
                  <p className="text-xs text-zinc-500 mt-1">
                    No publicly published high-severity CVEs match the detected software versions.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredVulns.map((vuln: any, i: number) => {
                    const isCrit = vuln.severity === 'Critical' || (typeof vuln.cvss === 'number' && vuln.cvss >= 9);
                    const isHigh = vuln.severity === 'High' || (typeof vuln.cvss === 'number' && vuln.cvss >= 7 && vuln.cvss < 9);
                    const isMed = vuln.severity === 'Medium' || (typeof vuln.cvss === 'number' && vuln.cvss >= 4 && vuln.cvss < 7);

                    return (
                      <div key={i} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl shadow-sm space-y-3">
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                          <div>
                            <span className="text-[11px] font-bold uppercase tracking-wider text-zinc-400 block mb-1">
                              {vuln.type || 'Vulnerability'}
                            </span>
                            <h6 className="font-semibold text-base text-zinc-900 dark:text-zinc-100">{vuln.title}</h6>
                          </div>

                          <div className="flex items-center gap-2 self-start">
                            {vuln.cvss && (
                              <span className={clsx(
                                "px-2.5 py-1 rounded-md text-xs font-bold font-mono shrink-0",
                                isCrit ? "bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20" :
                                isHigh ? "bg-orange-500/10 text-orange-600 dark:text-orange-400 border border-orange-500/20" :
                                isMed ? "bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20" :
                                "bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20"
                              )}>
                                CVSS: {typeof vuln.cvss === 'object' ? vuln.cvss.score : vuln.cvss}
                              </span>
                            )}
                            <span className={clsx(
                              "px-2.5 py-1 rounded-md text-xs font-bold shrink-0",
                              isCrit ? "bg-red-600 text-white" :
                              isHigh ? "bg-orange-600 text-white" :
                              isMed ? "bg-amber-600 text-white" : "bg-blue-600 text-white"
                            )}>
                              {vuln.severity || (isCrit ? 'Critical' : isHigh ? 'High' : 'Medium')}
                            </span>
                          </div>
                        </div>

                        {vuln.description && (
                          <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                            {vuln.description}
                          </p>
                        )}

                        {/* Mitigation & Fixed In */}
                        <div className="flex flex-wrap items-center gap-2 text-xs pt-2 border-t border-zinc-100 dark:border-zinc-800/80">
                          {vuln.fixed_in && (
                            <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-semibold border border-emerald-500/20">
                              <CheckCircle2 size={13} />
                              Fixed in: v{vuln.fixed_in} (Update Available)
                            </span>
                          )}

                          {vuln.cve && (
                            <a
                              href={`https://nvd.nist.gov/vuln/detail/${vuln.cve}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-2.5 py-1 rounded-md bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 font-mono text-[11px] font-semibold flex items-center gap-1 transition-colors"
                            >
                              {vuln.cve} <ExternalLink size={10} />
                            </a>
                          )}

                          {vuln.cwe && (
                            <span className="px-2.5 py-1 rounded-md bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-mono text-[11px]">
                              {vuln.cwe}
                            </span>
                          )}
                        </div>

                        {/* References Links */}
                        {vuln.references?.url && vuln.references.url.length > 0 && (
                          <div className="pt-2 text-[11px] flex flex-wrap gap-2 text-zinc-500 items-center">
                            <span className="font-semibold">References:</span>
                            {vuln.references.url.slice(0, 3).map((rUrl: string, ri: number) => (
                              <a 
                                key={ri}
                                href={rUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1 truncate max-w-xs"
                              >
                                {rUrl.replace('https://', '')} <ExternalLink size={9} />
                              </a>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 6: HARDENING & REMEDIATION */}
          {activeTab === 'hardening' && (
            <div className="space-y-6">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm">
                <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Shield className="text-emerald-500" size={16} />
                  Actionable WordPress Hardening Blueprint
                </h5>
                <p className="text-xs text-zinc-500 mt-1">
                  Step-by-step remediation tailored to secure discovered administrative interfaces, user enumeration endpoints, and remote vectors.
                </p>
              </div>

              {/* Hardening Checklist */}
              <div className="space-y-4">
                {/* Rule 1: Disable XML-RPC */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <span className="w-6 h-6 rounded-full bg-red-500/10 text-red-500 flex items-center justify-center font-bold text-xs">1</span>
                      <h6 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Disable XML-RPC (xmlrpc.php)</h6>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCode(`# Block WordPress xmlrpc.php requests
<Files xmlrpc.php>
order deny,allow
deny from all
</Files>`, 'rule-xmlrpc')}
                      className="px-2.5 py-1 rounded-md text-xs font-medium border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5 transition-colors"
                    >
                      {copiedCode === 'rule-xmlrpc' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      {copiedCode === 'rule-xmlrpc' ? 'Copied' : 'Copy .htaccess'}
                    </button>
                  </div>
                  <p className="text-xs text-zinc-500">
                    Prevents automated password brute-force amplification via <code>system.multicall</code> and reflection DDoS attacks via pingbacks.
                  </p>
                  <pre className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-800 overflow-x-auto">
{`<Files xmlrpc.php>
order deny,allow
deny from all
</Files>`}
                  </pre>
                </div>

                {/* Rule 2: Block Author Enumeration */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <span className="w-6 h-6 rounded-full bg-amber-500/10 text-amber-500 flex items-center justify-center font-bold text-xs">2</span>
                      <h6 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Block Author Query Enumeration (/?author=N)</h6>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCode(`# Block WordPress Author Scanning
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteCond %{QUERY_STRING} ^author=([0-9]*) [NC]
RewriteRule .* - [F,L]
</IfModule>`, 'rule-author')}
                      className="px-2.5 py-1 rounded-md text-xs font-medium border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5 transition-colors"
                    >
                      {copiedCode === 'rule-author' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      {copiedCode === 'rule-author' ? 'Copied' : 'Copy .htaccess'}
                    </button>
                  </div>
                  <p className="text-xs text-zinc-500">
                    Returns HTTP 403 Forbidden whenever an attacker tries to iterate through author IDs to find usernames.
                  </p>
                  <pre className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-800 overflow-x-auto">
{`<IfModule mod_rewrite.c>
RewriteEngine On
RewriteCond %{QUERY_STRING} ^author=([0-9]*) [NC]
RewriteRule .* - [F,L]
</IfModule>`}
                  </pre>
                </div>

                {/* Rule 3: Disable Directory Indexing */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <span className="w-6 h-6 rounded-full bg-indigo-500/10 text-indigo-500 flex items-center justify-center font-bold text-xs">3</span>
                      <h6 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Disable Directory Indexing</h6>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCode(`Options -Indexes`, 'rule-indexes')}
                      className="px-2.5 py-1 rounded-md text-xs font-medium border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5 transition-colors"
                    >
                      {copiedCode === 'rule-indexes' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      {copiedCode === 'rule-indexes' ? 'Copied' : 'Copy Rule'}
                    </button>
                  </div>
                  <p className="text-xs text-zinc-500">
                    Prevents browsers from showing index listings of folders like <code>/wp-content/uploads/</code>.
                  </p>
                  <pre className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-800 overflow-x-auto">
{`Options -Indexes`}
                  </pre>
                </div>

                {/* Rule 4: Restrict wp-config and Sensitive Files */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <span className="w-6 h-6 rounded-full bg-emerald-500/10 text-emerald-500 flex items-center justify-center font-bold text-xs">4</span>
                      <h6 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Protect Sensitive Configuration & Log Files</h6>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCode(`<FilesMatch "^(wp-config\\.php|\\.env|readme\\.html|license\\.txt|debug\\.log)">
Order allow,deny
Deny from all
</FilesMatch>`, 'rule-files')}
                      className="px-2.5 py-1 rounded-md text-xs font-medium border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5 transition-colors"
                    >
                      {copiedCode === 'rule-files' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      {copiedCode === 'rule-files' ? 'Copied' : 'Copy .htaccess'}
                    </button>
                  </div>
                  <p className="text-xs text-zinc-500">
                    Completely blocks public downloads of <code>wp-config.php</code>, <code>.env</code>, <code>debug.log</code>, and version files.
                  </p>
                  <pre className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-800 overflow-x-auto">
{`<FilesMatch "^(wp-config\\.php|\\.env|readme\\.html|license\\.txt|debug\\.log)">
Order allow,deny
Deny from all
</FilesMatch>`}
                  </pre>
                </div>
              </div>
            </div>
          )}

          {/* External Verification Links */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm">
            <h5 className="font-semibold text-xs text-zinc-400 uppercase tracking-wider mb-3 flex items-center gap-2">
              <Shield size={14} /> Security Knowledge Bases & Documentation
            </h5>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
              <a 
                href="https://wpscan.com/wordpresses" 
                target="_blank" 
                rel="noopener noreferrer" 
                className="flex items-center justify-between p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/60 transition-colors group"
              >
                <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">WPScan Vulnerability Database</span>
                <ExternalLink size={13} className="text-zinc-400 group-hover:text-emerald-500" />
              </a>
              <a 
                href="https://wordpress.org/documentation/article/hardening-wordpress/" 
                target="_blank" 
                rel="noopener noreferrer" 
                className="flex items-center justify-between p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/60 transition-colors group"
              >
                <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">Official WordPress Hardening Guide</span>
                <ExternalLink size={13} className="text-zinc-400 group-hover:text-emerald-500" />
              </a>
              <a 
                href="https://cve.mitre.org" 
                target="_blank" 
                rel="noopener noreferrer" 
                className="flex items-center justify-between p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/60 transition-colors group"
              >
                <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">MITRE CVE Dictionary</span>
                <ExternalLink size={13} className="text-zinc-400 group-hover:text-emerald-500" />
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
