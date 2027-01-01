import React, { useState, useCallback } from 'react';
import {
  ShieldCheck,
  Upload,
  FileText,
  Globe,
  Search,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Download,
  RefreshCw,
  Shield,
  Key,
  Check,
  FileCheck,
  FileCode,
  Zap,
  Layers,
  Terminal,
  Crosshair,
  Bug,
  Share2,
  Server,
  Activity,
  Box,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import DockerSandboxPanel from './DockerSandboxPanel';

interface MetaDefenderSandboxProps {
  initialTarget?: string | null;
}

interface ServiceReport {
  service: string;
  category: string;
  configured: boolean;
  queried: boolean;
  status: string;
  summary: string;
}

interface ThreatScoreBreakdownItem {
  source: string;
  category: string;
  points: number;
  status: string;
  reason: string;
}

interface EngineResult {
  name: string;
  source?: string;
  infected?: boolean;
  detected?: boolean;
  verdict?: string;
  threatName?: string | null;
  detail?: string;
  definitionTime?: string | null;
}

const EICAR_DEMO_STRING =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const EICAR_DEMO_SHA256 =
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

function getServiceBadgeStyle(status: string) {
  switch (status) {
    case 'malicious':
      return 'bg-red-500/15 text-red-500 border-red-500/30';
    case 'test_signature':
    case 'suspicious':
      return 'bg-amber-500/15 text-amber-500 border-amber-500/30';
    case 'trusted':
    case 'clean':
      return 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30';
    case 'error':
      return 'bg-orange-500/15 text-orange-400 border-orange-500/30';
    case 'unconfigured':
      return 'bg-zinc-500/10 text-zinc-400 border-zinc-500/20';
    default:
      return 'bg-zinc-500/10 text-zinc-400 border-zinc-500/20';
  }
}

function getServiceLabel(status: string) {
  switch (status) {
    case 'malicious':
      return 'FLAGGED';
    case 'test_signature':
      return 'EICAR TEST';
    case 'suspicious':
      return 'WARNING / TEST';
    case 'trusted':
      return 'NSRL TRUSTED';
    case 'clean':
      return 'CLEAN';
    case 'unconfigured':
      return 'NO KEY';
    case 'error':
      return 'ERROR';
    default:
      return 'UNINDEXED';
  }
}

function isPositiveCleanVerdict(verdict?: string) {
  return verdict === 'Clean' || verdict === 'Trusted / Clean';
}

function isWarningVerdict(verdict?: string) {
  return verdict === 'Suspicious' || verdict === 'Test Signature (EICAR)';
}

export default function MetaDefenderSandbox({ initialTarget }: MetaDefenderSandboxProps) {
  const [activeTab, setActiveTab] = useState<'file' | 'docker' | 'url' | 'hash' | 'api'>('file');

  // API Key State
  const [apiKey, setApiKey] = useState(() => localStorage.getItem('metadefender_api_key') || '');
  const [filescanApiKey, setFilescanApiKey] = useState(
    () => localStorage.getItem('filescan_api_key') || ''
  );
  const [vtApiKey, setVtApiKey] = useState(() => localStorage.getItem('vt_api_key') || '');
  const [abusechApiKey, setAbusechApiKey] = useState(
    () => localStorage.getItem('abusech_api_key') || ''
  );
  const [apiKeySaved, setApiKeySaved] = useState(false);

  // File Upload State
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [enableCdr, setEnableCdr] = useState(true);
  const [enableDockerSandbox, setEnableDockerSandbox] = useState(true);
  const [sandboxProfile, setSandboxProfile] = useState<'strict-airgap' | 'standard-cdr' | 'deep-yara'>('strict-airgap');
  const [fileLoading, setFileLoading] = useState(false);
  const [fileResult, setFileResult] = useState<any>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  // URL State
  const [urlInput, setUrlInput] = useState(initialTarget || '');
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlResult, setUrlResult] = useState<any>(null);
  const [urlError, setUrlError] = useState<string | null>(null);

  // Hash State
  const [hashInput, setHashInput] = useState('');
  const [hashLoading, setHashLoading] = useState(false);
  const [hashResult, setHashResult] = useState<any>(null);
  const [hashError, setHashError] = useState<string | null>(null);

  // Per-AV Engine Filter State
  const [engineFilter, setEngineFilter] = useState<'all' | 'flagged' | 'clean'>('all');
  const [engineSearch, setEngineSearch] = useState('');

  const configuredKeyCount = [apiKey, filescanApiKey, vtApiKey, abusechApiKey].filter((k) =>
    k.trim()
  ).length;

  const handleSaveApiKeys = () => {
    localStorage.setItem('metadefender_api_key', apiKey.trim());
    localStorage.setItem('filescan_api_key', filescanApiKey.trim());
    localStorage.setItem('vt_api_key', vtApiKey.trim());
    localStorage.setItem('abusech_api_key', abusechApiKey.trim());
    setApiKeySaved(true);
    setTimeout(() => setApiKeySaved(false), 3000);
  };

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
    }
  };

  const handleLoadDemoFile = (filename: string, content: string, type: string) => {
    const blob = new Blob([content], { type });
    const demoFile = new File([blob], filename, { type });
    setFile(demoFile);
    setFileError(null);
  };

  const downloadSanitizedPreview = () => {
    const content = fileResult?.cdrDetails?.sanitizedPreview;
    if (!content) return;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sanitized_${fileResult.fileName || 'file.txt'}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const analyzeFile = async () => {
    if (!file) return;

    setFileLoading(true);
    setFileError(null);
    setFileResult(null);

    const formData = new FormData();
    formData.append('file', file);
    formData.append('enableCdr', String(enableCdr));
    formData.append('enableDockerSandbox', String(enableDockerSandbox));
    formData.append('sandboxProfile', sandboxProfile);
    if (apiKey.trim()) formData.append('apiKey', apiKey.trim());
    if (filescanApiKey.trim()) formData.append('filescanApiKey', filescanApiKey.trim());
    if (vtApiKey.trim()) formData.append('vtApiKey', vtApiKey.trim());
    if (abusechApiKey.trim()) formData.append('abusechApiKey', abusechApiKey.trim());

    try {
      const res = await apiClient.post('/api/metadefender/file/analyze', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setFileResult(res.data);
    } catch (err: any) {
      setFileError(
        err.response?.data?.error ||
          err.message ||
          'Failed to analyze file across multi-service CDR & sandbox engines.'
      );
    } finally {
      setFileLoading(false);
    }
  };

  const analyzeUrl = async (overrideUrl?: string) => {
    const target = (overrideUrl ?? urlInput).trim();
    if (!target) return;
    if (overrideUrl !== undefined) setUrlInput(overrideUrl);

    setUrlLoading(true);
    setUrlError(null);
    setUrlResult(null);

    try {
      const res = await apiClient.post('/api/metadefender/url/analyze', {
        url: target,
        apiKey: apiKey.trim() || undefined,
        filescanApiKey: filescanApiKey.trim() || undefined,
        vtApiKey: vtApiKey.trim() || undefined,
        abusechApiKey: abusechApiKey.trim() || undefined,
      });
      setUrlResult(res.data);
    } catch (err: any) {
      setUrlError(err.response?.data?.error || err.message || 'Failed to analyze URL.');
    } finally {
      setUrlLoading(false);
    }
  };

  const lookupHash = async (hashToSearch?: string) => {
    const targetHash = (hashToSearch ?? hashInput).trim();
    if (!targetHash) return;
    if (hashToSearch !== undefined) setHashInput(hashToSearch);

    setHashLoading(true);
    setHashError(null);
    setHashResult(null);

    try {
      const res = await apiClient.get(`/api/metadefender/hash/${encodeURIComponent(targetHash)}`, {
        params: {
          apiKey: apiKey.trim() || undefined,
          filescanApiKey: filescanApiKey.trim() || undefined,
          vtApiKey: vtApiKey.trim() || undefined,
          abusechApiKey: abusechApiKey.trim() || undefined,
        },
      });
      setHashResult(res.data);
    } catch (err: any) {
      setHashError(err.response?.data?.error || err.message || 'Hash lookup failed.');
    } finally {
      setHashLoading(false);
    }
  };

  const renderThreatScoreBreakdown = (
    score?: number,
    breakdown?: ThreatScoreBreakdownItem[],
    formula?: string
  ) => {
    if (typeof score !== 'number' || !Array.isArray(breakdown) || breakdown.length === 0) {
      return null;
    }
    const barColor =
      score >= 70 ? 'bg-red-500' : score >= 30 ? 'bg-amber-500' : 'bg-emerald-500';
    const textColor =
      score >= 70 ? 'text-red-500' : score >= 30 ? 'text-amber-500' : 'text-emerald-500';

    return (
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-100 dark:border-zinc-800 pb-4">
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-amber-500/10 text-amber-500 rounded-xl">
              <Activity size={18} />
            </div>
            <div>
              <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                Threat Score Breakdown ({score} / 100)
              </h4>
              <p className="text-xs text-zinc-500">
                {formula || 'Weighted risk contributions returned by each queried service and scanner'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <div className="w-32 h-2.5 bg-zinc-200 dark:bg-zinc-800 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ${barColor}`}
                style={{ width: `${Math.max(score > 0 ? 4 : 0, score)}%` }}
              />
            </div>
            <span className={`font-mono text-base font-bold ${textColor}`}>
              {score}/100
            </span>
          </div>
        </div>

        <div className="space-y-2.5">
          {breakdown.map((item, idx) => {
            const pct = Math.min(100, Math.max(0, item.points));
            const rowBarColor =
              pct >= 70 ? 'bg-red-500' : pct >= 30 ? 'bg-amber-500' : 'bg-emerald-500';
            return (
              <div
                key={`${item.source}-${idx}`}
                className="p-3.5 rounded-2xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100 truncate">
                      {item.source}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500">
                      ({item.category})
                    </span>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <span
                      className={`px-2 py-0.5 rounded border text-[9px] font-mono font-bold uppercase ${getServiceBadgeStyle(
                        item.status
                      )}`}
                    >
                      {getServiceLabel(item.status)}
                    </span>
                    <span
                      className={`text-xs font-mono font-bold px-2 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 ${
                        pct >= 70
                          ? 'text-red-500'
                          : pct >= 30
                            ? 'text-amber-500'
                            : 'text-emerald-500'
                      }`}
                    >
                      {pct > 0 ? `+${pct}` : '0'} pts
                    </span>
                  </div>
                </div>

                <div className="w-full h-1.5 bg-zinc-200 dark:bg-zinc-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${rowBarColor}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>

                <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  {item.reason}
                </p>
              </div>
            );
          })}
        </div>
      </div>
    );
  };

  const renderEngineMatrix = (
    engines?: EngineResult[],
    title = 'Per-Engine Antivirus & Threat Results'
  ) => {
    if (!Array.isArray(engines) || engines.length === 0) return null;

    const flaggedCount = engines.filter((e) => Boolean(e.infected ?? e.detected)).length;
    const cleanCount = engines.length - flaggedCount;
    const q = engineSearch.trim().toLowerCase();

    const filtered = engines.filter((eng) => {
      const isFlagged = Boolean(eng.infected ?? eng.detected);
      if (engineFilter === 'flagged' && !isFlagged) return false;
      if (engineFilter === 'clean' && isFlagged) return false;
      if (!q) return true;
      return (
        eng.name.toLowerCase().includes(q) ||
        (eng.source || '').toLowerCase().includes(q) ||
        (eng.threatName || '').toLowerCase().includes(q) ||
        (eng.detail || '').toLowerCase().includes(q)
      );
    });

    return (
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Layers size={18} className="text-emerald-500" />
              {title}
            </h4>
            <p className="text-xs text-zinc-500 mt-0.5 font-mono">
              {flaggedCount} Flagged • {cleanCount} Clean / Unflagged • {engines.length} Total Engine(s)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex p-0.5 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-[11px] font-mono">
              {([
                { id: 'all', label: `All (${engines.length})` },
                { id: 'flagged', label: `Flagged (${flaggedCount})` },
                { id: 'clean', label: `Clean (${cleanCount})` },
              ] as const).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setEngineFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-lg transition-colors ${
                    engineFilter === tab.id
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 font-bold shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search
                size={13}
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-400"
              />
              <input
                type="text"
                value={engineSearch}
                onChange={(e) => setEngineSearch(e.target.value)}
                placeholder="Filter engine or threat..."
                className="pl-7 pr-3 py-1.5 text-xs font-mono bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl focus:outline-none focus:ring-1 focus:ring-emerald-500 w-44"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-2xl">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                <th className="py-2.5 px-4">AV Engine / Scanner</th>
                <th className="py-2.5 px-3">Provider Source</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-4">Returned Threat / Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 font-mono">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-zinc-500">
                    No AV engines match the active filter.
                  </td>
                </tr>
              ) : (
                filtered.map((engine, idx) => {
                  const isFlagged = Boolean(engine.infected ?? engine.detected);
                  const verdictLabel =
                    engine.verdict || (isFlagged ? 'Detected' : 'Clean');
                  const isWarning =
                    verdictLabel === 'Suspicious' || verdictLabel === 'Test Signature';

                  return (
                    <tr
                      key={`${engine.name}-${idx}`}
                      className={
                        isFlagged
                          ? isWarning
                            ? 'bg-amber-500/[0.04]'
                            : 'bg-red-500/[0.05]'
                          : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/30'
                      }
                    >
                      <td className="py-2.5 px-4 font-bold text-zinc-900 dark:text-zinc-100">
                        {engine.name}
                      </td>
                      <td className="py-2.5 px-3 text-[11px] text-zinc-500">
                        {engine.source || 'Multi-Engine Matrix'}
                      </td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            isFlagged
                              ? isWarning
                                ? 'bg-amber-500/15 text-amber-500 border border-amber-500/30'
                                : 'bg-red-500 text-white'
                              : verdictLabel === 'Trusted'
                                ? 'bg-emerald-500/15 text-emerald-500 border border-emerald-500/30'
                                : verdictLabel === 'Unindexed'
                                  ? 'bg-zinc-500/10 text-zinc-400 border border-zinc-500/20'
                                  : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20'
                          }`}
                        >
                          {verdictLabel}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-[11px]">
                        <span
                          className={
                            isFlagged
                              ? isWarning
                                ? 'text-amber-500 font-semibold'
                                : 'text-red-500 font-semibold'
                              : 'text-zinc-500'
                          }
                        >
                          {engine.threatName || engine.detail || 'No threat detected'}
                        </span>
                        {engine.definitionTime && (
                          <span className="block text-[10px] text-zinc-500">
                            Updated: {engine.definitionTime}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    );
  };

  const renderServicesGrid = (services?: ServiceReport[]) => {
    if (!Array.isArray(services) || services.length === 0) return null;
    return (
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <Server size={17} className="text-blue-500" />
            Multi-Service Threat Intelligence Feed Matrix
          </h4>
          <span className="text-[11px] font-mono text-zinc-500">
            {services.filter((s) => s.queried).length} / {services.length} services queried live
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {services.map((svc) => (
            <div
              key={svc.service}
              className="p-3.5 rounded-2xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-xs font-bold text-zinc-900 dark:text-zinc-100 truncate">
                    {svc.service}
                  </p>
                  <p className="text-[10px] font-mono text-zinc-500 truncate">{svc.category}</p>
                </div>
                <span
                  className={`px-2 py-0.5 rounded border text-[9px] font-mono font-bold uppercase shrink-0 ${getServiceBadgeStyle(
                    svc.status
                  )}`}
                >
                  {getServiceLabel(svc.status)}
                </span>
              </div>
              <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed">
                {svc.summary}
              </p>
            </div>
          ))}
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="p-3 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-2xl">
              <ShieldCheck size={28} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100">
                  CDR &amp; Multi-Service Threat Sandbox
                </h3>
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 font-mono">
                  Docker CDR + ClamAV + YARA + Cloud TI
                </span>
              </div>
              <p className="text-xs text-zinc-500 mt-1 leading-relaxed">
                Self-hosted isolated Docker CDR &amp; ClamAV malware sandbox combined with YARA inspection, Team Cymru MHR, CIRCL Hashlookup (NSRL), Spamhaus DBL/SURBL, and optional cloud AV APIs.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setActiveTab('api')}
              className={`px-3.5 py-2 rounded-xl text-xs font-medium border transition-colors flex items-center gap-1.5 ${
                configuredKeyCount > 0
                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <Key size={14} />
              <span>
                {configuredKeyCount > 0
                  ? `${configuredKeyCount} Cloud Key${configuredKeyCount > 1 ? 's' : ''} Active`
                  : 'Configure Cloud API Keys'}
              </span>
            </button>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="flex items-center gap-2 mt-6 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 overflow-x-auto">
          <button
            onClick={() => setActiveTab('file')}
            className={`px-4 py-2.5 rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
              activeTab === 'file'
                ? 'bg-emerald-600 text-white shadow-md'
                : 'bg-zinc-100 dark:bg-zinc-800/60 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <FileCheck size={16} />
            <span>File CDR &amp; Multi-Engine Scan</span>
          </button>

          <button
            onClick={() => setActiveTab('docker')}
            className={`px-4 py-2.5 rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
              activeTab === 'docker'
                ? 'bg-emerald-600 text-white shadow-md'
                : 'bg-zinc-100 dark:bg-zinc-800/60 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <Box size={16} />
            <span>Self-Hosted Docker Sandbox</span>
          </button>

          <button
            onClick={() => setActiveTab('url')}
            className={`px-4 py-2.5 rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
              activeTab === 'url'
                ? 'bg-emerald-600 text-white shadow-md'
                : 'bg-zinc-100 dark:bg-zinc-800/60 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <Globe size={16} />
            <span>URL &amp; Domain Security Analysis</span>
          </button>

          <button
            onClick={() => setActiveTab('hash')}
            className={`px-4 py-2.5 rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
              activeTab === 'hash'
                ? 'bg-emerald-600 text-white shadow-md'
                : 'bg-zinc-100 dark:bg-zinc-800/60 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <Search size={16} />
            <span>Threat Hash Reputation Lookup</span>
          </button>

          <button
            onClick={() => setActiveTab('api')}
            className={`px-4 py-2.5 rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
              activeTab === 'api'
                ? 'bg-emerald-600 text-white shadow-md'
                : 'bg-zinc-100 dark:bg-zinc-800/60 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <Key size={16} />
            <span>API Settings</span>
          </button>
        </div>
      </div>

      {/* TAB 1: File CDR & Multi-AV Sandbox */}
      {activeTab === 'file' && (
        <div className="space-y-6">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                  Upload File for Byte-Level CDR &amp; Multi-Service Inspection
                </h4>
                <p className="text-xs text-zinc-500">
                  Computes cryptographic digests, queries Team Cymru MHR &amp; CIRCL NSRL, scans for EICAR/VBA/PDF-JS threats, and invokes configured cloud AV engines.
                </p>
              </div>

              {/* CDR & Self-Hosted Docker Sandbox Toggles */}
              <div className="flex flex-wrap items-center gap-2.5">
                <label className="flex items-center gap-2.5 cursor-pointer select-none bg-zinc-50 dark:bg-zinc-950 p-2 rounded-xl border border-zinc-200 dark:border-zinc-800">
                  <input
                    type="checkbox"
                    checked={enableDockerSandbox}
                    onChange={(e) => setEnableDockerSandbox(e.target.checked)}
                    className="w-4 h-4 text-emerald-600 rounded focus:ring-emerald-500"
                  />
                  <div className="text-xs">
                    <span className="font-semibold text-zinc-800 dark:text-zinc-200 block">
                      Docker CDR &amp; ClamAV Sandbox
                    </span>
                    <span className="text-[10px] text-zinc-500">
                      Isolated container YARA, entropy &amp; AV
                    </span>
                  </div>
                </label>

                {enableDockerSandbox && (
                  <select
                    value={sandboxProfile}
                    onChange={(e) =>
                      setSandboxProfile(e.target.value as 'strict-airgap' | 'standard-cdr' | 'deep-yara')
                    }
                    aria-label="Docker sandbox isolation profile"
                    className="px-2.5 py-2 rounded-xl text-xs font-medium bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-800 dark:text-zinc-200"
                  >
                    <option value="strict-airgap">Strict Air-Gap</option>
                    <option value="standard-cdr">Standard CDR</option>
                    <option value="deep-yara">Deep YARA</option>
                  </select>
                )}

                <label className="flex items-center gap-2.5 cursor-pointer select-none bg-zinc-50 dark:bg-zinc-950 p-2 rounded-xl border border-zinc-200 dark:border-zinc-800">
                  <input
                    type="checkbox"
                    checked={enableCdr}
                    onChange={(e) => setEnableCdr(e.target.checked)}
                    className="w-4 h-4 text-emerald-600 rounded focus:ring-emerald-500"
                  />
                  <div className="text-xs">
                    <span className="font-semibold text-zinc-800 dark:text-zinc-200 block">
                      Deep CDR Sanitization
                    </span>
                    <span className="text-[10px] text-zinc-500">
                      Strip active macros, JS &amp; test vectors
                    </span>
                  </div>
                </label>
              </div>
            </div>

            {/* File Dropzone */}
            <div
              className={`relative border-2 border-dashed rounded-2xl p-8 text-center transition-all ${
                dragActive
                  ? 'border-emerald-500 bg-emerald-500/5'
                  : 'border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
              }`}
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
            >
              <input
                type="file"
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                onChange={handleFileChange}
              />
              <div className="flex flex-col items-center gap-3">
                <div className="p-3 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-2xl">
                  <Upload size={32} />
                </div>
                <div>
                  <p className="text-sm font-medium text-zinc-800 dark:text-zinc-200">
                    {file ? file.name : 'Drag and drop your file here, or click to browse'}
                  </p>
                  <p className="text-xs text-zinc-500 mt-1">
                    {file
                      ? `${(file.size / 1024).toFixed(2)} KB — Ready for Multi-Service Scan & CDR`
                      : 'PDF, DOCX, XLSX, TXT, EXE, ZIP, PNG (Max 50MB)'}
                  </p>
                </div>
              </div>
            </div>

            {/* Quick Demo Files & Submit Button */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-zinc-500 font-medium">Load Test Sample:</span>
                <button
                  type="button"
                  onClick={() => handleLoadDemoFile('eicar.com.txt', EICAR_DEMO_STRING, 'text/plain')}
                  className="px-3 py-1.5 bg-red-500/10 hover:bg-red-500/20 text-red-500 rounded-xl text-xs font-medium transition-colors border border-red-500/25 flex items-center gap-1.5"
                >
                  <AlertTriangle size={13} /> EICAR Test File
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleLoadDemoFile(
                      'Financial_Invoice_Macro.docx',
                      'PK\x03\x04Demo Document with VBA Macro Payload:\nSub AutoOpen()\n  CreateObject("WScript.Shell")\nEnd Sub',
                      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
                    )
                  }
                  className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-medium transition-colors border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5"
                >
                  <FileCode size={13} className="text-amber-500" /> Macro DOCX
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleLoadDemoFile(
                      'clean_readme.txt',
                      'Standard benign configuration note with zero active scripts.',
                      'text/plain'
                    )
                  }
                  className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-medium transition-colors border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5"
                >
                  <FileText size={13} className="text-emerald-500" /> Benign File
                </button>
              </div>

              <button
                onClick={analyzeFile}
                disabled={!file || fileLoading}
                className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shadow-md"
              >
                {fileLoading ? <RefreshCw className="animate-spin" size={16} /> : <Zap size={16} />}
                <span>{fileLoading ? 'Querying Services...' : 'Analyze & Disarm File'}</span>
              </button>
            </div>
          </div>

          {fileError && (
            <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-2xl p-4 text-xs flex items-start gap-3">
              <AlertTriangle size={18} className="shrink-0 mt-0.5" />
              <p>{fileError}</p>
            </div>
          )}

          {/* File Analysis Result Display */}
          {fileResult && (
            <div className="space-y-6 animate-in fade-in duration-200">
              {/* Overall Summary Bar */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Aggregated Verdict
                  </p>
                  <div className="flex items-center gap-2">
                    <span
                      className={`text-lg font-bold ${
                        fileResult.verdict === 'Clean'
                          ? 'text-emerald-500'
                          : fileResult.verdict === 'Suspicious'
                            ? 'text-amber-500'
                            : 'text-red-500'
                      }`}
                    >
                      {fileResult.verdict}
                    </span>
                    {fileResult.verdict === 'Clean' ? (
                      <CheckCircle2 className="text-emerald-500" size={18} />
                    ) : (
                      <AlertTriangle
                        className={fileResult.verdict === 'Suspicious' ? 'text-amber-500' : 'text-red-500'}
                        size={18}
                      />
                    )}
                  </div>
                </div>

                {fileResult.filescanData && (
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                    <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                      Threat Score
                    </p>
                    <div className="flex items-center gap-2">
                      <span
                        className={`text-xl font-bold font-mono ${
                          fileResult.filescanData.threatScore >= 70
                            ? 'text-red-500'
                            : fileResult.filescanData.threatScore >= 30
                              ? 'text-amber-500'
                              : 'text-emerald-500'
                        }`}
                      >
                        {fileResult.filescanData.threatScore} / 100
                      </span>
                    </div>
                  </div>
                )}

                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Engine Detections
                  </p>
                  <p className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                    {fileResult.detectedCount} / {fileResult.totalEngines}{' '}
                    <span className="text-xs font-normal text-zinc-500">Engines</span>
                  </p>
                </div>

                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    CDR Status
                  </p>
                  <span className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 px-2.5 py-1 rounded-lg border border-emerald-500/20">
                    <ShieldCheck size={14} /> {fileResult.cdrStatus || 'Verified'}
                  </span>
                </div>

                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    SHA-256 Digest
                  </p>
                  <p
                    className="text-xs font-mono truncate text-zinc-600 dark:text-zinc-400"
                    title={fileResult.sha256}
                  >
                    {fileResult.sha256}
                  </p>
                </div>
              </div>

              {/* Self-Hosted Docker Sandbox Summary Card (when enabled) */}
              {fileResult.dockerSandbox && (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Box size={16} className="text-emerald-500" />
                      <span className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                        {fileResult.dockerSandbox.runtimeLabel}
                      </span>
                      <span className="text-xs font-mono text-zinc-500">
                        · {fileResult.dockerSandbox.magicType}
                      </span>
                    </div>
                    <p className="text-xs text-zinc-500 font-mono tabular-nums">
                      Entropy {Number(fileResult.dockerSandbox.entropy || 0).toFixed(2)}/8.0 ·{' '}
                      {fileResult.dockerSandbox.yaraMatches?.length || 0} YARA hit(s) · ClamAV:{' '}
                      {fileResult.dockerSandbox.clamav?.signature || fileResult.dockerSandbox.clamav?.status || 'offline'}
                      {fileResult.dockerSandbox.extensionMismatch ? ' · EXTENSION SPOOFING DETECTED' : ''}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => setActiveTab('docker')}
                    className="px-3.5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5 whitespace-nowrap transition-colors shrink-0"
                  >
                    <Box size={14} className="text-emerald-500" />
                    <span>Open Docker Sandbox Console</span>
                  </button>
                </div>
              )}

              {/* Threat Score Breakdown */}
              {renderThreatScoreBreakdown(
                fileResult.threatScore ?? fileResult.filescanData?.threatScore,
                fileResult.threatScoreBreakdown,
                fileResult.threatScoreFormula
              )}

              {/* Multi-Service Feed Breakdown */}
              {renderServicesGrid(fileResult.services)}

              {/* CDR Disarm & Sanitization Details */}
              {fileResult.cdrDetails && (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 bg-emerald-500/10 text-emerald-500 rounded-xl">
                        <Shield size={18} />
                      </div>
                      <div>
                        <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                          CDR Content Disarm &amp; Reconstruction Report
                        </h4>
                        <p className="text-xs text-zinc-500">
                          Byte-level structural inspection and active content sanitization
                        </p>
                      </div>
                    </div>

                    {fileResult.cdrDetails.sanitizedPreview && (
                      <button
                        type="button"
                        onClick={downloadSanitizedPreview}
                        className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm"
                      >
                        <Download size={14} /> Download Sanitized Copy
                      </button>
                    )}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
                    <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                      <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                        Original Format
                      </p>
                      <p className="font-bold text-zinc-800 dark:text-zinc-200">
                        {fileResult.cdrDetails.originalFormat}
                      </p>
                    </div>
                    <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                      <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                        Sanitized Output
                      </p>
                      <p className="font-bold text-emerald-600 dark:text-emerald-400">
                        {fileResult.cdrDetails.sanitizedFormat}
                      </p>
                    </div>
                    <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                      <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                        Disarmed Vectors
                      </p>
                      <p
                        className={`font-bold ${
                          fileResult.cdrDetails.removedElementsCount > 0
                            ? 'text-amber-500'
                            : 'text-emerald-500'
                        }`}
                      >
                        {fileResult.cdrDetails.removedElementsCount} Threat Vector(s) Stripped
                      </p>
                    </div>
                  </div>

                  {fileResult.cdrDetails.sanitizationLog?.length > 0 && (
                    <div className="space-y-2">
                      <p className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                        Sanitization Audit Stream:
                      </p>
                      <div className="p-4 bg-zinc-950 border border-zinc-800 rounded-2xl font-mono text-xs text-emerald-400 space-y-1 max-h-40 overflow-y-auto">
                        {fileResult.cdrDetails.sanitizationLog.map((log: string, idx: number) => (
                          <div key={idx} className="flex items-center gap-2">
                            <span className="text-zinc-600 text-[10px]">&gt;</span>
                            <span>{log}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Observed Indicators & YARA / MITRE */}
              {fileResult.filescanData &&
                (fileResult.filescanData.mitreAttck?.length > 0 ||
                  fileResult.filescanData.yaraMatches?.length > 0 ||
                  fileResult.filescanData.networkIocs?.length > 0) && (
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-6">
                    <div className="flex items-center gap-2.5 border-b border-zinc-100 dark:border-zinc-800 pb-4">
                      <div className="p-2 bg-indigo-500/10 text-indigo-500 rounded-xl">
                        <Crosshair size={20} />
                      </div>
                      <div>
                        <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                          Observed YARA, MITRE ATT&amp;CK &amp; Extracted Artifacts
                        </h4>
                        <p className="text-xs text-zinc-500">
                          Only indicators genuinely observed inside the uploaded payload are listed
                        </p>
                      </div>
                    </div>

                    {fileResult.filescanData.mitreAttck?.length > 0 && (
                      <div className="space-y-3">
                        <div className="flex items-center gap-2">
                          <Bug size={16} className="text-amber-500" />
                          <h5 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                            MITRE ATT&amp;CK Techniques:
                          </h5>
                        </div>
                        <div className="flex flex-wrap gap-2.5">
                          {fileResult.filescanData.mitreAttck.map((mitre: any, i: number) => (
                            <div
                              key={i}
                              className="p-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs flex items-center gap-2"
                            >
                              <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 font-mono font-bold text-[10px] border border-red-500/20">
                                {mitre.id}
                              </span>
                              <div>
                                <span className="font-bold text-zinc-800 dark:text-zinc-200">
                                  {mitre.name}
                                </span>
                                <span className="text-[10px] text-zinc-500 block">
                                  Tactic: {mitre.tactic}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                      <div className="space-y-3">
                        <h5 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-2">
                          <Terminal size={15} className="text-purple-500" />
                          Matched Rules ({fileResult.filescanData.yaraMatches?.length || 0})
                        </h5>
                        {fileResult.filescanData.yaraMatches?.length > 0 ? (
                          <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                            {fileResult.filescanData.yaraMatches.map((yara: any, i: number) => (
                              <div
                                key={i}
                                className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono"
                              >
                                <div>
                                  <p className="font-bold text-purple-600 dark:text-purple-400">
                                    {yara.rule}
                                  </p>
                                  <p className="text-[10px] text-zinc-500">{yara.author}</p>
                                </div>
                                <span className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-400 text-[10px] font-bold">
                                  {yara.category}
                                </span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className="text-xs text-zinc-500 italic">No YARA rules triggered.</p>
                        )}
                      </div>

                      <div className="space-y-3">
                        <h5 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-2">
                          <Share2 size={15} className="text-cyan-500" />
                          Extracted URLs &amp; Public IPs (
                          {fileResult.filescanData.networkIocs?.length || 0})
                        </h5>
                        {fileResult.filescanData.networkIocs?.length > 0 ? (
                          <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                            {fileResult.filescanData.networkIocs.map((ioc: any, i: number) => (
                              <div
                                key={i}
                                className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono"
                              >
                                <div className="min-w-0 pr-2">
                                  <p className="font-bold text-cyan-600 dark:text-cyan-400 truncate">
                                    {ioc.domain}
                                  </p>
                                  <p className="text-[10px] text-zinc-500">
                                    {ioc.ip} ({ioc.protocol})
                                  </p>
                                </div>
                                <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-500 text-[10px] font-bold shrink-0">
                                  {ioc.status}
                                </span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className="text-xs text-zinc-500 italic">
                            No embedded URLs or public IPs found inside the file.
                          </p>
                        )}
                      </div>
                    </div>
                  </div>
                )}

              {/* Per-Engine Antivirus & Threat Results */}
              {renderEngineMatrix(
                fileResult.engines,
                'Multi-Engine Antivirus & Threat Scan Matrix'
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB: Self-Hosted Docker CDR & Malware Sandbox */}
      {activeTab === 'docker' && <DockerSandboxPanel />}

      {/* TAB 2: URL & Domain Analysis */}
      {activeTab === 'url' && (
        <div className="space-y-6">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
            <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Multi-Service URL &amp; Domain Reputation Analysis
            </h4>
            <p className="text-xs text-zinc-500">
              Cross-checks DNS resolution, Spamhaus DBL, SURBL, live payload inspection for EICAR test signatures, plus optional OPSWAT MetaDefender, VirusTotal, FileScan.io &amp; URLhaus.
            </p>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-zinc-500">Quick Tests:</span>
              <button
                type="button"
                onClick={() => analyzeUrl('eicar.org')}
                className="px-2.5 py-1 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-500 font-mono hover:bg-amber-500/20 transition-colors"
              >
                eicar.org
              </button>
              <button
                type="button"
                onClick={() => analyzeUrl('https://secure.eicar.org/eicar.com')}
                className="px-2.5 py-1 rounded-lg bg-red-500/10 border border-red-500/25 text-red-500 font-mono hover:bg-red-500/20 transition-colors"
              >
                eicar.org/eicar.com
              </button>
              <button
                type="button"
                onClick={() => analyzeUrl('https://github.com/login')}
                className="px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-500 font-mono hover:bg-emerald-500/20 transition-colors"
              >
                github.com/login (False-Positive Check)
              </button>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative flex-1">
                <Globe size={16} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && analyzeUrl()}
                  placeholder="e.g. eicar.org or https://example.com"
                  className="w-full pl-9 pr-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>

              <button
                onClick={() => analyzeUrl()}
                disabled={!urlInput.trim() || urlLoading}
                className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shrink-0 shadow-md"
              >
                {urlLoading ? (
                  <RefreshCw className="animate-spin" size={16} />
                ) : (
                  <Search size={16} />
                )}
                <span>Scan URL</span>
              </button>
            </div>
          </div>

          {urlError && (
            <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-2xl p-4 text-xs flex items-start gap-3">
              <AlertTriangle size={18} className="shrink-0 mt-0.5" />
              <p>{urlError}</p>
            </div>
          )}

          {urlResult && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Multi-Service Verdict
                  </p>
                  <p
                    className={`text-lg font-bold ${
                      isPositiveCleanVerdict(urlResult.verdict)
                        ? 'text-emerald-500'
                        : isWarningVerdict(urlResult.verdict)
                          ? 'text-amber-500'
                          : 'text-red-500'
                    }`}
                  >
                    {urlResult.verdict}
                  </p>
                </div>
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Classification
                  </p>
                  <p className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                    {urlResult.category || 'General Web'}
                  </p>
                </div>
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Risk Rating
                  </p>
                  <p
                    className={`text-sm font-bold font-mono ${
                      (urlResult.numericRiskScore ?? 0) >= 70
                        ? 'text-red-500'
                        : (urlResult.numericRiskScore ?? 0) >= 30
                          ? 'text-amber-500'
                          : 'text-emerald-500'
                    }`}
                  >
                    {urlResult.riskScore || 'Low Risk (0/100)'}
                  </p>
                </div>
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-5 rounded-2xl">
                  <p className="text-[10px] text-zinc-500 uppercase font-mono tracking-wider mb-1">
                    Resolved DNS A Record
                  </p>
                  <p className="text-xs font-mono text-zinc-700 dark:text-zinc-300 truncate">
                    {urlResult.resolvedIps?.length > 0
                      ? urlResult.resolvedIps.join(', ')
                      : 'No A record'}
                  </p>
                </div>
              </div>

              {renderThreatScoreBreakdown(
                urlResult.threatScore ?? urlResult.numericRiskScore,
                urlResult.threatScoreBreakdown,
                urlResult.threatScoreFormula
              )}

              {renderServicesGrid(urlResult.services)}

              {renderEngineMatrix(
                urlResult.engines,
                'URL & Domain Web Reputation Engine Results'
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Threat Hash Reputation Lookup */}
      {activeTab === 'hash' && (
        <div className="space-y-6">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
            <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Multi-Service Threat Hash Reputation Lookup
            </h4>
            <p className="text-xs text-zinc-500">
              Queries MD5, SHA-1, or SHA-256 digests live across Team Cymru MHR, CIRCL Hashlookup (NSRL/Malshare), and optional MetaDefender, VirusTotal &amp; MalwareBazaar.
            </p>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-zinc-500">Test Digest:</span>
              <button
                type="button"
                onClick={() => lookupHash(EICAR_DEMO_SHA256)}
                className="px-2.5 py-1 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-500 font-mono hover:bg-amber-500/20 transition-colors"
              >
                EICAR SHA-256 ({EICAR_DEMO_SHA256.slice(0, 14)}...)
              </button>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative flex-1">
                <Search
                  size={16}
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400"
                />
                <input
                  type="text"
                  value={hashInput}
                  onChange={(e) => setHashInput(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && lookupHash()}
                  placeholder="Enter MD5 (32), SHA-1 (40), or SHA-256 (64) hex hash..."
                  className="w-full pl-9 pr-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>

              <button
                onClick={() => lookupHash()}
                disabled={!hashInput.trim() || hashLoading}
                className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shrink-0 shadow-md"
              >
                {hashLoading ? (
                  <RefreshCw className="animate-spin" size={16} />
                ) : (
                  <Search size={16} />
                )}
                <span>Lookup Hash</span>
              </button>
            </div>
          </div>

          {hashError && (
            <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-2xl p-4 text-xs flex items-start gap-3">
              <AlertTriangle size={18} className="shrink-0 mt-0.5" />
              <p>{hashError}</p>
            </div>
          )}

          {hashResult && (
            <div className="space-y-6">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-4">
                <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                  Hash Intelligence Summary ({hashResult.algorithm})
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                    <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                      Verdict
                    </p>
                    <p
                      className={`font-bold text-sm ${
                        isPositiveCleanVerdict(hashResult.verdict)
                          ? 'text-emerald-500'
                          : isWarningVerdict(hashResult.verdict)
                            ? 'text-amber-500'
                            : hashResult.verdict === 'Malicious'
                              ? 'text-red-500'
                              : 'text-zinc-400'
                      }`}
                    >
                      {hashResult.verdict}
                    </p>
                  </div>
                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                    <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                      Status
                    </p>
                    <p className="font-bold text-zinc-800 dark:text-zinc-200">
                      {hashResult.status}
                    </p>
                  </div>
                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                    <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                      Threat Score
                    </p>
                    <p
                      className={`font-bold text-sm ${
                        (hashResult.filescanThreatScore ?? 0) >= 70
                          ? 'text-red-500'
                          : (hashResult.filescanThreatScore ?? 0) >= 30
                            ? 'text-amber-500'
                            : 'text-emerald-500'
                      }`}
                    >
                      {hashResult.filescanThreatScore ?? 0} / 100
                    </p>
                  </div>
                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                    <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
                      Identified Artifact
                    </p>
                    <p className="font-bold text-zinc-800 dark:text-zinc-200 truncate">
                      {hashResult.fileType}
                    </p>
                  </div>
                </div>
              </div>

              {renderThreatScoreBreakdown(
                hashResult.threatScore ?? hashResult.filescanThreatScore,
                hashResult.threatScoreBreakdown,
                hashResult.threatScoreFormula
              )}

              {renderServicesGrid(hashResult.services)}

              {renderEngineMatrix(
                hashResult.engines,
                'Per-Engine Hash Reputation Breakdown'
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 4: API Settings */}
      {activeTab === 'api' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-emerald-500/10 text-emerald-500 rounded-xl">
              <Key size={20} />
            </div>
            <div>
              <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                Multi-Service Cloud Threat Intelligence API Keys
              </h4>
              <p className="text-xs text-zinc-500">
                Team Cymru MHR, CIRCL Hashlookup, Spamhaus DBL, and SURBL operate automatically with zero keys. Add optional cloud keys below to unlock additional engines.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                OPSWAT MetaDefender Cloud API Key
              </label>
              <input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="OPSWAT MetaDefender API Key..."
                className="w-full px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                VirusTotal API v3 Key
              </label>
              <input
                type="password"
                value={vtApiKey}
                onChange={(e) => setVtApiKey(e.target.value)}
                placeholder="VirusTotal x-apikey..."
                className="w-full px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                FileScan.io API Key
              </label>
              <input
                type="password"
                value={filescanApiKey}
                onChange={(e) => setFilescanApiKey(e.target.value)}
                placeholder="FileScan.io X-Api-Key..."
                className="w-full px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                abuse.ch Auth-Key (URLhaus / MalwareBazaar)
              </label>
              <input
                type="password"
                value={abusechApiKey}
                onChange={(e) => setAbusechApiKey(e.target.value)}
                placeholder="abuse.ch Auth-Key..."
                className="w-full px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>
          </div>

          <div className="pt-2">
            <button
              onClick={handleSaveApiKeys}
              className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-xs transition-colors shadow-sm flex items-center gap-1.5"
            >
              {apiKeySaved ? <Check size={14} /> : <Key size={14} />}
              <span>{apiKeySaved ? 'API Keys Saved!' : 'Save API Keys'}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
