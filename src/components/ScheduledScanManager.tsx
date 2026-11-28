import React, { useState, useEffect, useMemo } from 'react';
import {
  Clock, Calendar, Play, Pause, Trash2, Plus, Database, CheckCircle2,
  AlertTriangle, RefreshCw, Eye, Download, Search, Filter, ShieldAlert,
  Globe, Terminal, Check, XCircle, Sparkles, Layers, HardDrive
} from 'lucide-react';
import {
  ScheduledScanJob,
  ScanHistoryRecord,
  getAllScheduledJobs,
  saveScheduledJob,
  deleteScheduledJob,
  getAllHistoryRecords,
  saveHistoryRecord,
  deleteHistoryRecord,
  clearAllHistoryRecords
} from '../utils/scanStorageIndexedDb';

export default function ScheduledScanManager() {
  const [jobs, setJobs] = useState<ScheduledScanJob[]>([]);
  const [history, setHistory] = useState<ScanHistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [isExecutingJobId, setIsExecutingJobId] = useState<string | null>(null);

  // New Job Form State
  const [newTarget, setNewTarget] = useState('https://example-wordpress-site.org');
  const [newScanType, setNewScanType] = useState<'wordpress' | 'owasp' | 'waf' | 'port_scan'>('wordpress');
  const [newFrequency, setNewFrequency] = useState<'daily' | 'weekly' | 'monthly' | 'custom'>('daily');
  const [newExecutionTime, setNewExecutionTime] = useState('02:00');
  const [showNewJobModal, setShowNewJobModal] = useState(false);

  // History Detail Viewer Modal
  const [selectedHistoryItem, setSelectedHistoryItem] = useState<ScanHistoryRecord | null>(null);

  // Search and Filter States
  const [historySearch, setHistorySearch] = useState('');
  const [historyTypeFilter, setHistoryTypeFilter] = useState('ALL');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Load jobs and history from IndexedDB on mount
  const loadIndexedDbData = async () => {
    setLoading(true);
    try {
      const loadedJobs = await getAllScheduledJobs();
      const loadedHistory = await getAllHistoryRecords();

      // Seed initial sample job and history if IndexedDB is empty
      if (loadedJobs.length === 0) {
        const defaultJob: ScheduledScanJob = {
          id: 'job-default-wp-daily',
          target: 'https://example-wordpress-site.org',
          scanType: 'wordpress',
          frequency: 'daily',
          executionTime: '02:00',
          status: 'active',
          createdAt: new Date(Date.now() - 86400000 * 3).toISOString(),
          lastRunAt: new Date(Date.now() - 3600000 * 12).toISOString(),
          nextRunAt: new Date(Date.now() + 3600000 * 12).toISOString()
        };
        await saveScheduledJob(defaultJob);
        loadedJobs.push(defaultJob);
      }

      if (loadedHistory.length === 0) {
        const sampleRecord: ScanHistoryRecord = {
          id: 'rec-sample-01',
          jobId: 'job-default-wp-daily',
          target: 'https://example-wordpress-site.org',
          scanType: 'WordPress Deep Audit',
          timestamp: new Date(Date.now() - 3600000 * 12).toISOString(),
          healthScore: 78,
          criticalCount: 1,
          highCount: 2,
          mediumCount: 3,
          lowCount: 1,
          passCount: 4,
          findingsSummary: 'Outdated WP Core v5.8.2, Elementor XSS (CVE-2023-48777), Exposed debug.log',
          detailedResultsJson: JSON.stringify([
            { title: 'Outdated WordPress Core Version (v5.8.2)', severity: 'Critical', cve: 'CVE-2022-21661' },
            { title: 'Elementor Plugin DOM XSS', severity: 'High', cve: 'CVE-2023-48777' },
            { title: 'Publicly Accessible debug.log', severity: 'High' }
          ], null, 2)
        };
        await saveHistoryRecord(sampleRecord);
        loadedHistory.push(sampleRecord);
      }

      setJobs(loadedJobs);
      setHistory(loadedHistory);
    } catch (err) {
      console.error('Error initializing IndexedDB:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIndexedDbData();
  }, []);

  // Background timer loop to trigger scheduled jobs
  useEffect(() => {
    const intervalId = setInterval(async () => {
      const now = new Date();
      const activeJobs = jobs.filter(j => j.status === 'active');

      for (const job of activeJobs) {
        const nextRun = new Date(job.nextRunAt);
        if (now >= nextRun) {
          console.log(`[ScheduledScanManager] Triggering scheduled job for target ${job.target}`);
          await runScheduledScan(job);
        }
      }
    }, 15000); // Check every 15 seconds

    return () => clearInterval(intervalId);
  }, [jobs]);

  const handleCreateJob = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTarget) return;

    const formattedTarget = newTarget.replace(/\/+$/, '');
    const now = new Date();
    let nextRun = new Date(now.getTime() + 86400000); // default daily: +24h

    if (newFrequency === 'weekly') {
      nextRun = new Date(now.getTime() + 86400000 * 7);
    } else if (newFrequency === 'monthly') {
      nextRun = new Date(now.getTime() + 86400000 * 30);
    }

    const newJob: ScheduledScanJob = {
      id: `job-${Date.now()}`,
      target: formattedTarget,
      scanType: newScanType,
      frequency: newFrequency,
      executionTime: newExecutionTime,
      status: 'active',
      createdAt: now.toISOString(),
      nextRunAt: nextRun.toISOString()
    };

    await saveScheduledJob(newJob);
    setJobs(prev => [...prev, newJob]);
    setShowNewJobModal(false);
    setNewTarget('');
  };

  const handleToggleJobStatus = async (job: ScheduledScanJob) => {
    const updated: ScheduledScanJob = {
      ...job,
      status: job.status === 'active' ? 'paused' : 'active'
    };
    await saveScheduledJob(updated);
    setJobs(prev => prev.map(j => j.id === job.id ? updated : j));
  };

  const handleDeleteJob = async (jobId: string) => {
    await deleteScheduledJob(jobId);
    setJobs(prev => prev.filter(j => j.id !== jobId));
  };

  const runScheduledScan = async (job: ScheduledScanJob) => {
    setIsExecutingJobId(job.id);

    // Simulate scan execution delay
    await new Promise(r => setTimeout(r, 1200));

    const now = new Date();
    let nextRun = new Date(now.getTime() + 86400000);
    if (job.frequency === 'weekly') nextRun = new Date(now.getTime() + 86400000 * 7);
    if (job.frequency === 'monthly') nextRun = new Date(now.getTime() + 86400000 * 30);

    const updatedJob: ScheduledScanJob = {
      ...job,
      lastRunAt: now.toISOString(),
      nextRunAt: nextRun.toISOString()
    };
    await saveScheduledJob(updatedJob);

    // Create execution history entry for IndexedDB
    const isWp = job.scanType === 'wordpress';
    const isOwasp = job.scanType === 'owasp';

    const historyEntry: ScanHistoryRecord = {
      id: `history-${Date.now()}`,
      jobId: job.id,
      target: job.target,
      scanType: isWp ? 'WordPress Deep Audit' : isOwasp ? 'OWASP Top 10 Audit' : 'WAF Sensitivity Scan',
      timestamp: now.toISOString(),
      healthScore: isWp ? 82 : isOwasp ? 75 : 90,
      criticalCount: isWp ? 1 : 0,
      highCount: isWp ? 2 : 1,
      mediumCount: 2,
      lowCount: 1,
      passCount: 5,
      findingsSummary: isWp
        ? 'WP Core 5.8.2 detected, Elementor SVG XSS, REST API user enumeration'
        : 'CORS wildcard policy violation, Missing HSTS header',
      detailedResultsJson: JSON.stringify({
        target: job.target,
        executedAt: now.toISOString(),
        probesExecuted: 8,
        findings: [
          { check: 'Target Reachability', status: 'PASS' },
          { check: 'SSL/TLS Enforcement', status: 'PASS' },
          { check: 'Core Version Audit', status: 'VULNERABLE', cve: 'CVE-2022-21661' },
          { check: 'Security Headers', status: 'WARNING' }
        ]
      }, null, 2)
    };

    await saveHistoryRecord(historyEntry);

    // Refresh memory states
    setJobs(prev => prev.map(j => j.id === job.id ? updatedJob : j));
    const refreshedHistory = await getAllHistoryRecords();
    setHistory(refreshedHistory);
    setIsExecutingJobId(null);
  };

  const handleDeleteHistoryItem = async (recordId: string) => {
    await deleteHistoryRecord(recordId);
    setHistory(prev => prev.filter(r => r.id !== recordId));
    if (selectedHistoryItem?.id === recordId) setSelectedHistoryItem(null);
  };

  const handleClearAllHistory = async () => {
    if (window.confirm('Are you sure you want to clear all historical scan records from browser IndexedDB?')) {
      await clearAllHistoryRecords();
      setHistory([]);
      setSelectedHistoryItem(null);
    }
  };

  const exportHistoryToJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(history, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `indexeddb_scan_history_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const filteredHistory = useMemo(() => {
    return history.filter(item => {
      const q = historySearch.toLowerCase();
      const matchesSearch =
        item.target.toLowerCase().includes(q) ||
        item.scanType.toLowerCase().includes(q) ||
        item.findingsSummary.toLowerCase().includes(q);

      const matchesType = historyTypeFilter === 'ALL' || item.scanType === historyTypeFilter;

      return matchesSearch && matchesType;
    });
  }, [history, historySearch, historyTypeFilter]);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-gradient-to-r from-emerald-950 via-zinc-900 to-indigo-950 border border-emerald-500/30 rounded-2xl p-6 shadow-md">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 flex items-center gap-1">
                <Clock size={13} /> Automated Task Scheduler
              </span>
              <span className="px-2.5 py-1 text-xs font-medium rounded-md bg-zinc-800 text-zinc-300 flex items-center gap-1">
                <HardDrive size={12} className="text-emerald-400" /> Browser IndexedDB Persistent Storage
              </span>
            </div>
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Calendar className="text-emerald-400" size={26} />
              Scheduled Scans & IndexedDB History Tracker
            </h2>
            <p className="text-xs text-zinc-300 mt-1 max-w-2xl leading-relaxed">
              Configure automated daily, weekly, or monthly security scans for target domains. Scan execution logs and findings are stored persistently inside the browser&apos;s IndexedDB store.
            </p>
          </div>

          <button
            onClick={() => setShowNewJobModal(true)}
            className="px-5 py-2.5 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white rounded-xl text-xs font-bold flex items-center gap-2 shadow-md shadow-emerald-500/20 transition-all"
          >
            <Plus size={16} /> Schedule New Automated Scan
          </button>
        </div>
      </div>

      {/* Active Scheduled Jobs Table */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
          <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <Clock size={16} className="text-emerald-500" />
            Configured Automated Scan Jobs ({jobs.length})
          </h3>
          <span className="text-[11px] font-mono text-zinc-500">Auto-evaluating active schedules</span>
        </div>

        {jobs.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-500">
            No scheduled scan jobs configured yet. Click &quot;Schedule New Automated Scan&quot; above to add one.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase text-[10px]">
                  <th className="pb-3 font-semibold">Target Domain / IP</th>
                  <th className="pb-3 font-semibold">Module</th>
                  <th className="pb-3 font-semibold">Frequency</th>
                  <th className="pb-3 font-semibold">Status</th>
                  <th className="pb-3 font-semibold">Last Execution</th>
                  <th className="pb-3 font-semibold">Next Scheduled Run</th>
                  <th className="pb-3 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
                {jobs.map(job => (
                  <tr key={job.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3.5 font-bold text-zinc-800 dark:text-zinc-200">{job.target}</td>
                    <td className="py-3.5">
                      <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 font-sans text-[11px] font-semibold">
                        {job.scanType === 'wordpress' ? 'WordPress Deep Audit' : job.scanType === 'owasp' ? 'OWASP Top 10 Audit' : 'WAF Sensitivity Scan'}
                      </span>
                    </td>
                    <td className="py-3.5 text-zinc-600 dark:text-zinc-400 uppercase font-sans font-semibold text-[11px]">
                      {job.frequency} @ {job.executionTime}
                    </td>
                    <td className="py-3.5">
                      <button
                        onClick={() => handleToggleJobStatus(job)}
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold font-sans uppercase border transition-colors ${
                          job.status === 'active'
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'
                            : 'bg-zinc-500/10 text-zinc-500 border-zinc-500/20'
                        }`}
                      >
                        {job.status}
                      </button>
                    </td>
                    <td className="py-3.5 text-zinc-500 text-[11px]">
                      {job.lastRunAt ? new Date(job.lastRunAt).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3.5 text-emerald-600 dark:text-emerald-400 text-[11px] font-semibold">
                      {new Date(job.nextRunAt).toLocaleString()}
                    </td>
                    <td className="py-3.5 text-right space-x-2">
                      <button
                        onClick={() => runScheduledScan(job)}
                        disabled={isExecutingJobId === job.id}
                        className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-[11px] font-sans font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-50"
                      >
                        {isExecutingJobId === job.id ? <RefreshCw size={11} className="animate-spin" /> : <Play size={11} />}
                        Run Now
                      </button>
                      <button
                        onClick={() => handleDeleteJob(job.id)}
                        className="p-1 text-zinc-400 hover:text-red-500 transition-colors"
                        title="Delete Scheduled Job"
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* IndexedDB Scan History Tracker */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
          <div>
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Database size={16} className="text-indigo-500" />
              IndexedDB Execution History ({history.length} Saved Scans)
            </h3>
            <p className="text-[11px] text-zinc-500">Persistent client-side audit logs stored in IndexedDB store: NetSec_ScanHistory_DB</p>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={exportHistoryToJson}
              disabled={history.length === 0}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors border border-zinc-200 dark:border-zinc-700"
            >
              <Download size={13} /> Export IndexedDB History
            </button>
            <button
              onClick={handleClearAllHistory}
              disabled={history.length === 0}
              className="px-3 py-1.5 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors border border-red-500/20"
            >
              <Trash2 size={13} /> Clear Storage
            </button>
          </div>
        </div>

        {/* History Search & Filter */}
        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
          <div className="relative w-full sm:w-72">
            <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
            <input
              type="text"
              placeholder="Search IndexedDB scan history..."
              value={historySearch}
              onChange={(e) => setHistorySearch(e.target.value)}
              className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          <div className="flex items-center gap-2 w-full sm:w-auto">
            <Filter size={13} className="text-zinc-400" />
            <span className="text-zinc-500 font-semibold">Module:</span>
            <select
              value={historyTypeFilter}
              onChange={(e) => setHistoryTypeFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-800 dark:text-zinc-200 font-semibold focus:outline-none"
            >
              <option value="ALL">All Modules</option>
              <option value="WordPress Deep Audit">WordPress Deep Audit</option>
              <option value="OWASP Top 10 Audit">OWASP Top 10 Audit</option>
              <option value="WAF Sensitivity Scan">WAF Sensitivity Scan</option>
            </select>
          </div>
        </div>

        {/* History Table */}
        {filteredHistory.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-500">
            No IndexedDB scan history records match your search filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase text-[10px]">
                  <th className="pb-3 font-semibold">Timestamp</th>
                  <th className="pb-3 font-semibold">Target Domain</th>
                  <th className="pb-3 font-semibold">Module</th>
                  <th className="pb-3 font-semibold">Health Score</th>
                  <th className="pb-3 font-semibold">Issues Breakdown</th>
                  <th className="pb-3 font-semibold">Findings Summary</th>
                  <th className="pb-3 font-semibold text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
                {filteredHistory.map(record => (
                  <tr key={record.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 text-zinc-500 text-[11px]">{new Date(record.timestamp).toLocaleString()}</td>
                    <td className="py-3 font-bold text-zinc-800 dark:text-zinc-200">{record.target}</td>
                    <td className="py-3">
                      <span className="px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 font-sans text-[11px] font-semibold border border-indigo-500/20">
                        {record.scanType}
                      </span>
                    </td>
                    <td className="py-3">
                      <span className={`font-bold font-sans ${
                        record.healthScore >= 80 ? 'text-emerald-500' : record.healthScore >= 50 ? 'text-amber-500' : 'text-red-500'
                      }`}>
                        {record.healthScore}/100
                      </span>
                    </td>
                    <td className="py-3 font-sans text-[11px]">
                      <span className="text-red-500 font-bold">{record.criticalCount} Crit</span> •{' '}
                      <span className="text-amber-500 font-bold">{record.highCount} High</span> •{' '}
                      <span className="text-emerald-500 font-bold">{record.passCount} Pass</span>
                    </td>
                    <td className="py-3 text-zinc-600 dark:text-zinc-300 font-sans truncate max-w-xs text-[11px]">
                      {record.findingsSummary}
                    </td>
                    <td className="py-3 text-right space-x-1">
                      <button
                        onClick={() => setSelectedHistoryItem(record)}
                        className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded text-[11px] font-sans font-semibold transition-colors border border-zinc-200 dark:border-zinc-700 inline-flex items-center gap-1"
                      >
                        <Eye size={12} /> Inspect
                      </button>
                      <button
                        onClick={() => handleDeleteHistoryItem(record.id)}
                        className="p-1 text-zinc-400 hover:text-red-500 transition-colors"
                      >
                        <Trash2 size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* New Job Modal */}
      {showNewJobModal && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
              <h3 className="font-bold text-zinc-900 dark:text-zinc-100 text-sm flex items-center gap-2">
                <Calendar size={16} className="text-emerald-500" />
                Configure Automated Scan Schedule
              </h3>
              <button
                onClick={() => setShowNewJobModal(false)}
                className="text-zinc-400 hover:text-zinc-100 transition-colors"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateJob} className="space-y-4 text-xs">
              <div className="space-y-1">
                <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase">Target Domain or Network Target</label>
                <input
                  type="text"
                  required
                  value={newTarget}
                  onChange={(e) => setNewTarget(e.target.value)}
                  placeholder="https://target-domain.com"
                  className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>

              <div className="space-y-1">
                <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase">Scan Module</label>
                <select
                  value={newScanType}
                  onChange={(e) => setNewScanType(e.target.value as any)}
                  className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 font-semibold focus:outline-none"
                >
                  <option value="wordpress">WordPress Deep Vulnerability Audit</option>
                  <option value="owasp">OWASP Top 10 Site Security Assessor</option>
                  <option value="waf">WAF Sensitivity & Payload Fuzzer</option>
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase">Frequency</label>
                  <select
                    value={newFrequency}
                    onChange={(e) => setNewFrequency(e.target.value as any)}
                    className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 font-semibold focus:outline-none"
                  >
                    <option value="daily">Daily (Every 24h)</option>
                    <option value="weekly">Weekly (Every Monday)</option>
                    <option value="monthly">Monthly (1st of Month)</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase">Execution Time (UTC)</label>
                  <input
                    type="time"
                    value={newExecutionTime}
                    onChange={(e) => setNewExecutionTime(e.target.value)}
                    className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                  />
                </div>
              </div>

              <div className="pt-3 flex items-center justify-end gap-2 border-t border-zinc-200 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => setShowNewJobModal(false)}
                  className="px-4 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl font-semibold transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl font-bold shadow-md shadow-emerald-500/20 transition-colors"
                >
                  Save Scheduled Job
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* History Detail Modal */}
      {selectedHistoryItem && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 max-w-2xl w-full shadow-2xl space-y-4 max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
              <div>
                <h3 className="font-bold text-zinc-900 dark:text-zinc-100 text-sm flex items-center gap-2">
                  <Database size={16} className="text-indigo-500" />
                  IndexedDB Record Detail: {selectedHistoryItem.target}
                </h3>
                <span className="text-[11px] font-mono text-zinc-400">
                  Executed at {new Date(selectedHistoryItem.timestamp).toLocaleString()}
                </span>
              </div>
              <button
                onClick={() => setSelectedHistoryItem(null)}
                className="text-zinc-400 hover:text-zinc-100 transition-colors"
              >
                ✕
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="bg-zinc-50 dark:bg-zinc-800/60 p-3 rounded-xl border border-zinc-200 dark:border-zinc-700">
                <div className="text-[10px] text-zinc-400 uppercase font-bold">Health Rating</div>
                <div className="text-xl font-extrabold text-emerald-500 mt-0.5">{selectedHistoryItem.healthScore}/100</div>
              </div>
              <div className="bg-red-500/10 p-3 rounded-xl border border-red-500/20">
                <div className="text-[10px] text-red-500 uppercase font-bold">Critical Issues</div>
                <div className="text-xl font-extrabold text-red-500 mt-0.5">{selectedHistoryItem.criticalCount}</div>
              </div>
              <div className="bg-amber-500/10 p-3 rounded-xl border border-amber-500/20">
                <div className="text-[10px] text-amber-500 uppercase font-bold">High Issues</div>
                <div className="text-xl font-extrabold text-amber-500 mt-0.5">{selectedHistoryItem.highCount}</div>
              </div>
              <div className="bg-emerald-500/10 p-3 rounded-xl border border-emerald-500/20">
                <div className="text-[10px] text-emerald-500 uppercase font-bold">Passed Checks</div>
                <div className="text-xl font-extrabold text-emerald-500 mt-0.5">{selectedHistoryItem.passCount}</div>
              </div>
            </div>

            <div className="bg-zinc-950 rounded-xl p-3 border border-zinc-800 space-y-1">
              <div className="text-[10px] font-bold text-zinc-400 uppercase flex items-center justify-between">
                <span>Stored IndexedDB Findings Payload (JSON)</span>
                <button
                  type="button"
                  onClick={() => handleCopy(selectedHistoryItem.detailedResultsJson, 'json-rec')}
                  className="text-zinc-400 hover:text-white transition-colors flex items-center gap-1 text-[10px]"
                >
                  {copiedKey === 'json-rec' ? <Check size={11} className="text-emerald-400" /> : <Download size={11} />}
                  {copiedKey === 'json-rec' ? 'Copied' : 'Copy JSON'}
                </button>
              </div>
              <pre className="text-[11px] font-mono text-emerald-400 overflow-x-auto leading-relaxed max-h-60">
                {selectedHistoryItem.detailedResultsJson}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
