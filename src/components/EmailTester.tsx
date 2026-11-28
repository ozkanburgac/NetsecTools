import React, { useState, useEffect, useCallback, useRef } from 'react';
import { apiClient } from '../utils/api';
import { Mail, RefreshCw, ShieldCheck, ShieldAlert, CheckCircle, XCircle, Loader2, ArrowRight, Copy, Check, ChevronDown, ChevronUp, Key, Trash2, FileText, Upload, AlertTriangle, HelpCircle, Layers, CalendarClock } from 'lucide-react';
import { EmailBulkTester } from './EmailBulkTester';
import { EmailSchedulerTab } from './EmailSchedulerTab';
import { getRemediationTipsForItem } from '../utils/emailRemediation';
import { EmailRemediationTips } from './EmailRemediationTips';

interface EmailSession {
  address: string;
  token: string;
  provider?: 'mail.tm' | 'guerrillamail' | string;
  notice?: string;
}

export default function EmailTester() {
  const [testerMode, setTesterMode] = useState<'single' | 'bulk' | 'scheduler'>('single');
  const [schedulerMeta, setSchedulerMeta] = useState<{ activeJobs: number; regressionsDetected: number } | null>(null);
  const [session, setSession] = useState<EmailSession | null>(null);
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<any[]>([]);
  const [selectedMessage, setSelectedMessage] = useState<any | null>(null);
  const [analysis, setAnalysis] = useState<any | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [autoRefresh] = useState(true);
  const [copied, setCopied] = useState(false);
  const [showHeaders, setShowHeaders] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [inboxError, setInboxError] = useState<string | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [fetchingInbox, setFetchingInbox] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showManualConnect, setShowManualConnect] = useState(false);
  const [showRawAnalyzer, setShowRawAnalyzer] = useState(false);
  const [rawEmailInput, setRawEmailInput] = useState('');
  const [manualAddress, setManualAddress] = useState('');
  const [manualToken, setManualToken] = useState('');
  const [deleting, setDeleting] = useState(false);

  const isFetchingRef = useRef(false);
  const backoffUntilRef = useRef(0);
  const autoRecoveredRef = useRef(false);

  // Fetch lightweight scheduler badge metadata on mount
  useEffect(() => {
    apiClient
      .get('/api/email-test/scheduler/jobs')
      .then((res) => {
        if (res.data?.stats) {
          setSchedulerMeta({
            activeJobs: res.data.stats.activeJobs || 0,
            regressionsDetected: res.data.stats.regressionsDetected || 0,
          });
        }
      })
      .catch(() => {});
  }, []);

  // Create session on mount
  useEffect(() => {
    const savedSession = localStorage.getItem('email_tester_session');
    if (savedSession) {
      try {
        const parsed = JSON.parse(savedSession);
        if (parsed.address && parsed.token) {
          setSession(parsed);
          return;
        }
      } catch (e) {
        localStorage.removeItem('email_tester_session');
      }
    }
    createSession();
  }, []);

  // Save session when it changes
  useEffect(() => {
    if (session) {
      localStorage.setItem('email_tester_session', JSON.stringify(session));
    } else {
      localStorage.removeItem('email_tester_session');
    }
  }, [session]);

  const createSession = useCallback(async (isRetry = false) => {
    setLoading(true);
    setError(null);
    setInboxError(null);
    setAnalysisError(null);
    setConfirmDelete(false);
    setSession(null);
    setMessages([]);
    setSelectedMessage(null);
    setAnalysis(null);
    setShowManualConnect(false);
    try {
      const res = await apiClient.post('/api/email-test/session');
      backoffUntilRef.current = 0;
      setSession(res.data);
    } catch (err: any) {
      // Automatic retry for 429
      if (err.response?.status === 429 && !isRetry) {
        setError("Rate limit reached. Retrying automatically in 10 seconds...");
        setTimeout(() => createSession(true), 10000);
        return;
      }

      setError(err.response?.data?.error || "Failed to create email session. The service might be temporarily unavailable.");
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchMessages = useCallback(async (force = false) => {
    if (!session?.token || isFetchingRef.current) return;
    if (!force && Date.now() < backoffUntilRef.current) return;

    isFetchingRef.current = true;
    setFetchingInbox(true);
    try {
      const res = await apiClient.get('/api/email-test/messages', {
        params: { token: session.token },
      });
      const incoming = Array.isArray(res.data) ? res.data : [];
      setInboxError(null);
      autoRecoveredRef.current = false;
      setMessages((prev) => {
        if (
          prev.length === incoming.length &&
          prev.every((m, idx) => m.id === incoming[idx]?.id)
        ) {
          return prev;
        }
        return incoming;
      });
    } catch (err: any) {
      const status = err.response?.status;
      if (status === 401 || status === 403) {
        localStorage.removeItem('email_tester_session');
        if (!autoRecoveredRef.current) {
          autoRecoveredRef.current = true;
          setInboxError("Previous temporary session expired. Creating a fresh inbox...");
          createSession(false);
        } else {
          setSession(null);
          setInboxError("Email session expired. Click 'New Address' to continue.");
        }
      } else if (status === 429) {
        backoffUntilRef.current = Date.now() + 20000;
        setInboxError("Mail service rate limit hit — pausing checks for 20s.");
      } else {
        setInboxError(
          err.response?.data?.error || "Unable to reach mailbox right now. Will retry shortly."
        );
      }
    } finally {
      isFetchingRef.current = false;
      setFetchingInbox(false);
    }
  }, [session?.token, createSession]);

  // Fetch immediately when session is ready and poll every 10s (within mail.tm 10 req/min limit)
  useEffect(() => {
    if (!session || !autoRefresh || testerMode !== 'single') return;
    fetchMessages(true);
    const interval = setInterval(() => fetchMessages(false), 10000);
    return () => clearInterval(interval);
  }, [session, autoRefresh, testerMode, fetchMessages]);

  const deleteSession = async () => {
    if (!session) return;

    setDeleting(true);
    setConfirmDelete(false);
    try {
      await apiClient.delete('/api/email-test/session', {
        params: { token: session.token },
      });
      setSession(null);
      setMessages([]);
      setSelectedMessage(null);
      setAnalysis(null);
      setInboxError(null);
      setAnalysisError(null);
      localStorage.removeItem('email_tester_session');
      setError("Session deleted successfully.");
    } catch {
      setError("Failed to delete session. It may have already expired.");
      setSession(null);
      localStorage.removeItem('email_tester_session');
    } finally {
      setDeleting(false);
    }
  };

  const handleManualConnect = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInboxError(null);
    setAnalysisError(null);

    // Input Validation
    if (!manualAddress.trim()) {
      setError("Email address is required.");
      return;
    }
    if (!manualToken.trim()) {
      setError("Token is required.");
      return;
    }
    if (!manualAddress.includes('@')) {
      setError("Please enter a valid email address.");
      return;
    }

    autoRecoveredRef.current = false;
    backoffUntilRef.current = 0;
    setSession({ address: manualAddress.trim(), token: manualToken.trim() });
    setMessages([]);
    setSelectedMessage(null);
    setAnalysis(null);
    setShowManualConnect(false);
  };

  const analyzeMessage = async (msg: any) => {
    if (!session?.token) return;
    setSelectedMessage(msg);
    setAnalyzing(true);
    setAnalysis(null);
    setAnalysisError(null);
    try {
      const res = await apiClient.get(`/api/email-test/analyze/${encodeURIComponent(msg.id)}`, {
        params: { token: session.token },
      });
      setAnalysis(res.data);
    } catch (err: any) {
      setAnalysisError(
        err.response?.data?.error || "Failed to analyze message headers and authentication records."
      );
    } finally {
      setAnalyzing(false);
    }
  };

  const analyzeRawSource = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!rawEmailInput.trim()) {
      setAnalysisError("Please paste raw RFC-822 headers/message or upload a .eml file.");
      return;
    }
    setSelectedMessage({ id: 'raw-eml', subject: 'Raw .eml Inspection' });
    setAnalyzing(true);
    setAnalysis(null);
    setAnalysisError(null);
    try {
      const res = await apiClient.post('/api/email-test/analyze-raw', {
        rawSource: rawEmailInput,
      });
      setAnalysis(res.data);
      setShowRawAnalyzer(false);
    } catch (err: any) {
      setAnalysisError(
        err.response?.data?.error || "Failed to parse raw email source."
      );
    } finally {
      setAnalyzing(false);
    }
  };

  const handleEmlFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawEmailInput(reader.result);
      }
    };
    reader.readAsText(file);
  };

  const copyAddress = () => {
    if (!session) return;
    navigator.clipboard.writeText(session.address);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getStatusColor = (status: string) => {
    if (status === 'pass') return 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/5 border-emerald-500/25';
    if (status === 'fail') return 'text-red-600 dark:text-red-400 bg-red-500/5 border-red-500/25';
    if (status === 'softfail') return 'text-amber-600 dark:text-amber-400 bg-amber-500/5 border-amber-500/25';
    if (status === 'none') return 'text-zinc-600 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800/50 border-zinc-200 dark:border-zinc-700';
    return 'text-zinc-500 dark:text-zinc-400 bg-zinc-100/70 dark:bg-zinc-900/60 border-zinc-200 dark:border-zinc-800';
  };

  const getStatusBadge = (status: string) => {
    if (status === 'pass') return 'PASS';
    if (status === 'fail') return 'FAIL';
    if (status === 'softfail') return 'SOFTFAIL';
    if (status === 'none') return 'NONE';
    return 'UNAVAILABLE';
  };

  const getStatusIcon = (status: string) => {
    if (status === 'pass') return <CheckCircle size={18} className="text-emerald-500" />;
    if (status === 'fail') return <XCircle size={18} className="text-red-500" />;
    if (status === 'softfail') return <ShieldAlert size={18} className="text-amber-500" />;
    return <HelpCircle size={18} className="text-zinc-400" />;
  };

  const getScore = (): number | null => {
    if (!analysis) return null;
    if (typeof analysis.securityScore === 'number') return analysis.securityScore;
    if (analysis.rawSourceAvailable === false) return null;
    let score = 0;
    if (analysis.authResults?.spf?.status === 'pass') score += 33;
    if (analysis.authResults?.dkim?.status === 'pass') score += 33;
    if (analysis.authResults?.dmarc?.status === 'pass') score += 34;
    return score;
  };

  const formatFromAddress = (fromField: any): string => {
    if (!fromField) return 'Unknown sender';
    if (Array.isArray(fromField)) {
      return fromField[0]?.address || fromField[0]?.name || 'Unknown sender';
    }
    if (typeof fromField === 'object') {
      return fromField.address || fromField.name || 'Unknown sender';
    }
    return String(fromField);
  };

  return (
    <div className="space-y-6">
      {/* Mode Switcher Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-3">
        <div className="inline-flex p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
          <button
            type="button"
            onClick={() => setTesterMode('single')}
            className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition-colors ${
              testerMode === 'single'
                ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
            }`}
          >
            <Mail size={14} />
            Live Inbox &amp; Single Test
          </button>
          <button
            type="button"
            onClick={() => setTesterMode('bulk')}
            className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition-colors ${
              testerMode === 'bulk'
                ? 'bg-white dark:bg-zinc-800 text-blue-600 dark:text-blue-400 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
            }`}
          >
            <Layers size={14} />
            Bulk Mode (Batch Addresses / Headers)
          </button>
          <button
            type="button"
            onClick={() => setTesterMode('scheduler')}
            className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition-colors ${
              testerMode === 'scheduler'
                ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
            }`}
          >
            <CalendarClock size={14} />
            Scheduled Domain Scans
            {schedulerMeta && schedulerMeta.activeJobs > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-500 border border-emerald-500/30">
                {schedulerMeta.activeJobs}
              </span>
            )}
          </button>
        </div>
        <span className="text-[11px] font-mono text-zinc-500 px-2">
          {testerMode === 'bulk'
            ? 'Batch audit up to 50 email addresses, domains, or RFC-822 header blocks'
            : testerMode === 'scheduler'
            ? 'Server-side recurring domain SPF/DKIM/DMARC & DNSBL monitoring'
            : 'Interactive temporary inbox & raw .eml analyzer'}
        </span>
      </div>

      {testerMode === 'bulk' ? (
        <EmailBulkTester />
      ) : testerMode === 'scheduler' ? (
        <EmailSchedulerTab onSnapshotMeta={setSchedulerMeta} />
      ) : (
        <>
      {/* Header / Session Info */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col md:flex-row justify-between items-center gap-4">
          <div>
            <h3 className="text-lg font-medium mb-1">Email Security Tester</h3>
            <p className="text-sm text-zinc-500">Send an email to the address below to test your SPF, DKIM, and DMARC configuration.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => {
                setShowRawAnalyzer(!showRawAnalyzer);
                setShowManualConnect(false);
              }}
              className={`text-sm px-4 py-2 rounded-xl transition-colors flex items-center gap-2 ${showRawAnalyzer ? 'bg-blue-500 text-white' : 'bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700'}`}
              title="Analyze a raw .eml message directly"
            >
              <FileText size={14} />
              Analyze Raw .eml
            </button>
            <button 
              onClick={() => {
                setShowManualConnect(!showManualConnect);
                setShowRawAnalyzer(false);
              }} 
              className={`text-sm px-4 py-2 rounded-xl transition-colors flex items-center gap-2 ${showManualConnect ? 'bg-emerald-500 text-white' : 'bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700'}`}
              title="Connect to an existing session"
            >
              <Key size={14} />
              Manual Connect
            </button>
            <button 
              onClick={() => createSession(false)} 
              disabled={loading}
              className="text-sm bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 px-4 py-2 rounded-xl transition-colors flex items-center gap-2"
              title="Generate a new temporary address"
            >
              <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
              New Address
            </button>
            {session && !confirmDelete && (
              <button 
                onClick={() => setConfirmDelete(true)} 
                disabled={deleting}
                className="text-sm bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20 px-4 py-2 rounded-xl transition-colors flex items-center gap-2"
                title="Delete this email account"
              >
                {deleting ? <Loader2 size={14} className="animate-spin" /> : <Trash2 size={14} />}
                Delete
              </button>
            )}
            {session && confirmDelete && (
              <div className="flex items-center gap-1.5">
                <button
                  onClick={deleteSession}
                  disabled={deleting}
                  className="text-xs bg-red-600 hover:bg-red-700 text-white font-semibold px-3 py-2 rounded-xl transition-colors flex items-center gap-1.5"
                >
                  {deleting ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />}
                  Confirm Delete
                </button>
                <button
                  onClick={() => setConfirmDelete(false)}
                  disabled={deleting}
                  className="text-xs bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 px-3 py-2 rounded-xl transition-colors"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        </div>

        {showRawAnalyzer && (
          <div className="mt-6 p-6 bg-zinc-50 dark:bg-black/20 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h4 className="text-sm font-bold text-zinc-400 uppercase tracking-widest">Raw .eml Security Analyzer</h4>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Paste full RFC-822 email source (with Authentication-Results, DKIM-Signature, and Return-Path headers) or upload a .eml file.
                </p>
              </div>
              <label className="cursor-pointer text-xs bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition-colors">
                <Upload size={13} />
                Upload .eml
                <input
                  type="file"
                  accept=".eml,.txt,message/rfc822"
                  onChange={handleEmlFileUpload}
                  className="hidden"
                />
              </label>
            </div>
            <form onSubmit={analyzeRawSource} className="space-y-3">
              <textarea
                rows={7}
                value={rawEmailInput}
                onChange={(e) => setRawEmailInput(e.target.value)}
                placeholder={'Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=sender@example.com; dkim=pass header.d=example.com header.s=selector1; dmarc=pass header.from=example.com\nReturn-Path: <bounce@example.com>\nFrom: Security Team <sender@example.com>\nSubject: Test Email\n\nBody...'}
                className="w-full bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3 text-xs font-mono focus:outline-none focus:border-blue-500 transition-colors"
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={analyzing || !rawEmailInput.trim()}
                  className="bg-blue-500 hover:bg-blue-600 disabled:opacity-50 text-white font-bold px-5 py-2 rounded-xl transition-colors text-sm flex items-center gap-2"
                >
                  {analyzing ? <Loader2 size={14} className="animate-spin" /> : <ShieldCheck size={14} />}
                  Run Full Header & DNS Analysis
                </button>
              </div>
            </form>
          </div>
        )}

        {showManualConnect && (
          <div className="mt-6 p-6 bg-zinc-50 dark:bg-black/20 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            <h4 className="text-sm font-bold text-zinc-400 uppercase tracking-widest mb-4">Manual Session Connection</h4>
            <form onSubmit={handleManualConnect} className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-bold text-zinc-500 uppercase tracking-wider mb-1">Email Address</label>
                <input 
                  type="email"
                  value={manualAddress}
                  onChange={(e) => setManualAddress(e.target.value)}
                  placeholder="e.g., test-abc@mail.tm"
                  className="w-full bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                />
              </div>
              <div>
                <label className="block text-xs font-bold text-zinc-500 uppercase tracking-wider mb-1">Session Token</label>
                <input 
                  type="password"
                  value={manualToken}
                  onChange={(e) => setManualToken(e.target.value)}
                  placeholder="Enter your mail.tm token"
                  className="w-full bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                />
              </div>
              <div className="md:col-span-2 flex justify-end">
                <button 
                  type="submit"
                  className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-bold px-6 py-2.5 rounded-xl transition-colors text-sm"
                >
                  Connect Session
                </button>
              </div>
            </form>
          </div>
        )}

        <div className="mt-6 bg-zinc-50 dark:bg-black/20 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 flex flex-col sm:flex-row items-center justify-between gap-4">
          {loading ? (
            <div className="flex items-center gap-2 text-zinc-500">
              <Loader2 size={16} className="animate-spin" />
              Generating temporary email address...
            </div>
          ) : session ? (
            <>
              <div className="flex items-center gap-3 w-full sm:w-auto">
                <div className="bg-emerald-500/10 p-2 rounded-lg text-emerald-600 dark:text-emerald-400">
                  <Mail size={20} />
                </div>
                <div>
                  <div className="flex items-center gap-2 text-xs text-zinc-500 uppercase tracking-wider font-medium">
                    <span>Test Address</span>
                    <span className="px-1.5 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-[10px] font-mono lowercase text-zinc-600 dark:text-zinc-300">
                      {session.provider || (session.token.startsWith('gm:') ? 'guerrillamail' : 'mail.tm')}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="font-mono text-lg font-medium text-zinc-800 dark:text-zinc-200 break-all select-all">
                      {session.address}
                    </div>
                    <button 
                      onClick={copyAddress}
                      className="p-1.5 text-zinc-400 hover:text-emerald-500 transition-colors rounded-md hover:bg-emerald-500/10"
                      title="Copy to clipboard"
                    >
                      {copied ? <Check size={16} /> : <Copy size={16} />}
                    </button>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <div className="w-2 h-2 bg-emerald-500 rounded-full animate-pulse"></div>
                Listening for emails...
              </div>
            </>
          ) : error ? (
            <div className="flex items-center gap-3 text-red-500 bg-red-500/5 border border-red-500/20 p-3 rounded-lg w-full">
              <ShieldAlert size={18} />
              <div className="flex-1 text-sm font-medium">{error}</div>
              <button 
                onClick={() => createSession(false)}
                className="text-xs bg-red-500 text-white px-3 py-1.5 rounded-md hover:bg-red-600 transition-colors"
              >
                Retry
              </button>
            </div>
          ) : (
            <div className="text-zinc-500">Failed to generate address. Please try again.</div>
          )}
        </div>
        {session?.notice && (
          <div className="mt-3 p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-600 dark:text-amber-300 flex items-center gap-2">
            <AlertTriangle size={14} className="shrink-0" />
            <span>{session.notice}</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Message List */}
        <div className="lg:col-span-1 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden flex flex-col h-[600px]">
          <div className="p-4 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-900/50 flex justify-between items-center">
            <h4 className="font-medium text-sm">Inbox ({messages.length})</h4>
            <button
              onClick={() => fetchMessages(true)}
              disabled={fetchingInbox || !session}
              className="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300 disabled:opacity-40"
              title="Refresh inbox"
            >
              <RefreshCw size={14} className={fetchingInbox ? "animate-spin" : ""} />
            </button>
          </div>
          {inboxError && (
            <div className="mx-3 mt-3 p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-600 dark:text-amber-400 text-xs flex items-center justify-between gap-2">
              <span className="truncate">{inboxError}</span>
              <button
                onClick={() => fetchMessages(true)}
                className="px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 font-semibold shrink-0"
              >
                Retry
              </button>
            </div>
          )}
          <div className="flex-1 overflow-y-auto p-2 space-y-2">
            {messages.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-zinc-400 p-4 text-center">
                <Mail size={32} className="mb-2 opacity-20" />
                <p className="text-sm">Waiting for emails...</p>
                <p className="text-xs mt-1 opacity-70">Send a test email to the address above.</p>
              </div>
            ) : (
              messages.map((msg) => (
                <button
                  key={msg.id}
                  onClick={() => analyzeMessage(msg)}
                  className={`w-full text-left p-3 rounded-xl transition-all border ${selectedMessage?.id === msg.id ? 'bg-emerald-50 dark:bg-emerald-900/10 border-emerald-500/30 ring-1 ring-emerald-500/20' : 'bg-white dark:bg-zinc-800/50 border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/30'}`}
                >
                  <div className="flex justify-between items-start mb-1">
                    <span className="font-medium text-sm text-zinc-800 dark:text-zinc-200 truncate pr-2">
                      {msg.from.name || msg.from.address}
                    </span>
                    <span className="text-[10px] text-zinc-400 whitespace-nowrap">
                      {new Date(msg.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                  </div>
                  <div className="text-xs text-zinc-500 truncate font-medium mb-0.5">{msg.subject || '(No Subject)'}</div>
                  <div className="text-[10px] text-zinc-400 truncate">{msg.intro}</div>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Analysis Panel */}
        <div className="lg:col-span-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden flex flex-col h-[600px]">
          {analyzing ? (
            <div className="h-full flex flex-col items-center justify-center text-zinc-400">
              <Loader2 size={32} className="animate-spin mb-4 text-emerald-500" />
              <p>Analyzing headers and security records...</p>
            </div>
          ) : analysisError ? (
            <div className="h-full flex flex-col items-center justify-center text-red-400 p-8 text-center gap-3">
              <ShieldAlert size={32} className="opacity-80" />
              <p className="text-sm">{analysisError}</p>
              {selectedMessage && (
                <button
                  onClick={() => analyzeMessage(selectedMessage)}
                  className="text-xs bg-zinc-800 hover:bg-zinc-700 text-zinc-100 px-3 py-1.5 rounded-lg border border-zinc-700 transition-colors"
                >
                  Retry Analysis
                </button>
              )}
            </div>
          ) : analysis ? (
            <div className="flex-1 overflow-y-auto">
              {/* Score Header */}
              <div className="bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 p-6">
                <div className="flex flex-col md:flex-row items-start justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <h2 className="text-xl font-semibold text-zinc-800 dark:text-zinc-100 mb-1 truncate">{analysis.subject}</h2>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-zinc-500">
                      <span className="flex items-center gap-1">
                        From: <span className="text-zinc-800 dark:text-zinc-300 font-medium">{formatFromAddress(analysis.from)}</span>
                      </span>
                      {analysis.date && (
                        <>
                          <span className="hidden sm:inline">•</span>
                          <span>{new Date(analysis.date).toLocaleString()}</span>
                        </>
                      )}
                    </div>
                  </div>
                  
                  <div className="flex items-center gap-4">
                    <div className="text-right">
                      <div className="text-xs text-zinc-500 uppercase font-bold tracking-wider mb-1">Security Score</div>
                      {(() => {
                        const score = getScore();
                        if (score === null) {
                          return (
                            <span className="px-2.5 py-1 rounded-lg bg-zinc-200/70 dark:bg-zinc-800 text-xs font-mono font-semibold text-zinc-500 dark:text-zinc-300">
                              N/A (No Raw Source)
                            </span>
                          );
                        }
                        return (
                          <div className="flex items-center gap-2">
                            <div className="w-24 h-2 bg-zinc-200 dark:bg-zinc-800 rounded-full overflow-hidden">
                              <div 
                                className={`h-full transition-all duration-1000 ${score >= 90 ? 'bg-emerald-500' : score >= 50 ? 'bg-amber-500' : 'bg-red-500'}`}
                                style={{ width: `${score}%` }}
                              />
                            </div>
                            <span className="text-lg font-bold font-mono">{score}/100</span>
                          </div>
                        );
                      })()}
                    </div>
                  </div>
                </div>
              </div>

              <div className="p-6 space-y-8">
                {Array.isArray(analysis.warnings) && analysis.warnings.length > 0 && (
                  <div className="space-y-2">
                    {analysis.warnings.map((warnMsg: string, idx: number) => (
                      <div
                        key={idx}
                        className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/25 text-amber-700 dark:text-amber-300 text-xs flex items-start gap-2.5"
                      >
                        <AlertTriangle size={15} className="shrink-0 mt-0.5" />
                        <span>{warnMsg}</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Security Checks Grid */}
                <div>
                  <h5 className="text-xs font-bold text-zinc-400 uppercase tracking-widest mb-4">Authentication Results</h5>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    {/* SPF */}
                    <div className={`p-5 rounded-2xl border transition-all ${getStatusColor(analysis.authResults.spf.status)}`}>
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                          <span className="font-bold tracking-tight">SPF</span>
                          <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10">
                            {getStatusBadge(analysis.authResults.spf.status)}
                          </span>
                        </div>
                        {getStatusIcon(analysis.authResults.spf.status)}
                      </div>
                      <p className="text-xs leading-relaxed opacity-85 font-medium">{analysis.authResults.spf.details}</p>
                    </div>

                    {/* DKIM */}
                    <div className={`p-5 rounded-2xl border transition-all ${getStatusColor(analysis.authResults.dkim.status)}`}>
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                          <span className="font-bold tracking-tight">DKIM</span>
                          <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10">
                            {getStatusBadge(analysis.authResults.dkim.status)}
                          </span>
                        </div>
                        {getStatusIcon(analysis.authResults.dkim.status)}
                      </div>
                      <p className="text-xs leading-relaxed opacity-85 font-medium">{analysis.authResults.dkim.details}</p>
                    </div>

                    {/* DMARC */}
                    <div className={`p-5 rounded-2xl border transition-all ${getStatusColor(analysis.authResults.dmarc.status)}`}>
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                          <span className="font-bold tracking-tight">DMARC</span>
                          <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10">
                            {getStatusBadge(analysis.authResults.dmarc.status)}
                          </span>
                        </div>
                        {getStatusIcon(analysis.authResults.dmarc.status)}
                      </div>
                      <p className="text-xs leading-relaxed opacity-85 font-medium">{analysis.authResults.dmarc.details}</p>
                    </div>
                  </div>
                </div>

                {/* Alignment & Envelope Diagnostics */}
                {analysis.alignment && (
                  <div className="bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5">
                    <h5 className="font-bold text-xs text-zinc-400 uppercase tracking-widest mb-3">
                      DMARC Domain Alignment &amp; Policy
                    </h5>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                      <div className="p-3 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        <div className="text-[10px] text-zinc-500 uppercase">Header From</div>
                        <div className="font-bold text-zinc-800 dark:text-zinc-200 truncate mt-0.5">
                          {analysis.alignment.headerFromDomain || 'N/A'}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        <div className="text-[10px] text-zinc-500 uppercase">SPF Alignment</div>
                        <div className={`font-bold mt-0.5 ${
                          analysis.alignment.spfAligned === true
                            ? 'text-emerald-500'
                            : analysis.alignment.spfAligned === false
                              ? 'text-red-500'
                              : 'text-zinc-400'
                        }`}>
                          {analysis.alignment.spfAligned === true
                            ? 'Aligned'
                            : analysis.alignment.spfAligned === false
                              ? `Mismatch (${analysis.alignment.envelopeFromDomain})`
                              : 'Not evaluated'}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        <div className="text-[10px] text-zinc-500 uppercase">DKIM Alignment</div>
                        <div className={`font-bold mt-0.5 ${
                          analysis.alignment.dkimAligned === true
                            ? 'text-emerald-500'
                            : analysis.alignment.dkimAligned === false
                              ? 'text-red-500'
                              : 'text-zinc-400'
                        }`}>
                          {analysis.alignment.dkimAligned === true
                            ? 'Aligned'
                            : analysis.alignment.dkimAligned === false
                              ? `Mismatch (${analysis.alignment.dkimSigningDomain})`
                              : 'Not evaluated'}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        <div className="text-[10px] text-zinc-500 uppercase">DMARC Policy</div>
                        <div className="font-bold text-cyan-500 mt-0.5">
                          {analysis.alignment.dmarcPolicy ? `p=${analysis.alignment.dmarcPolicy}` : 'None found'}
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Actionable Remediation Tips */}
                {analysis.rawSourceAvailable !== false && (
                  <EmailRemediationTips
                    title="Remediation Tips"
                    tips={getRemediationTipsForItem({
                      ...analysis,
                      itemType: 'headers',
                      domain:
                        analysis.alignment?.headerFromDomain ||
                        analysis.dmarcDomain ||
                        analysis.spfDomain ||
                        '',
                    })}
                  />
                )}

                {/* DNS Records Details */}
                <div className="space-y-4">
                  {/* SPF Record */}
                  <div className="bg-zinc-50 dark:bg-zinc-950/50 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
                    <div className="flex items-center justify-between mb-4">
                      <h5 className="font-bold text-xs text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                        <ShieldCheck size={14} className="text-emerald-500" />
                        DNS SPF Record
                      </h5>
                      {(analysis.spfDomain || analysis.dmarcDomain) && (
                        <span className="text-[10px] font-mono bg-zinc-200 dark:bg-zinc-800 px-2 py-0.5 rounded text-zinc-500">
                          {analysis.spfDomain || analysis.dmarcDomain}
                        </span>
                      )}
                    </div>
                    {analysis.spfRecord ? (
                      <div className="relative group">
                        <code className="block bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all leading-relaxed">
                          {analysis.spfRecord}
                        </code>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2 text-sm text-zinc-500 italic bg-amber-500/5 border border-amber-500/10 p-4 rounded-xl">
                        <ShieldAlert size={16} className="text-amber-500" />
                        No SPF record found in DNS for {analysis.spfDomain || 'this domain'}.
                      </div>
                    )}
                  </div>

                  {/* DKIM Record */}
                  <div className="bg-zinc-50 dark:bg-zinc-950/50 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
                    <div className="flex items-center justify-between mb-4">
                      <h5 className="font-bold text-xs text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                        <ShieldCheck size={14} className="text-emerald-500" />
                        DNS DKIM Record
                      </h5>
                      {(analysis.dkimDomain || analysis.dmarcDomain) && analysis.dkimSelector && (
                        <span className="text-[10px] font-mono bg-zinc-200 dark:bg-zinc-800 px-2 py-0.5 rounded text-zinc-500">
                          {analysis.dkimSelector}._domainkey.{analysis.dkimDomain || analysis.dmarcDomain}
                        </span>
                      )}
                    </div>
                    {analysis.dkimRecord ? (
                      <div className="relative group">
                        <code className="block bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all leading-relaxed">
                          {analysis.dkimRecord}
                        </code>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2 text-sm text-zinc-500 italic bg-amber-500/5 border border-amber-500/10 p-4 rounded-xl">
                        <ShieldAlert size={16} className="text-amber-500" />
                        No DKIM record found in DNS{analysis.dkimSelector ? ` for ${analysis.dkimSelector}._domainkey.${analysis.dkimDomain || analysis.dmarcDomain}` : ' (no DKIM selector in headers)'}.
                      </div>
                    )}
                  </div>

                  {/* DMARC Record */}
                  <div className="bg-zinc-50 dark:bg-zinc-950/50 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
                    <div className="flex items-center justify-between mb-4">
                      <h5 className="font-bold text-xs text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                        <ShieldCheck size={14} className="text-emerald-500" />
                        DNS DMARC Record
                      </h5>
                      {analysis.dmarcDomain && (
                        <span className="text-[10px] font-mono bg-zinc-200 dark:bg-zinc-800 px-2 py-0.5 rounded text-zinc-500">
                          _dmarc.{analysis.dmarcDomain}
                        </span>
                      )}
                    </div>
                    {analysis.dmarcRecord ? (
                      <div className="relative group">
                        <code className="block bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all leading-relaxed">
                          {analysis.dmarcRecord}
                        </code>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2 text-sm text-zinc-500 italic bg-amber-500/5 border border-amber-500/10 p-4 rounded-xl">
                        <ShieldAlert size={16} className="text-amber-500" />
                        No DMARC record found in DNS for {analysis.dmarcDomain || 'this domain'}.
                      </div>
                    )}
                  </div>
                </div>

                {/* Headers Toggle */}
                <div className="border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
                  <button 
                    onClick={() => setShowHeaders(!showHeaders)}
                    className="w-full flex items-center justify-between p-4 bg-zinc-50 dark:bg-zinc-900/50 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                  >
                    <span className="text-xs font-bold text-zinc-400 uppercase tracking-widest">Message Headers</span>
                    {showHeaders ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                  </button>
                  {showHeaders && (
                    <div className="p-4 bg-white dark:bg-black/20 border-t border-zinc-200 dark:border-zinc-800 max-h-[300px] overflow-y-auto">
                      <div className="space-y-2">
                        {Object.entries(analysis.headers || {}).map(([key, value]: [string, any]) => (
                          <div key={key} className="text-xs font-mono grid grid-cols-1 sm:grid-cols-4 gap-1 border-b border-zinc-100 dark:border-zinc-800/50 pb-2 last:border-0">
                            <span className="text-zinc-400 font-bold break-all">{key}:</span>
                            <span className="sm:col-span-3 text-zinc-600 dark:text-zinc-400 break-all">
                              {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Email Content Preview */}
                <div>
                  <h5 className="text-xs font-bold text-zinc-400 uppercase tracking-widest mb-4">Email Content</h5>
                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 min-h-[200px] text-sm text-zinc-800 dark:text-zinc-300 whitespace-pre-wrap font-sans leading-relaxed">
                    {analysis.text || "No text content available."}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="h-full flex flex-col items-center justify-center text-zinc-400 p-8 text-center">
              <ArrowRight size={32} className="mb-4 opacity-20" />
              <p>Select an email from the inbox to view the security analysis.</p>
            </div>
          )}
        </div>
      </div>
        </>
      )}
    </div>
  );
}
