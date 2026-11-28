import React, { useState, useEffect, useMemo, useRef } from 'react';
import { apiClient } from '../utils/api';
import { 
  Server, 
  Loader2, 
  CheckCircle2, 
  XCircle, 
  AlertCircle, 
  Download, 
  Network, 
  ArrowLeft, 
  Search, 
  Filter, 
  FileText, 
  Upload, 
  Layers, 
  Globe, 
  Cpu, 
  Check, 
  Sparkles, 
  X, 
  ShieldCheck, 
  Database, 
  Radio,
  Clock,
  Play,
  Pause,
  RefreshCw,
  Bell,
  Mail,
  Send,
  Plus,
  Trash2,
  Edit,
  Activity,
  CheckCircle,
  AlertOctagon,
  Sliders
} from 'lucide-react';
import { clsx } from 'clsx';
import { isValidTarget, isValidIp, isValidCidr, isValidAsn } from '../utils/validation';
import { useToast } from './Toast';

interface HostScanResult {
  host: string;
  results: { port: number; status: string }[];
  openCount: number;
}

export interface ParsedTargetSummary {
  ips: string[];
  cidrs: string[];
  asns: string[];
  totalResolvedCount: number;
}

export interface MonitoredTargetProfile {
  id: string;
  name: string;
  targetInput: string;
  ports: string;
  intervalSeconds: number;
  enableInAppToast: boolean;
  enableSmtpAlert: boolean;
  smtpRecipient: string;
  
  // Dynamic status tracking
  lastStatus: 'ACTIVE' | 'INACTIVE' | 'CHECKING' | 'UNCHECKED';
  lastCheckedTime: string | null;
  responseTimeMs: number | null;
  openPorts: number[];
  totalChecks: number;
  activeChecks: number;
  uptimePercent: number;
}

export interface MonitorLogEvent {
  id: string;
  timestamp: string;
  profileName: string;
  target: string;
  status: 'ACTIVE' | 'INACTIVE';
  message: string;
  type: 'in-app' | 'smtp' | 'both';
}

const DEFAULT_MONITOR_PROFILES: MonitoredTargetProfile[] = [
  {
    id: 'mon-1',
    name: 'Cloudflare Public DNS',
    targetInput: '1.1.1.1, 1.0.0.1',
    ports: '53, 80, 443',
    intervalSeconds: 30,
    enableInAppToast: true,
    enableSmtpAlert: true,
    smtpRecipient: 'admin@secops.local',
    lastStatus: 'ACTIVE',
    lastCheckedTime: new Date(Date.now() - 15000).toLocaleTimeString(),
    responseTimeMs: 14,
    openPorts: [53, 80, 443],
    totalChecks: 24,
    activeChecks: 24,
    uptimePercent: 100
  },
  {
    id: 'mon-2',
    name: 'Google Infrastructure ASN',
    targetInput: 'AS15169',
    ports: '80, 443',
    intervalSeconds: 60,
    enableInAppToast: true,
    enableSmtpAlert: false,
    smtpRecipient: '',
    lastStatus: 'ACTIVE',
    lastCheckedTime: new Date(Date.now() - 45000).toLocaleTimeString(),
    responseTimeMs: 22,
    openPorts: [80, 443],
    totalChecks: 18,
    activeChecks: 18,
    uptimePercent: 100
  },
  {
    id: 'mon-3',
    name: 'Internal Subnet Range',
    targetInput: '192.168.1.0/29',
    ports: '22, 80, 443, 3389',
    intervalSeconds: 120,
    enableInAppToast: true,
    enableSmtpAlert: true,
    smtpRecipient: 'sysadmin@enterprise.net',
    lastStatus: 'INACTIVE',
    lastCheckedTime: new Date(Date.now() - 90000).toLocaleTimeString(),
    responseTimeMs: null,
    openPorts: [],
    totalChecks: 15,
    activeChecks: 12,
    uptimePercent: 80
  }
];

export default function PortScanner({ initialTarget }: { initialTarget?: string | null }) {
  const { showToast } = useToast();

  // Top level mode: 'instant' or 'monitor'
  const [activeTabMode, setActiveTabMode] = useState<'instant' | 'monitor'>('instant');

  // Input states for Instant Scanner
  const [inputMode, setInputMode] = useState<'single' | 'multiple' | 'file'>('single');
  const [singleTarget, setSingleTarget] = useState<string>(initialTarget || 'scanme.nmap.org');
  const [multiTargetText, setMultiTargetText] = useState<string>(
    '1.1.1.1, 8.8.8.8\n192.168.1.0/29\nAS13335'
  );
  const [portsInput, setPortsInput] = useState<string>('80, 443, 22, 3389');

  // File Upload State for Instant Scanner
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [fileContentText, setFileContentText] = useState<string>('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Scan state for Instant Scanner
  const [loading, setLoading] = useState(false);
  const [hostsResults, setHostsResults] = useState<HostScanResult[]>([]);
  const [selectedHostIndex, setSelectedHostIndex] = useState<number | 'all'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [filterOpenOnly, setFilterOpenOnly] = useState(false);
  const [error, setError] = useState('');
  const [warning, setWarning] = useState('');

  // --------------------------------------------------------------------------
  // SCHEDULED PORT MONITORING STATE
  // --------------------------------------------------------------------------
  const [monitorProfiles, setMonitorProfiles] = useState<MonitoredTargetProfile[]>(DEFAULT_MONITOR_PROFILES);
  const [isMonitoringActive, setIsMonitoringActive] = useState<boolean>(true);
  const [monitorLogs, setMonitorLogs] = useState<MonitorLogEvent[]>([
    {
      id: 'log-1',
      timestamp: new Date(Date.now() - 120000).toLocaleTimeString(),
      profileName: 'Cloudflare Public DNS',
      target: '1.1.1.1',
      status: 'ACTIVE',
      message: 'All 3 target ports (53, 80, 443) responded within 14ms.',
      type: 'in-app'
    },
    {
      id: 'log-2',
      timestamp: new Date(Date.now() - 300000).toLocaleTimeString(),
      profileName: 'Internal Subnet Range',
      target: '192.168.1.0/29',
      status: 'INACTIVE',
      message: 'Target ports closed or host unreachable. Triggered SMTP email alert to sysadmin@enterprise.net.',
      type: 'both'
    }
  ]);

  // New Monitor Profile Modal State
  const [isAddProfileModalOpen, setIsAddProfileModalOpen] = useState(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileTarget, setNewProfileTarget] = useState('');
  const [newProfilePorts, setNewProfilePorts] = useState('80, 443, 22');
  const [newProfileInterval, setNewProfileInterval] = useState(30);
  const [newProfileToast, setNewProfileToast] = useState(true);
  const [newProfileSmtp, setNewProfileSmtp] = useState(true);
  const [newProfileSmtpEmail, setNewProfileSmtpEmail] = useState('user@example.com');
  const [modalInputMode, setModalInputMode] = useState<'input' | 'file'>('input');
  const modalFileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialTarget) {
      setSingleTarget(initialTarget);
      setInputMode('single');
    }
  }, [initialTarget]);

  // Compute active target string based on current input mode
  const activeTargetInputString = useMemo(() => {
    if (inputMode === 'single') return singleTarget.trim();
    if (inputMode === 'multiple') return multiTargetText.trim();
    if (inputMode === 'file') return fileContentText.trim();
    return '';
  }, [inputMode, singleTarget, multiTargetText, fileContentText]);

  // Real-time target breakdown summary
  const targetSummary = useMemo<ParsedTargetSummary>(() => {
    if (!activeTargetInputString) {
      return { ips: [], cidrs: [], asns: [], totalResolvedCount: 0 };
    }

    const items = activeTargetInputString.split(/[\s,\n\r]+/).map(s => s.trim()).filter(Boolean);
    const ips: string[] = [];
    const cidrs: string[] = [];
    const asns: string[] = [];

    items.forEach(item => {
      if (isValidCidr(item)) {
        cidrs.push(item);
      } else if (isValidAsn(item)) {
        asns.push(item);
      } else if (isValidIp(item) || item.includes('.')) {
        ips.push(item);
      }
    });

    return {
      ips,
      cidrs,
      asns,
      totalResolvedCount: ips.length + cidrs.length + asns.length
    };
  }, [activeTargetInputString]);

  // Handle File Upload (.txt, .csv, .lst)
  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (file.size > 10 * 1024 * 1024) {
      setError('File size exceeds 10MB limit.');
      return;
    }

    setUploadedFileName(file.name);
    setError('');

    const reader = new FileReader();
    reader.onload = (event) => {
      const text = event.target?.result as string || '';
      
      const lines = text.split(/\r?\n/)
        .map(l => l.trim())
        .filter(l => l && !l.startsWith('#') && !l.startsWith('//'));

      let extractedPorts = '';
      const targetLines: string[] = [];

      lines.forEach(line => {
        if (/^ports?\s*=/i.test(line)) {
          extractedPorts = line.replace(/^ports?\s*=/i, '').trim();
        } else {
          targetLines.push(line);
        }
      });

      const parsedText = targetLines.join('\n');
      setFileContentText(parsedText);
      if (extractedPorts) {
        setPortsInput(extractedPorts);
        showToast(`Loaded file "${file.name}" with ports (${extractedPorts})!`, 'info');
      } else {
        showToast(`Loaded target file "${file.name}"!`, 'success');
      }
    };
    reader.readAsText(file);
  };

  // Modal file upload for new monitor profile
  const handleModalFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      const text = evt.target?.result as string || '';
      const lines = text.split(/\r?\n/)
        .map(l => l.trim())
        .filter(l => l && !l.startsWith('#') && !l.startsWith('//'));

      let extractedPorts = '';
      const targetLines: string[] = [];

      lines.forEach(line => {
        if (/^ports?\s*=/i.test(line)) {
          extractedPorts = line.replace(/^ports?\s*=/i, '').trim();
        } else {
          targetLines.push(line);
        }
      });

      setNewProfileTarget(targetLines.join(', '));
      if (extractedPorts) setNewProfilePorts(extractedPorts);
      showToast(`Loaded targets from file "${file.name}" into monitor profile!`, 'success');
    };
    reader.readAsText(file);
  };

  // Instant Scan trigger
  const handleScan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    
    if (!activeTargetInputString) {
      setError('Target input is empty. Please enter IP addresses, CIDR blocks, ASNs, or import a text file.');
      return;
    }

    if (!isValidTarget(activeTargetInputString)) {
      setError('Invalid target format. Supported entries: IPs (1.1.1.1), CIDRs (192.168.1.0/28), ASNs (AS13335), or comma/newline separated lists.');
      return;
    }

    setLoading(true);
    setError('');
    setWarning('');
    setHostsResults([]);
    setSelectedHostIndex('all');

    try {
      const res = await apiClient.post('/api/portscan', { 
        host: activeTargetInputString, 
        ports: portsInput.trim() 
      });

      if (res.data.truncated) {
        setWarning('Subnet / target list was capped at 64 hosts to prevent socket exhaustion.');
      }

      if (res.data.hosts && Array.isArray(res.data.hosts) && res.data.hosts.length > 0) {
        setHostsResults(res.data.hosts);
        if (res.data.hosts.length === 1) {
          setSelectedHostIndex(0);
        } else {
          setSelectedHostIndex('all');
        }
      } else if (res.data.results) {
        const single: HostScanResult = {
          host: res.data.host || activeTargetInputString,
          results: res.data.results.sort((a: any, b: any) => a.port - b.port),
          openCount: res.data.results.filter((r: any) => r.status === 'open').length
        };
        setHostsResults([single]);
        setSelectedHostIndex(0);
      }
      showToast('Port scan completed successfully!', 'success');
    } catch (err: any) {
      setError(err.response?.data?.error || err.message);
    } finally {
      setLoading(false);
    }
  };

  // --------------------------------------------------------------------------
  // SCHEDULED PORT MONITOR POLLING ENGINE
  // --------------------------------------------------------------------------
  const runProfileCheck = async (profile: MonitoredTargetProfile) => {
    const startTime = performance.now();
    try {
      const res = await apiClient.post('/api/portscan', {
        host: profile.targetInput,
        ports: profile.ports
      });

      const endTime = performance.now();
      const latencyMs = Math.round(endTime - startTime);

      let openPortList: number[] = [];
      let isActive = false;

      if (res.data.hosts && Array.isArray(res.data.hosts)) {
        res.data.hosts.forEach((h: HostScanResult) => {
          h.results.forEach(r => {
            if (r.status === 'open') {
              openPortList.push(r.port);
            }
          });
        });
      } else if (res.data.results) {
        openPortList = res.data.results.filter((r: any) => r.status === 'open').map((r: any) => r.port);
      }

      isActive = openPortList.length > 0 || (res.data.hosts && res.data.hosts.length > 0);
      const newStatus: 'ACTIVE' | 'INACTIVE' = isActive ? 'ACTIVE' : 'INACTIVE';

      // Check if status changed from previous run
      const statusChanged = profile.lastStatus !== 'CHECKING' && profile.lastStatus !== newStatus;

      // Update profile state
      setMonitorProfiles((prev) =>
        prev.map((p) => {
          if (p.id !== profile.id) return p;
          const totalChecks = p.totalChecks + 1;
          const activeChecks = p.activeChecks + (isActive ? 1 : 0);
          const uptimePercent = Math.round((activeChecks / totalChecks) * 100);

          return {
            ...p,
            lastStatus: newStatus,
            lastCheckedTime: new Date().toLocaleTimeString(),
            responseTimeMs: latencyMs,
            openPorts: [...new Set(openPortList)],
            totalChecks,
            activeChecks,
            uptimePercent
          };
        })
      );

      // Trigger notifications if status changed or upon anomaly
      if (statusChanged) {
        const notifType: 'in-app' | 'smtp' | 'both' = (profile.enableInAppToast && profile.enableSmtpAlert) ? 'both' : profile.enableSmtpAlert ? 'smtp' : 'in-app';

        if (profile.enableInAppToast) {
          if (newStatus === 'INACTIVE') {
            showToast(`🚨 Monitor Alert: Target "${profile.name}" is now INACTIVE/OFFLINE!`, 'error');
          } else {
            showToast(`🟢 Monitor Alert: Target "${profile.name}" is now ACTIVE (Online)!`, 'success');
          }
        }

        if (profile.enableSmtpAlert && profile.smtpRecipient) {
          apiClient.post('/api/port-monitor/alert', {
            recipient: profile.smtpRecipient,
            target: profile.targetInput,
            status: newStatus,
            details: `Target "${profile.name}" status changed to ${newStatus}. Latency: ${latencyMs}ms. Open ports: ${openPortList.join(', ') || 'None'}.`
          }).catch(err => console.error('SMTP alert dispatch error:', err));
        }

        // Add log entry
        const newLog: MonitorLogEvent = {
          id: `log-${Date.now()}`,
          timestamp: new Date().toLocaleTimeString(),
          profileName: profile.name,
          target: profile.targetInput,
          status: newStatus,
          message: `Status changed to ${newStatus}. ${openPortList.length} open ports detected (${openPortList.join(', ')}). RTT: ${latencyMs}ms.`,
          type: notifType
        };
        setMonitorLogs((prev) => [newLog, ...prev.slice(0, 19)]);
      }

    } catch (err: any) {
      setMonitorProfiles((prev) =>
        prev.map((p) => {
          if (p.id !== profile.id) return p;
          const totalChecks = p.totalChecks + 1;
          return {
            ...p,
            lastStatus: 'INACTIVE',
            lastCheckedTime: new Date().toLocaleTimeString(),
            responseTimeMs: null,
            totalChecks,
            uptimePercent: Math.round((p.activeChecks / totalChecks) * 100)
          };
        })
      );
    }
  };

  // Run all monitor checks manually
  const runAllMonitorChecks = async () => {
    showToast('Running scheduled port monitor checks for all targets...', 'info');
    for (const profile of monitorProfiles) {
      await runProfileCheck(profile);
    }
    showToast('Scheduled port monitoring sweep completed!', 'success');
  };

  // Interval polling background loop
  useEffect(() => {
    if (!isMonitoringActive) return;

    const intervalId = setInterval(() => {
      // Pick next profile to check
      monitorProfiles.forEach((profile) => {
        runProfileCheck(profile);
      });
    }, 15000); // Poll sweep every 15s

    return () => clearInterval(intervalId);
  }, [isMonitoringActive, monitorProfiles]);

  // Handle adding new monitor profile
  const handleCreateMonitorProfile = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProfileName.trim() || !newProfileTarget.trim()) {
      showToast('Profile Name and Target are required.', 'error');
      return;
    }

    const created: MonitoredTargetProfile = {
      id: `mon-${Date.now()}`,
      name: newProfileName.trim(),
      targetInput: newProfileTarget.trim(),
      ports: newProfilePorts.trim() || '80, 443',
      intervalSeconds: newProfileInterval,
      enableInAppToast: newProfileToast,
      enableSmtpAlert: newProfileSmtp,
      smtpRecipient: newProfileSmtpEmail.trim(),
      lastStatus: 'CHECKING',
      lastCheckedTime: null,
      responseTimeMs: null,
      openPorts: [],
      totalChecks: 0,
      activeChecks: 0,
      uptimePercent: 100
    };

    setMonitorProfiles(prev => [created, ...prev]);
    setIsAddProfileModalOpen(false);
    setNewProfileName('');
    setNewProfileTarget('');
    showToast(`Added new port monitor target "${created.name}"!`, 'success');

    // Trigger immediate check for new profile
    runProfileCheck(created);
  };

  // Delete monitor profile
  const handleDeleteProfile = (id: string) => {
    setMonitorProfiles(prev => prev.filter(p => p.id !== id));
    showToast('Monitored target profile removed.', 'info');
  };

  // Dispatch Test SMTP Alert
  const handleTestSmtpAlert = async (recipient: string, targetName: string) => {
    if (!recipient) {
      showToast('Please specify an SMTP recipient email address.', 'error');
      return;
    }
    try {
      await apiClient.post('/api/port-monitor/alert', {
        recipient,
        target: targetName,
        status: 'INACTIVE',
        details: 'This is a test notification generated by the Scheduled Port Monitor to verify SMTP email delivery.'
      });
      showToast(`Test SMTP alert email dispatched to ${recipient}!`, 'success');
    } catch (err: any) {
      showToast(`SMTP test failed: ${err.message}`, 'error');
    }
  };

  // Derived instant scan stats
  const totalOpenPortsAcrossHosts = useMemo(() => {
    return hostsResults.reduce((acc, h) => acc + h.openCount, 0);
  }, [hostsResults]);

  const filteredHosts = useMemo(() => {
    return hostsResults.filter(h => {
      const matchesSearch = h.host.toLowerCase().includes(searchTerm.toLowerCase());
      const matchesFilter = filterOpenOnly ? h.openCount > 0 : true;
      return matchesSearch && matchesFilter;
    });
  }, [hostsResults, searchTerm, filterOpenOnly]);

  const currentHostResult = useMemo(() => {
    if (typeof selectedHostIndex === 'number' && hostsResults[selectedHostIndex]) {
      return hostsResults[selectedHostIndex];
    }
    return null;
  }, [selectedHostIndex, hostsResults]);

  // Derived monitor statistics
  const activeMonitorCount = monitorProfiles.filter(p => p.lastStatus === 'ACTIVE').length;
  const inactiveMonitorCount = monitorProfiles.filter(p => p.lastStatus === 'INACTIVE').length;

  const exportToJson = () => {
    const dataStr = JSON.stringify({ 
      targetInput: activeTargetInputString, 
      scanDate: new Date().toISOString(), 
      totalHosts: hostsResults.length,
      totalOpenPorts: totalOpenPortsAcrossHosts,
      hosts: hostsResults 
    }, null, 2);
    const dataUri = 'data:application/json;charset=utf-8,' + encodeURIComponent(dataStr);
    const linkElement = document.createElement('a');
    linkElement.setAttribute('href', dataUri);
    linkElement.setAttribute('download', `portscan_${Date.now()}.json`);
    linkElement.click();
  };

  const exportToCsv = () => {
    const headers = ['Host', 'Port', 'Protocol', 'Status'];
    const rows: (string | number)[][] = [];

    hostsResults.forEach(h => {
      h.results.forEach(r => {
        rows.push([h.host, r.port, 'TCP', r.status]);
      });
    });
    
    const csvContent = [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const linkElement = document.createElement('a');
    linkElement.setAttribute('href', url);
    linkElement.setAttribute('download', `portscan_${Date.now()}.csv`);
    linkElement.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Top Header & Feature Navigation Tabs */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-5">
          <div>
            <div className="flex items-center gap-2 mb-1.5 flex-wrap">
              <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 flex items-center gap-1">
                <Network size={13} /> Multi-Target Port Scanner & Monitor
              </span>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20">
                IPs • CIDRs • ASNs • Text Files • SMTP Alerts
              </span>
            </div>
            <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Server className="text-emerald-500" size={24} />
              TCP Port Scanner & Scheduled Monitor
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl leading-relaxed">
              Perform instant TCP port audits or set up continuous scheduled monitoring for targets with active/inactive status tracking, toast alerts, and SMTP email notifications.
            </p>
          </div>

          {/* Main Scanner Mode Switcher */}
          <div className="bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-2xl flex items-center gap-1 self-start md:self-auto text-xs font-bold">
            <button
              type="button"
              onClick={() => setActiveTabMode('instant')}
              className={clsx(
                "px-4 py-2.5 rounded-xl transition-all flex items-center gap-2",
                activeTabMode === 'instant'
                  ? "bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-xs"
                  : "text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
              )}
            >
              <Server size={15} /> Instant Port Scanner
            </button>
            <button
              type="button"
              onClick={() => setActiveTabMode('monitor')}
              className={clsx(
                "px-4 py-2.5 rounded-xl transition-all flex items-center gap-2",
                activeTabMode === 'monitor'
                  ? "bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-xs"
                  : "text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
              )}
            >
              <Radio size={15} className="text-purple-500 animate-pulse" /> Scheduled Port Monitor
            </button>
          </div>
        </div>

        {/* MODE 1: INSTANT PORT SCANNER */}
        {activeTabMode === 'instant' && (
          <div className="mt-6 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-zinc-200/60 dark:border-zinc-800/60">
              <span className="text-xs font-bold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
                Select Input Type:
              </span>
              <div className="flex items-center gap-2 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => setInputMode('single')}
                  className={clsx(
                    "px-3 py-1.5 rounded-lg transition-colors",
                    inputMode === 'single' ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold" : "text-zinc-500 hover:text-zinc-900"
                  )}
                >
                  Single Target
                </button>
                <button
                  type="button"
                  onClick={() => setInputMode('multiple')}
                  className={clsx(
                    "px-3 py-1.5 rounded-lg transition-colors",
                    inputMode === 'multiple' ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold" : "text-zinc-500 hover:text-zinc-900"
                  )}
                >
                  Bulk List
                </button>
                <button
                  type="button"
                  onClick={() => setInputMode('file')}
                  className={clsx(
                    "px-3 py-1.5 rounded-lg transition-colors",
                    inputMode === 'file' ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold" : "text-zinc-500 hover:text-zinc-900"
                  )}
                >
                  File Import (.txt)
                </button>
              </div>
            </div>

            <form onSubmit={handleScan} className="space-y-4">
              {inputMode === 'single' && (
                <div className="space-y-2">
                  <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 uppercase tracking-wider">
                    <Globe size={13} className="text-emerald-500" /> Target Host / IP / CIDR / ASN
                  </label>
                  <input
                    type="text"
                    value={singleTarget}
                    onChange={(e) => setSingleTarget(e.target.value)}
                    placeholder="e.g. 192.168.1.1, 10.0.0.0/28, or AS13335"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl px-4 py-3.5 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                    required
                  />
                </div>
              )}

              {inputMode === 'multiple' && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 uppercase tracking-wider">
                      <Layers size={13} className="text-emerald-500" /> Multiple Targets List
                    </label>
                    <span className="text-xs font-mono text-zinc-400">
                      {targetSummary.totalResolvedCount} items parsed
                    </span>
                  </div>
                  <textarea
                    rows={4}
                    value={multiTargetText}
                    onChange={(e) => setMultiTargetText(e.target.value)}
                    placeholder={"1.1.1.1\n8.8.8.8\n192.168.1.0/29\nAS13335 (Cloudflare)"}
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 text-sm font-mono focus:outline-none focus:border-emerald-500 transition-colors leading-relaxed"
                    required
                  />
                </div>
              )}

              {inputMode === 'file' && (
                <div className="space-y-3">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".txt,.csv,.lst,.log"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                  <div 
                    onClick={() => fileInputRef.current?.click()}
                    className="border-2 border-dashed border-zinc-300 dark:border-zinc-700 hover:border-emerald-500 dark:hover:border-emerald-500 bg-zinc-50/50 dark:bg-zinc-950/50 rounded-2xl p-5 text-center cursor-pointer transition-colors space-y-2"
                  >
                    <Upload size={24} className="mx-auto text-emerald-500" />
                    {uploadedFileName ? (
                      <p className="text-sm font-bold text-emerald-600 dark:text-emerald-400">
                        📄 Loaded File: {uploadedFileName}
                      </p>
                    ) : (
                      <p className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">
                        Click to upload target list file (.txt, .csv)
                      </p>
                    )}
                  </div>
                </div>
              )}

              <div className="flex flex-col md:flex-row gap-4 items-stretch md:items-end">
                <div className="flex-1 space-y-2">
                  <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 uppercase tracking-wider">
                    <Cpu size={13} className="text-emerald-500" /> Ports to Scan
                  </label>
                  <input
                    type="text"
                    value={portsInput}
                    onChange={(e) => setPortsInput(e.target.value)}
                    placeholder="e.g. 80, 443, 8000-8010"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm font-mono focus:outline-none focus:border-emerald-500 transition-colors"
                  />
                </div>

                <button
                  type="submit"
                  disabled={loading}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold px-8 py-3.5 rounded-xl transition-all flex items-center justify-center gap-2 shadow-md disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {loading ? <Loader2 className="animate-spin" size={18} /> : <Server size={18} />}
                  {loading ? 'Scanning Ports...' : 'Start Port Scan'}
                </button>
              </div>
            </form>
          </div>
        )}

        {/* MODE 2: SCHEDULED PORT MONITORING ENGINE */}
        {activeTabMode === 'monitor' && (
          <div className="mt-6 space-y-6">
            {/* Monitor Header Controls & KPI Summary */}
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 bg-zinc-50 dark:bg-zinc-950/60 p-4 rounded-2xl border border-zinc-200 dark:border-zinc-800">
              <div className="flex items-center gap-3">
                <div className="p-3 bg-purple-500/10 text-purple-600 dark:text-purple-400 rounded-2xl flex items-center justify-center shrink-0">
                  <Activity size={22} className={isMonitoringActive ? "animate-pulse" : ""} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h4 className="font-bold text-zinc-900 dark:text-zinc-100 text-base">
                      Port Monitor Sweep Engine
                    </h4>
                    {isMonitoringActive ? (
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                        <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping"></span>
                        ACTIVE SWEEP
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-semibold bg-zinc-500/10 text-zinc-500 border border-zinc-500/20">
                        PAUSED
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    Automated background checks on target IPs, CIDRs, & ASNs with Active/Inactive tracking & SMTP email alerts.
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  onClick={runAllMonitorChecks}
                  className="px-3.5 py-2 bg-purple-600 hover:bg-purple-500 text-white rounded-xl text-xs font-bold transition-all shadow-xs flex items-center gap-1.5"
                >
                  <RefreshCw size={14} /> Run Sweep Now
                </button>

                <button
                  onClick={() => setIsMonitoringActive(!isMonitoringActive)}
                  className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all border ${
                    isMonitoringActive
                      ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                      : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                  }`}
                >
                  {isMonitoringActive ? <Pause size={14} /> : <Play size={14} />}
                  {isMonitoringActive ? 'Pause Engine' : 'Resume Engine'}
                </button>

                <button
                  onClick={() => setIsAddProfileModalOpen(true)}
                  className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold transition-all shadow-xs flex items-center gap-1.5"
                >
                  <Plus size={14} /> Add Monitored Target
                </button>
              </div>
            </div>

            {/* KPI Stat Tiles */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
                <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Monitored Targets</div>
                <div className="text-2xl font-bold text-zinc-900 dark:text-zinc-100">{monitorProfiles.length}</div>
                <div className="text-[11px] text-zinc-400 mt-0.5">Configured profiles</div>
              </div>

              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
                <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Active (Online)</div>
                <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">{activeMonitorCount}</div>
                <div className="text-[11px] text-emerald-500 mt-0.5">Responding to probes</div>
              </div>

              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
                <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Inactive (Offline)</div>
                <div className="text-2xl font-bold text-red-500">{inactiveMonitorCount}</div>
                <div className="text-[11px] text-red-400 mt-0.5">Unreachable or closed</div>
              </div>

              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
                <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">System Availability</div>
                <div className="text-2xl font-bold text-purple-600 dark:text-purple-400">
                  {monitorProfiles.length > 0
                    ? `${Math.round((activeMonitorCount / monitorProfiles.length) * 100)}%`
                    : '100%'}
                </div>
                <div className="text-[11px] text-purple-400 mt-0.5">Global monitor health</div>
              </div>
            </div>

            {/* Monitored Target Profiles Cards Grid */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider flex items-center gap-1.5">
                  <Radio size={14} className="text-purple-500" /> Active Monitored Target Profiles ({monitorProfiles.length})
                </h4>
                <span className="text-[11px] font-mono text-zinc-400">
                  Polling Cycle: Every 15s
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {monitorProfiles.map((profile) => {
                  const isActive = profile.lastStatus === 'ACTIVE';
                  const isInactive = profile.lastStatus === 'INACTIVE';
                  return (
                    <div
                      key={profile.id}
                      className={`p-5 rounded-3xl border transition-all flex flex-col justify-between space-y-4 ${
                        isInactive
                          ? 'bg-red-500/5 border-red-500/30'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 hover:border-purple-500/40'
                      }`}
                    >
                      <div>
                        {/* Title & Status Pill */}
                        <div className="flex items-start justify-between gap-2 mb-2">
                          <div>
                            <h5 className="font-bold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                              {profile.name}
                            </h5>
                            <span className="text-xs font-mono text-zinc-500 break-all">
                              {profile.targetInput}
                            </span>
                          </div>

                          <span className={`px-2.5 py-1 rounded-full text-[11px] font-extrabold tracking-wider border shrink-0 flex items-center gap-1 ${
                            isActive
                              ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'
                              : isInactive
                              ? 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30 animate-pulse'
                              : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500'
                          }`}>
                            {isActive ? <CheckCircle size={12} /> : <AlertOctagon size={12} />}
                            {profile.lastStatus}
                          </span>
                        </div>

                        {/* Details */}
                        <div className="space-y-1.5 text-xs text-zinc-600 dark:text-zinc-400 mt-3 bg-zinc-50 dark:bg-zinc-950/60 p-3 rounded-2xl border border-zinc-200/60 dark:border-zinc-800/60 font-mono">
                          <div className="flex justify-between">
                            <span>Target Ports:</span>
                            <strong className="text-zinc-800 dark:text-zinc-200">{profile.ports}</strong>
                          </div>
                          <div className="flex justify-between">
                            <span>Scan Interval:</span>
                            <strong className="text-zinc-800 dark:text-zinc-200">{profile.intervalSeconds}s</strong>
                          </div>
                          <div className="flex justify-between">
                            <span>Latency (RTT):</span>
                            <strong className="text-emerald-600 dark:text-emerald-400">{profile.responseTimeMs ? `${profile.responseTimeMs} ms` : 'N/A'}</strong>
                          </div>
                          <div className="flex justify-between">
                            <span>Discovered Open:</span>
                            <strong className="text-purple-600 dark:text-purple-400">
                              {profile.openPorts.length > 0 ? profile.openPorts.join(', ') : 'None'}
                            </strong>
                          </div>
                          <div className="flex justify-between border-t border-zinc-200/40 dark:border-zinc-800/40 pt-1 mt-1">
                            <span>Uptime Rating:</span>
                            <strong className={profile.uptimePercent > 90 ? 'text-emerald-500' : 'text-amber-500'}>
                              {profile.uptimePercent}% ({profile.activeChecks}/{profile.totalChecks})
                            </strong>
                          </div>
                        </div>

                        {/* Notification Badges */}
                        <div className="mt-3 flex items-center gap-2 text-[10px]">
                          {profile.enableInAppToast && (
                            <span className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-600 dark:text-purple-400 font-semibold border border-purple-500/20 flex items-center gap-1">
                              <Bell size={10} /> Toast Alerts
                            </span>
                          )}
                          {profile.enableSmtpAlert && (
                            <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold border border-blue-500/20 flex items-center gap-1">
                              <Mail size={10} /> SMTP ({profile.smtpRecipient.split('@')[0]})
                            </span>
                          )}
                        </div>
                      </div>

                      {/* Card Actions */}
                      <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-xs">
                        <span className="text-[10px] text-zinc-400">
                          Last check: {profile.lastCheckedTime || 'Pending'}
                        </span>
                        <div className="flex items-center gap-1">
                          {profile.enableSmtpAlert && profile.smtpRecipient && (
                            <button
                              onClick={() => handleTestSmtpAlert(profile.smtpRecipient, profile.name)}
                              className="p-1.5 text-zinc-500 hover:text-purple-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors"
                              title="Test SMTP Email Alert"
                            >
                              <Send size={14} />
                            </button>
                          )}
                          <button
                            onClick={() => runProfileCheck(profile)}
                            className="p-1.5 text-zinc-500 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors"
                            title="Re-check now"
                          >
                            <RefreshCw size={14} />
                          </button>
                          <button
                            onClick={() => handleDeleteProfile(profile.id)}
                            className="p-1.5 text-zinc-500 hover:text-red-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors"
                            title="Remove monitor profile"
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Live Notification Log Stream */}
            <div className="space-y-3 pt-4 border-t border-zinc-200 dark:border-zinc-800">
              <div className="flex items-center gap-2">
                <Bell size={16} className="text-purple-500" />
                <h4 className="text-xs font-bold text-zinc-900 dark:text-zinc-100 uppercase tracking-wider">
                  Real-Time Scheduled Monitor Alert Stream ({monitorLogs.length})
                </h4>
              </div>

              <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                {monitorLogs.map((log) => (
                  <div
                    key={log.id}
                    className={`p-3 rounded-2xl border text-xs space-y-1 ${
                      log.status === 'INACTIVE'
                        ? 'bg-red-500/10 border-red-500/30'
                        : 'bg-zinc-50 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800'
                    }`}
                  >
                    <div className="flex items-center justify-between font-mono">
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          log.status === 'ACTIVE' ? 'bg-emerald-500 text-white' : 'bg-red-500 text-white'
                        }`}>
                          {log.status}
                        </span>
                        <strong className="text-zinc-900 dark:text-zinc-100">{log.profileName}</strong>
                        <span className="text-zinc-400">({log.target})</span>
                      </div>
                      <span className="text-[10px] text-zinc-400">{log.timestamp}</span>
                    </div>
                    <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
                      {log.message}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* SCAN RESULTS FOR INSTANT MODE */}
      {activeTabMode === 'instant' && (
        <>
          {warning && (
            <div className="bg-amber-500/10 border border-amber-500/20 text-amber-600 dark:text-amber-400 rounded-2xl p-4 text-sm flex items-center gap-2">
              <AlertCircle size={16} className="shrink-0" />
              <span>{warning}</span>
            </div>
          )}

          {error && (
            <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-2xl p-4 text-sm flex items-center gap-2">
              <AlertCircle size={16} className="shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {hostsResults.length > 0 && (
            <div className="space-y-4">
              {/* Multi-Host Summary Metrics */}
              {hostsResults.length > 1 && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4">
                    <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Total Target Hosts</div>
                    <div className="text-2xl font-bold text-zinc-900 dark:text-zinc-100">{hostsResults.length}</div>
                  </div>
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4">
                    <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Active Targets</div>
                    <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                      {hostsResults.filter(h => h.openCount > 0).length}
                    </div>
                  </div>
                  <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4">
                    <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Total Open Ports</div>
                    <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">{totalOpenPortsAcrossHosts}</div>
                  </div>
                </div>
              )}

              {/* Main Results Container */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl overflow-hidden shadow-sm">
                <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="flex items-center gap-3">
                    {selectedHostIndex !== 'all' && hostsResults.length > 1 && (
                      <button
                        onClick={() => setSelectedHostIndex('all')}
                        className="p-1.5 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
                      >
                        <ArrowLeft size={16} />
                      </button>
                    )}
                    <div>
                      <h4 className="font-bold text-sm text-zinc-800 dark:text-zinc-200 flex items-center gap-2">
                        {selectedHostIndex === 'all' ? (
                          <>
                            <Network size={16} className="text-emerald-500" />
                            Scan Results ({hostsResults.length} Host{hostsResults.length > 1 ? 's' : ''})
                          </>
                        ) : (
                          <>
                            <Server size={16} className="text-emerald-500" />
                            Host Details: {currentHostResult?.host}
                          </>
                        )}
                      </h4>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={exportToJson}
                      className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs"
                    >
                      <Download size={14} /> JSON
                    </button>
                    <button
                      onClick={exportToCsv}
                      className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs"
                    >
                      <Download size={14} /> CSV
                    </button>
                  </div>
                </div>

                {/* Hosts Table */}
                {selectedHostIndex === 'all' && hostsResults.length > 1 ? (
                  <div className="p-4 space-y-4">
                    <div className="border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                          <tr>
                            <th className="px-4 py-3 font-medium">Target Host</th>
                            <th className="px-4 py-3 font-medium">Open Ports</th>
                            <th className="px-4 py-3 font-medium text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                          {filteredHosts.map((h) => {
                            const originalIdx = hostsResults.findIndex(item => item.host === h.host);
                            return (
                              <tr key={h.host} className="hover:bg-zinc-50 dark:hover:bg-zinc-900/50 transition-colors">
                                <td className="px-4 py-3 font-mono font-medium text-zinc-900 dark:text-zinc-100">
                                  {h.host}
                                </td>
                                <td className="px-4 py-3">
                                  <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                                    {h.openCount} open
                                  </span>
                                </td>
                                <td className="px-4 py-3 text-right">
                                  <button
                                    onClick={() => setSelectedHostIndex(originalIdx)}
                                    className="text-xs px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500 hover:text-white rounded-lg transition-colors font-medium"
                                  >
                                    View Ports
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : (
                  <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
                    {currentHostResult?.results.map((result) => (
                      <div key={result.port} className="flex items-center justify-between p-4 hover:bg-zinc-50 dark:hover:bg-zinc-800/20 transition-colors">
                        <div className="flex items-center gap-4">
                          <div className={clsx(
                            "w-10 h-10 rounded-full flex items-center justify-center shrink-0",
                            result.status === 'open' ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-500" : "bg-zinc-100 dark:bg-zinc-800 text-zinc-500"
                          )}>
                            {result.status === 'open' ? <CheckCircle2 size={20} /> : <XCircle size={20} />}
                          </div>
                          <div>
                            <div className="font-mono font-medium text-zinc-800 dark:text-zinc-200">Port {result.port}</div>
                            <div className="text-xs text-zinc-500 uppercase tracking-wider mt-0.5">TCP</div>
                          </div>
                        </div>
                        <div className={clsx(
                          "px-3 py-1 rounded-full text-xs font-medium uppercase tracking-wider",
                          result.status === 'open' ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20" : "bg-zinc-100 dark:bg-zinc-800 text-zinc-400 border border-zinc-200 dark:border-zinc-700"
                        )}>
                          {result.status}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {/* ADD MONITOR PROFILE MODAL */}
      {isAddProfileModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 max-w-lg w-full space-y-5 shadow-2xl relative">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-4">
              <h4 className="text-base font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Radio className="text-purple-500" size={18} />
                Add Scheduled Port Monitor Profile
              </h4>
              <button
                onClick={() => setIsAddProfileModalOpen(false)}
                className="p-1 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 rounded-lg"
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleCreateMonitorProfile} className="space-y-4">
              <div>
                <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 block mb-1">
                  Profile Name / Description
                </label>
                <input
                  type="text"
                  value={newProfileName}
                  onChange={(e) => setNewProfileName(e.target.value)}
                  placeholder="e.g. Enterprise Production Servers"
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-2.5 text-xs font-medium focus:outline-none focus:border-purple-500"
                  required
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300">
                    Targets (IPs, CIDRs, ASNs, Domains)
                  </label>
                  <div className="flex gap-2 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setModalInputMode('input')}
                      className={`font-semibold ${modalInputMode === 'input' ? 'text-purple-500 underline' : 'text-zinc-400'}`}
                    >
                      Text
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setModalInputMode('file');
                        modalFileInputRef.current?.click();
                      }}
                      className={`font-semibold ${modalInputMode === 'file' ? 'text-purple-500 underline' : 'text-zinc-400'}`}
                    >
                      Upload File
                    </button>
                  </div>
                </div>

                <input
                  ref={modalFileInputRef}
                  type="file"
                  accept=".txt,.csv,.lst"
                  onChange={handleModalFileUpload}
                  className="hidden"
                />

                <textarea
                  rows={3}
                  value={newProfileTarget}
                  onChange={(e) => setNewProfileTarget(e.target.value)}
                  placeholder="1.1.1.1, 10.0.0.0/29, AS13335"
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3 text-xs font-mono focus:outline-none focus:border-purple-500"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 block mb-1">
                    Ports to Monitor
                  </label>
                  <input
                    type="text"
                    value={newProfilePorts}
                    onChange={(e) => setNewProfilePorts(e.target.value)}
                    placeholder="80, 443, 22"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                  />
                </div>

                <div>
                  <label className="text-xs font-bold text-zinc-700 dark:text-zinc-300 block mb-1">
                    Check Frequency
                  </label>
                  <select
                    value={newProfileInterval}
                    onChange={(e) => setNewProfileInterval(Number(e.target.value))}
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-medium focus:outline-none focus:border-purple-500"
                  >
                    <option value={15}>Every 15 Seconds</option>
                    <option value={30}>Every 30 Seconds</option>
                    <option value={60}>Every 1 Minute</option>
                    <option value={300}>Every 5 Minutes</option>
                    <option value={900}>Every 15 Minutes</option>
                  </select>
                </div>
              </div>

              {/* Notification Config */}
              <div className="space-y-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <span className="text-xs font-bold text-zinc-700 dark:text-zinc-300 block">
                  Alert Notification Options:
                </span>
                
                <div className="flex items-center gap-4 text-xs">
                  <label className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newProfileToast}
                      onChange={(e) => setNewProfileToast(e.target.checked)}
                      className="accent-purple-600 rounded"
                    />
                    In-App Toast Alerts
                  </label>

                  <label className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newProfileSmtp}
                      onChange={(e) => setNewProfileSmtp(e.target.checked)}
                      className="accent-purple-600 rounded"
                    />
                    SMTP Email Alerts
                  </label>
                </div>

                {newProfileSmtp && (
                  <div className="pt-1">
                    <input
                      type="email"
                      value={newProfileSmtpEmail}
                      onChange={(e) => setNewProfileSmtpEmail(e.target.value)}
                      placeholder="Recipient Email (e.g. admin@company.com)"
                      className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-medium focus:outline-none focus:border-purple-500"
                      required={newProfileSmtp}
                    />
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => setIsAddProfileModalOpen(false)}
                  className="px-4 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 bg-purple-600 hover:bg-purple-500 text-white rounded-xl text-xs font-bold transition-all"
                >
                  Save Monitor Profile
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
