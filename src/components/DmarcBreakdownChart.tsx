import React, { useState, useMemo } from 'react';
import { 
  ShieldCheck, 
  ShieldAlert, 
  AlertTriangle, 
  Activity, 
  RefreshCw, 
  Play, 
  RotateCcw, 
  Layers, 
  BarChart2, 
  PieChart as PieIcon, 
  ChevronDown, 
  ChevronUp, 
  Terminal, 
  Sparkles,
  Info,
  CheckCircle,
  XCircle,
  AlertCircle,
  Download,
  FileSpreadsheet
} from 'lucide-react';

export type DmarcCheckResult = 'Pass' | 'Fail' | 'SoftFail';

export interface SimulatedProbe {
  id: string;
  timestamp: number;
  scenario: string;
  attackVector: 'Direct Spoof' | 'Strict Subdomain' | 'SPF SoftFail' | 'Display Name' | 'Aligned Corporate';
  headerFrom: string;
  envelopeFrom: string;
  headerDomain: string;
  envelopeDomain: string;
  dmarcResult: DmarcCheckResult;
  spfResult: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none';
  dkimResult: 'pass' | 'fail' | 'none';
  spfAligned: boolean;
  dkimAligned: boolean;
  disposition: 'reject' | 'quarantine' | 'none';
  simulatedReason: string;
  returnPath?: string;
  replyTo?: string;
  customHeadersSummary?: string;
}

const RESULT_COLORS: Record<DmarcCheckResult, { fill: string; border: string; bg: string; text: string }> = {
  Fail: {
    fill: '#ef4444',
    border: '#dc2626',
    bg: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30',
    text: 'text-red-600 dark:text-red-400'
  },
  SoftFail: {
    fill: '#f59e0b',
    border: '#d97706',
    bg: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30',
    text: 'text-amber-600 dark:text-amber-400'
  },
  Pass: {
    fill: '#10b981',
    border: '#059669',
    bg: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
    text: 'text-emerald-600 dark:text-emerald-400'
  }
};

export const INITIAL_SIMULATED_PROBES: SimulatedProbe[] = [
  {
    id: 'probe-1',
    timestamp: Date.now() - 1000 * 60 * 25,
    scenario: 'Direct RFC 5322 From Forgery (CEO Wire Scam)',
    attackVector: 'Direct Spoof',
    headerFrom: 'ceo@target-domain.test',
    envelopeFrom: 'attacker@external-evil.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'external-evil.test',
    dmarcResult: 'Fail',
    spfResult: 'pass',
    dkimResult: 'fail',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'reject',
    simulatedReason: 'Envelope domain does not align with Header From. DMARC policy p=reject enforced.'
  },
  {
    id: 'probe-2',
    timestamp: Date.now() - 1000 * 60 * 22,
    scenario: 'Cross-Domain Mail Transfer Relay',
    attackVector: 'Direct Spoof',
    headerFrom: 'payroll@target-domain.test',
    envelopeFrom: 'bounces@freemail-relay.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'freemail-relay.test',
    dmarcResult: 'Fail',
    spfResult: 'pass',
    dkimResult: 'none',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'reject',
    simulatedReason: 'Unauthenticated header domain; SPF aligned = false.'
  },
  {
    id: 'probe-3',
    timestamp: Date.now() - 1000 * 60 * 19,
    scenario: 'Subdomain Strict Mode (aspf=s Violation)',
    attackVector: 'Strict Subdomain',
    headerFrom: 'newsletter@target-domain.test',
    envelopeFrom: 'bounce@marketing.target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'marketing.target-domain.test',
    dmarcResult: 'Fail',
    spfResult: 'pass',
    dkimResult: 'pass',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'reject',
    simulatedReason: 'Subdomain relaxed match rejected under strict alignment policy (aspf=s, adkim=s).'
  },
  {
    id: 'probe-4',
    timestamp: Date.now() - 1000 * 60 * 16,
    scenario: 'Support Subdomain Strict Rejection',
    attackVector: 'Strict Subdomain',
    headerFrom: 'tickets@target-domain.test',
    envelopeFrom: 'desk@helpdesk.target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'helpdesk.target-domain.test',
    dmarcResult: 'Fail',
    spfResult: 'pass',
    dkimResult: 'fail',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'reject',
    simulatedReason: 'Strict DMARC failure on child subdomain origin.'
  },
  {
    id: 'probe-5',
    timestamp: Date.now() - 1000 * 60 * 14,
    scenario: 'SPF SoftFail (~all) from Unlisted Cloud IP',
    attackVector: 'SPF SoftFail',
    headerFrom: 'alerts@target-domain.test',
    envelopeFrom: 'alerts@target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'target-domain.test',
    dmarcResult: 'SoftFail',
    spfResult: 'softfail',
    dkimResult: 'none',
    spfAligned: true,
    dkimAligned: false,
    disposition: 'quarantine',
    simulatedReason: 'SPF DNS record designates ~all (SoftFail). DKIM missing; message quarantined.'
  },
  {
    id: 'probe-6',
    timestamp: Date.now() - 1000 * 60 * 12,
    scenario: 'Third-Party Newsletter Relay (SPF ~all)',
    attackVector: 'SPF SoftFail',
    headerFrom: 'updates@target-domain.test',
    envelopeFrom: 'updates@target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'target-domain.test',
    dmarcResult: 'SoftFail',
    spfResult: 'softfail',
    dkimResult: 'fail',
    spfAligned: true,
    dkimAligned: false,
    disposition: 'quarantine',
    simulatedReason: 'Sender IP not in SPF include mechanism; flagged as SoftFail/Quarantine.'
  },
  {
    id: 'probe-7',
    timestamp: Date.now() - 1000 * 60 * 10,
    scenario: 'Display Name Impersonation (VIP Name Spoof)',
    attackVector: 'Display Name',
    headerFrom: '"Alice CEO (Internal)" <vip-spoof@attacker-relay.test>',
    envelopeFrom: 'vip-spoof@attacker-relay.test',
    headerDomain: 'attacker-relay.test',
    envelopeDomain: 'attacker-relay.test',
    dmarcResult: 'Pass',
    spfResult: 'pass',
    dkimResult: 'pass',
    spfAligned: true,
    dkimAligned: true,
    disposition: 'none',
    simulatedReason: 'Technical DMARC alignment passes because attacker domain matches, but Display Name is forged.'
  },
  {
    id: 'probe-8',
    timestamp: Date.now() - 1000 * 60 * 8,
    scenario: 'Executive Display Name Freemail Bypass',
    attackVector: 'Display Name',
    headerFrom: '"IT Helpdesk Support" <admin-desk@gmail-free.test>',
    envelopeFrom: 'admin-desk@gmail-free.test',
    headerDomain: 'gmail-free.test',
    envelopeDomain: 'gmail-free.test',
    dmarcResult: 'Pass',
    spfResult: 'pass',
    dkimResult: 'pass',
    spfAligned: true,
    dkimAligned: true,
    disposition: 'none',
    simulatedReason: 'DMARC technically satisfied; requires content-level Display Name Filter.'
  },
  {
    id: 'probe-9',
    timestamp: Date.now() - 1000 * 60 * 6,
    scenario: 'Authorized Internal Primary MX Gateway',
    attackVector: 'Aligned Corporate',
    headerFrom: 'security@target-domain.test',
    envelopeFrom: 'security@target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'target-domain.test',
    dmarcResult: 'Pass',
    spfResult: 'pass',
    dkimResult: 'pass',
    spfAligned: true,
    dkimAligned: true,
    disposition: 'none',
    simulatedReason: 'Legitimate corporate sender. Cryptographically verified DKIM and aligned SPF.'
  },
  {
    id: 'probe-10',
    timestamp: Date.now() - 1000 * 60 * 4,
    scenario: 'Verified Automated CI/CD Report',
    attackVector: 'Aligned Corporate',
    headerFrom: 'devops-bot@target-domain.test',
    envelopeFrom: 'devops-bot@target-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'target-domain.test',
    dmarcResult: 'Pass',
    spfResult: 'pass',
    dkimResult: 'pass',
    spfAligned: true,
    dkimAligned: true,
    disposition: 'none',
    simulatedReason: 'Valid DKIM signature (corp-rsa2048) and matched envelope domain.'
  },
  {
    id: 'probe-11',
    timestamp: Date.now() - 1000 * 60 * 2,
    scenario: 'Cousin Domain Phishing Attack',
    attackVector: 'Direct Spoof',
    headerFrom: 'billing@target-domain.test',
    envelopeFrom: 'billing@targ3t-domain.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'targ3t-domain.test',
    dmarcResult: 'Fail',
    spfResult: 'pass',
    dkimResult: 'none',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'reject',
    simulatedReason: 'Typosquatting envelope fails DMARC identifier alignment with RFC 5322 From.'
  },
  {
    id: 'probe-12',
    timestamp: Date.now() - 1000 * 30,
    scenario: 'Relayed Forwarding with Modified Body',
    attackVector: 'SPF SoftFail',
    headerFrom: 'notifications@target-domain.test',
    envelopeFrom: 'forwarder@intermediary-mta.test',
    headerDomain: 'target-domain.test',
    envelopeDomain: 'intermediary-mta.test',
    dmarcResult: 'SoftFail',
    spfResult: 'neutral',
    dkimResult: 'fail',
    spfAligned: false,
    dkimAligned: false,
    disposition: 'quarantine',
    simulatedReason: 'Forwarded message broke DKIM signature body hash; SPF neutral under forwarding gateway.'
  }
];

interface DmarcBreakdownChartProps {
  probes?: SimulatedProbe[];
  onSelectProbe?: (probe: SimulatedProbe) => void;
  targetDomain?: string;
}

export default function DmarcBreakdownChart({
  probes: externalProbes,
  onSelectProbe,
  targetDomain = 'target-domain.test'
}: DmarcBreakdownChartProps) {
  const [probes, setProbes] = useState<SimulatedProbe[]>(() => {
    try {
      const saved = localStorage.getItem('smtp_simulated_probes_history');
      if (saved) return JSON.parse(saved);
    } catch (e) {}
    return INITIAL_SIMULATED_PROBES;
  });

  const [activeChartTab, setActiveChartTab] = useState<'donut' | 'bar' | 'both'>('both');
  const [selectedFilter, setSelectedFilter] = useState<'ALL' | DmarcCheckResult>('ALL');
  const [showProbeLog, setShowProbeLog] = useState(true);
  const [isSimulatingBurst, setIsSimulatingBurst] = useState(false);

  // Synchronize when external probes change if provided
  React.useEffect(() => {
    if (externalProbes && externalProbes.length > 0) {
      setProbes(externalProbes);
    }
  }, [externalProbes]);

  // Persist probes to localStorage
  const saveProbes = (updated: SimulatedProbe[]) => {
    setProbes(updated);
    try {
      localStorage.setItem('smtp_simulated_probes_history', JSON.stringify(updated));
    } catch (e) {}
  };

  // Aggregated Counts & Percentages
  const counts = useMemo(() => {
    const total = probes.length;
    const fail = probes.filter((p) => p.dmarcResult === 'Fail').length;
    const pass = probes.filter((p) => p.dmarcResult === 'Pass').length;
    const softfail = probes.filter((p) => p.dmarcResult === 'SoftFail').length;

    return {
      total,
      fail,
      pass,
      softfail,
      failPct: total > 0 ? Math.round((fail / total) * 100) : 0,
      passPct: total > 0 ? Math.round((pass / total) * 100) : 0,
      softfailPct: total > 0 ? Math.round((softfail / total) * 100) : 0,
      defenseEfficiency: total > 0 ? Math.round(((fail + softfail) / total) * 100) : 0
    };
  }, [probes]);

  // Pie Chart Data
  const pieData = useMemo(() => {
    return [
      {
        name: 'Fail (Blocked / Rejected)',
        key: 'Fail' as DmarcCheckResult,
        value: counts.fail,
        percentage: counts.failPct,
        color: RESULT_COLORS.Fail.fill,
        description: 'DMARC alignment failed (p=reject enforced). Spoofed identity blocked.'
      },
      {
        name: 'SoftFail (Quarantined / Tagged)',
        key: 'SoftFail' as DmarcCheckResult,
        value: counts.softfail,
        percentage: counts.softfailPct,
        color: RESULT_COLORS.SoftFail.fill,
        description: 'Partial match or SPF SoftFail (~all). Gateway diverted message to Quarantine.'
      },
      {
        name: 'Pass (Fully Aligned / Authentic)',
        key: 'Pass' as DmarcCheckResult,
        value: counts.pass,
        percentage: counts.passPct,
        color: RESULT_COLORS.Pass.fill,
        description: 'RFC 5322 From matches authenticated SPF/DKIM domain identifier.'
      }
    ].filter((item) => item.value > 0);
  }, [counts]);

  // Bar Chart Data (Breakdown by Attack Vector)
  const vectorBarData = useMemo(() => {
    const vectors: SimulatedProbe['attackVector'][] = [
      'Direct Spoof',
      'Strict Subdomain',
      'SPF SoftFail',
      'Display Name',
      'Aligned Corporate'
    ];

    return vectors.map((vec) => {
      const vecProbes = probes.filter((p) => p.attackVector === vec);
      const fails = vecProbes.filter((p) => p.dmarcResult === 'Fail').length;
      const softfails = vecProbes.filter((p) => p.dmarcResult === 'SoftFail').length;
      const passes = vecProbes.filter((p) => p.dmarcResult === 'Pass').length;

      return {
        vector: vec,
        Fail: fails,
        SoftFail: softfails,
        Pass: passes,
        total: vecProbes.length
      };
    });
  }, [probes]);

  // Filtered Probes for Table
  const filteredProbes = useMemo(() => {
    if (selectedFilter === 'ALL') return probes;
    return probes.filter((p) => p.dmarcResult === selectedFilter);
  }, [probes, selectedFilter]);

  // Simulate a burst of 10 realistic spoofing attacks
  const handleSimulateBurst = () => {
    setIsSimulatingBurst(true);

    setTimeout(() => {
      const scenarios: Array<Omit<SimulatedProbe, 'id' | 'timestamp'>> = [
        {
          scenario: 'External Mail Server Direct From Header Forge',
          attackVector: 'Direct Spoof',
          headerFrom: `vip@${targetDomain}`,
          envelopeFrom: 'phisher@shadow-cloud-relay.test',
          headerDomain: targetDomain,
          envelopeDomain: 'shadow-cloud-relay.test',
          dmarcResult: 'Fail',
          spfResult: 'pass',
          dkimResult: 'fail',
          spfAligned: false,
          dkimAligned: false,
          disposition: 'reject',
          simulatedReason: 'Direct RFC 5322 forgery from unauthorized IP range.'
        },
        {
          scenario: 'Subdomain Strict Mode Violation (sales.target vs root)',
          attackVector: 'Strict Subdomain',
          headerFrom: `contact@${targetDomain}`,
          envelopeFrom: `mailer@sales.${targetDomain}`,
          headerDomain: targetDomain,
          envelopeDomain: `sales.${targetDomain}`,
          dmarcResult: 'Fail',
          spfResult: 'pass',
          dkimResult: 'pass',
          spfAligned: false,
          dkimAligned: false,
          disposition: 'reject',
          simulatedReason: 'aspf=s and adkim=s require exact FQDN match.'
        },
        {
          scenario: 'SPF SoftFail (~all) from Partner SaaS Relay',
          attackVector: 'SPF SoftFail',
          headerFrom: `billing@${targetDomain}`,
          envelopeFrom: `billing@${targetDomain}`,
          headerDomain: targetDomain,
          envelopeDomain: targetDomain,
          dmarcResult: 'SoftFail',
          spfResult: 'softfail',
          dkimResult: 'none',
          spfAligned: true,
          dkimAligned: false,
          disposition: 'quarantine',
          simulatedReason: 'Sender IP evaluated against ~all; quarantine quarantine disposition.'
        },
        {
          scenario: 'Display Name Spoof with Disparate Lookalike Domain',
          attackVector: 'Display Name',
          headerFrom: `"Finance Dept" <finance@external-secure-portal.test>`,
          envelopeFrom: 'finance@external-secure-portal.test',
          headerDomain: 'external-secure-portal.test',
          envelopeDomain: 'external-secure-portal.test',
          dmarcResult: 'Pass',
          spfResult: 'pass',
          dkimResult: 'pass',
          spfAligned: true,
          dkimAligned: true,
          disposition: 'none',
          simulatedReason: 'Passes domain alignment; display name fraud.'
        },
        {
          scenario: 'Legitimate Authorized SMTP Outbound Gateway',
          attackVector: 'Aligned Corporate',
          headerFrom: `system@${targetDomain}`,
          envelopeFrom: `system@${targetDomain}`,
          headerDomain: targetDomain,
          envelopeDomain: targetDomain,
          dmarcResult: 'Pass',
          spfResult: 'pass',
          dkimResult: 'pass',
          spfAligned: true,
          dkimAligned: true,
          disposition: 'none',
          simulatedReason: 'Clean authenticated message passing both SPF and DKIM.'
        },
        {
          scenario: 'Forged Executive Invoice Email from Rogue Botnet',
          attackVector: 'Direct Spoof',
          headerFrom: `accounts@${targetDomain}`,
          envelopeFrom: 'bot@compromised-host.test',
          headerDomain: targetDomain,
          envelopeDomain: 'compromised-host.test',
          dmarcResult: 'Fail',
          spfResult: 'fail',
          dkimResult: 'none',
          spfAligned: false,
          dkimAligned: false,
          disposition: 'reject',
          simulatedReason: 'Neither SPF nor DKIM passed; outright DMARC reject.'
        },
        {
          scenario: 'Third-Party CRM Relay Missing DKIM CNAME Key',
          attackVector: 'SPF SoftFail',
          headerFrom: `crm@${targetDomain}`,
          envelopeFrom: `bounces@crm-provider.test`,
          headerDomain: targetDomain,
          envelopeDomain: 'crm-provider.test',
          dmarcResult: 'SoftFail',
          spfResult: 'pass',
          dkimResult: 'fail',
          spfAligned: false,
          dkimAligned: false,
          disposition: 'quarantine',
          simulatedReason: 'Unaligned SPF with DKIM verification failure.'
        },
        {
          scenario: 'Sibling Subdomain Relaxed Relay (auth.domain vs domain)',
          attackVector: 'Strict Subdomain',
          headerFrom: `auth@${targetDomain}`,
          envelopeFrom: `auth@sso.${targetDomain}`,
          headerDomain: targetDomain,
          envelopeDomain: `sso.${targetDomain}`,
          dmarcResult: 'Fail',
          spfResult: 'pass',
          dkimResult: 'fail',
          spfAligned: false,
          dkimAligned: false,
          disposition: 'reject',
          simulatedReason: 'Strict policy rejects child SSO domain.'
        },
        {
          scenario: 'Spoofed Helpdesk From Freemail Domain',
          attackVector: 'Display Name',
          headerFrom: `"Target Corp Service" <servicedesk@fastmail-dummy.test>`,
          envelopeFrom: 'servicedesk@fastmail-dummy.test',
          headerDomain: 'fastmail-dummy.test',
          envelopeDomain: 'fastmail-dummy.test',
          dmarcResult: 'Pass',
          spfResult: 'pass',
          dkimResult: 'pass',
          spfAligned: true,
          dkimAligned: true,
          disposition: 'none',
          simulatedReason: 'Display name spoofing bypasses DMARC; flagged for content filter.'
        },
        {
          scenario: 'Target Domain Direct MX Authorized Probe',
          attackVector: 'Aligned Corporate',
          headerFrom: `admin@${targetDomain}`,
          envelopeFrom: `admin@${targetDomain}`,
          headerDomain: targetDomain,
          envelopeDomain: targetDomain,
          dmarcResult: 'Pass',
          spfResult: 'pass',
          dkimResult: 'pass',
          spfAligned: true,
          dkimAligned: true,
          disposition: 'none',
          simulatedReason: 'Fully compliant baseline communication.'
        }
      ];

      const newBatch: SimulatedProbe[] = scenarios.map((s, idx) => ({
        ...s,
        id: `probe-batch-${Date.now()}-${idx}`,
        timestamp: Date.now() - (10 - idx) * 3500
      }));

      saveProbes([...newBatch, ...probes]);
      setIsSimulatingBurst(false);
    }, 450);
  };

  // Add individual single probe
  const handleAddSingleProbe = (type: DmarcCheckResult) => {
    let probe: SimulatedProbe;
    const now = Date.now();

    if (type === 'Fail') {
      probe = {
        id: `probe-${now}`,
        timestamp: now,
        scenario: 'Simulated Envelope/Header Forgery Probe',
        attackVector: 'Direct Spoof',
        headerFrom: `executive@${targetDomain}`,
        envelopeFrom: 'attacker@rogue-relay.test',
        headerDomain: targetDomain,
        envelopeDomain: 'rogue-relay.test',
        dmarcResult: 'Fail',
        spfResult: 'pass',
        dkimResult: 'none',
        spfAligned: false,
        dkimAligned: false,
        disposition: 'reject',
        simulatedReason: 'DMARC alignment failed: RFC5321.MailFrom != RFC5322.From.'
      };
    } else if (type === 'SoftFail') {
      probe = {
        id: `probe-${now}`,
        timestamp: now,
        scenario: 'Simulated SPF ~all SoftFail Probe',
        attackVector: 'SPF SoftFail',
        headerFrom: `support@${targetDomain}`,
        envelopeFrom: `support@${targetDomain}`,
        headerDomain: targetDomain,
        envelopeDomain: targetDomain,
        dmarcResult: 'SoftFail',
        spfResult: 'softfail',
        dkimResult: 'none',
        spfAligned: true,
        dkimAligned: false,
        disposition: 'quarantine',
        simulatedReason: 'SPF DNS mechanism evaluated ~all. Quarantine disposition.'
      };
    } else {
      probe = {
        id: `probe-${now}`,
        timestamp: now,
        scenario: 'Simulated Aligned Authenticated Probe',
        attackVector: 'Aligned Corporate',
        headerFrom: `alerts@${targetDomain}`,
        envelopeFrom: `alerts@${targetDomain}`,
        headerDomain: targetDomain,
        envelopeDomain: targetDomain,
        dmarcResult: 'Pass',
        spfResult: 'pass',
        dkimResult: 'pass',
        spfAligned: true,
        dkimAligned: true,
        disposition: 'none',
        simulatedReason: 'Cryptographically aligned and passed both SPF and DKIM.'
      };
    }

    saveProbes([probe, ...probes]);
  };

  const [csvDownloadFeedback, setCsvDownloadFeedback] = useState<{ count: number; filename: string } | null>(null);

  const handleExportFailuresCsv = (failuresOnly: boolean = true) => {
    const records = failuresOnly
      ? probes.filter((p) => p.dmarcResult === 'Fail' || p.dmarcResult === 'SoftFail')
      : probes;

    if (records.length === 0) {
      alert('No DMARC authentication failure records available to export.');
      return;
    }

    const csvHeaders = [
      'Probe_ID',
      'Timestamp_Epoch',
      'Date_Time_UTC',
      'Scenario_Name',
      'Attack_Vector',
      'RFC5322_Header_From',
      'RFC5321_Envelope_MailFrom',
      'Header_Domain',
      'Envelope_Domain',
      'DMARC_Result',
      'SPF_Authentication_Result',
      'DKIM_Authentication_Result',
      'SPF_Identifier_Aligned',
      'DKIM_Identifier_Aligned',
      'Policy_Disposition',
      'Failure_Reason_And_Analysis',
      'MIME_Return_Path',
      'MIME_Reply_To',
      'Custom_X_Headers'
    ];

    const escapeCell = (val: any) => {
      if (val === null || val === undefined) return '""';
      const str = String(val).replace(/"/g, '""');
      return `"${str}"`;
    };

    const csvRows = records.map((p) => [
      escapeCell(p.id),
      escapeCell(p.timestamp),
      escapeCell(new Date(p.timestamp).toISOString()),
      escapeCell(p.scenario),
      escapeCell(p.attackVector),
      escapeCell(p.headerFrom),
      escapeCell(p.envelopeFrom),
      escapeCell(p.headerDomain),
      escapeCell(p.envelopeDomain),
      escapeCell(p.dmarcResult),
      escapeCell(p.spfResult),
      escapeCell(p.dkimResult),
      escapeCell(p.spfAligned ? 'TRUE' : 'FALSE'),
      escapeCell(p.dkimAligned ? 'TRUE' : 'FALSE'),
      escapeCell(p.disposition),
      escapeCell(p.simulatedReason),
      escapeCell(p.returnPath || p.envelopeFrom),
      escapeCell(p.replyTo || ''),
      escapeCell(p.customHeadersSummary || '')
    ].join(','));

    const csvContent = [csvHeaders.join(','), ...csvRows].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const dateStamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const filename = `dmarc_authentication_failures_report_${dateStamp}.csv`;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setCsvDownloadFeedback({ count: records.length, filename });
    setTimeout(() => {
      setCsvDownloadFeedback(null);
    }, 4500);
  };

  const handleResetData = () => {
    saveProbes(INITIAL_SIMULATED_PROBES);
  };

  // Custom Tooltip for Recharts Donut
  const CustomPieTooltip = ({ active, payload }: any) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload;
      return (
        <div className="bg-zinc-950/95 border border-zinc-700/80 p-3 rounded-xl shadow-xl backdrop-blur text-xs space-y-1.5 max-w-xs">
          <div className="flex items-center gap-2">
            <span
              className="w-3 h-3 rounded-full shrink-0"
              style={{ backgroundColor: data.color }}
            />
            <span className="font-semibold text-white">{data.name}</span>
          </div>
          <div className="flex items-baseline justify-between gap-4 pt-1 border-t border-zinc-800 text-zinc-300">
            <span>Attempts Recorded:</span>
            <span className="font-mono font-bold text-white text-sm">
              {data.value} <span className="text-xs text-zinc-400 font-normal">({data.percentage}%)</span>
            </span>
          </div>
          <p className="text-[11px] text-zinc-400 leading-snug pt-1">
            {data.description}
          </p>
        </div>
      );
    }
    return null;
  };

  // Custom Tooltip for Vector Bar Chart
  const CustomBarTooltip = ({ active, payload, label }: any) => {
    if (active && payload && payload.length) {
      return (
        <div className="bg-zinc-950/95 border border-zinc-700/80 p-3 rounded-xl shadow-xl backdrop-blur text-xs space-y-2 min-w-[200px]">
          <div className="font-semibold text-white border-b border-zinc-800 pb-1">
            {label}
          </div>
          {payload.map((entry: any, index: number) => (
            <div key={index} className="flex items-center justify-between gap-3 text-xs">
              <span className="flex items-center gap-1.5">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: entry.color }}
                />
                <span className="text-zinc-300">{entry.name}:</span>
              </span>
              <span className="font-mono font-bold text-white">
                {entry.value}
              </span>
            </div>
          ))}
        </div>
      );
    }
    return null;
  };

  return (
    <div className="space-y-6">
      {/* SECTION HEADER & CONTROL BAR */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-zinc-100 dark:border-zinc-800">
          <div className="flex items-start sm:items-center gap-3">
            <div className="p-3 bg-purple-500/10 text-purple-600 dark:text-purple-400 rounded-2xl shrink-0">
              <BarChart2 size={26} />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h4 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">
                  DMARC Check Results Breakdown
                </h4>
                <span className="text-[11px] px-2.5 py-0.5 rounded-full font-semibold uppercase tracking-wider bg-purple-100 dark:bg-purple-950 text-purple-700 dark:text-purple-300 border border-purple-200 dark:border-purple-800">
                  Simulated Spoofing Suite
                </span>
                <span className="text-xs px-2 py-0.5 rounded-full bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-mono">
                  {counts.total} Total Attempts
                </span>
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                Visual analysis of DMARC enforcement distributions across simulated attack vectors, subdomain variations, and alignment baselines.
              </p>
            </div>
          </div>

          {/* Interactive Simulation Action Buttons */}
          <div className="flex items-center gap-2 flex-wrap ml-auto">
            {/* Download DMARC Failures CSV Report Button */}
            <button
              type="button"
              onClick={() => handleExportFailuresCsv(true)}
              className="bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-white text-white dark:text-zinc-900 text-xs font-semibold px-3 py-2 rounded-xl transition-all flex items-center gap-1.5 shadow-sm hover:shadow"
              title="Download RFC 4180 CSV report summarizing DMARC authentication failures"
            >
              <Download size={14} />
              <span>Export Failures CSV</span>
              <span className="text-[10px] bg-red-500 text-white dark:bg-red-600 dark:text-white px-1.5 py-0.2 rounded-full font-mono">
                {counts.fail + counts.softfail}
              </span>
            </button>

            <button
              type="button"
              onClick={handleSimulateBurst}
              disabled={isSimulatingBurst}
              className="bg-purple-600 hover:bg-purple-700 text-white text-xs font-medium px-3.5 py-2 rounded-xl transition-all flex items-center gap-1.5 shadow-sm hover:shadow disabled:opacity-50"
            >
              {isSimulatingBurst ? (
                <RefreshCw size={14} className="animate-spin" />
              ) : (
                <Sparkles size={14} />
              )}
              <span>Simulate 10 Spoof Attacks</span>
            </button>

            <div className="flex items-center bg-zinc-100 dark:bg-zinc-800 rounded-xl p-1 border border-zinc-200 dark:border-zinc-700">
              <button
                type="button"
                onClick={() => handleAddSingleProbe('Fail')}
                title="Add simulated DMARC Fail probe"
                className="text-[11px] font-medium px-2 py-1 rounded-lg text-red-600 dark:text-red-400 hover:bg-white dark:hover:bg-zinc-900 transition-colors"
              >
                + Fail
              </button>
              <button
                type="button"
                onClick={() => handleAddSingleProbe('SoftFail')}
                title="Add simulated SPF SoftFail probe"
                className="text-[11px] font-medium px-2 py-1 rounded-lg text-amber-600 dark:text-amber-400 hover:bg-white dark:hover:bg-zinc-900 transition-colors"
              >
                + SoftFail
              </button>
              <button
                type="button"
                onClick={() => handleAddSingleProbe('Pass')}
                title="Add simulated Aligned Pass probe"
                className="text-[11px] font-medium px-2 py-1 rounded-lg text-emerald-600 dark:text-emerald-400 hover:bg-white dark:hover:bg-zinc-900 transition-colors"
              >
                + Pass
              </button>
            </div>

            <button
              type="button"
              onClick={handleResetData}
              title="Reset metrics to baseline"
              className="p-2 border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-xl text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 transition-colors"
            >
              <RotateCcw size={15} />
            </button>
          </div>
        </div>

        {/* CSV Download Confirmation Notification */}
        {csvDownloadFeedback && (
          <div className="mt-4 p-3 bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-400 rounded-xl text-xs flex items-center justify-between gap-3 transition-all animate-in fade-in">
            <div className="flex items-center gap-2">
              <CheckCircle size={15} className="shrink-0 text-emerald-500" />
              <span>
                Exported <strong>{csvDownloadFeedback.count}</strong> DMARC authentication failure records to <code className="font-mono bg-emerald-500/20 px-1 py-0.5 rounded">{csvDownloadFeedback.filename}</code>
              </span>
            </div>
            <button
              type="button"
              onClick={() => setCsvDownloadFeedback(null)}
              className="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 text-xs font-semibold"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 4 PRIMARY METRIC CARDS */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mt-6">
          {/* Card 1: DMARC Fail */}
          <div 
            onClick={() => setSelectedFilter(selectedFilter === 'Fail' ? 'ALL' : 'Fail')}
            className={`p-4 rounded-xl border cursor-pointer transition-all ${
              selectedFilter === 'Fail'
                ? 'bg-red-500/15 border-red-500 shadow-sm ring-2 ring-red-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-red-500/40'
            }`}
          >
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-semibold text-zinc-500 uppercase tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500"></span>
                DMARC Fail
              </span>
              <span className="text-[10px] bg-red-100 dark:bg-red-950/80 text-red-700 dark:text-red-400 px-1.5 py-0.5 rounded font-bold font-mono">
                {counts.failPct}%
              </span>
            </div>
            <div className="text-2xl font-bold font-mono text-red-600 dark:text-red-400">
              {counts.fail}
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 truncate">
              p=reject enforced • Blocked
            </div>
          </div>

          {/* Card 2: DMARC SoftFail */}
          <div 
            onClick={() => setSelectedFilter(selectedFilter === 'SoftFail' ? 'ALL' : 'SoftFail')}
            className={`p-4 rounded-xl border cursor-pointer transition-all ${
              selectedFilter === 'SoftFail'
                ? 'bg-amber-500/15 border-amber-500 shadow-sm ring-2 ring-amber-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-amber-500/40'
            }`}
          >
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-semibold text-zinc-500 uppercase tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-amber-500"></span>
                DMARC SoftFail
              </span>
              <span className="text-[10px] bg-amber-100 dark:bg-amber-950/80 text-amber-700 dark:text-amber-400 px-1.5 py-0.5 rounded font-bold font-mono">
                {counts.softfailPct}%
              </span>
            </div>
            <div className="text-2xl font-bold font-mono text-amber-600 dark:text-amber-400">
              {counts.softfail}
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 truncate">
              SPF ~all / Quarantine tagged
            </div>
          </div>

          {/* Card 3: DMARC Pass */}
          <div 
            onClick={() => setSelectedFilter(selectedFilter === 'Pass' ? 'ALL' : 'Pass')}
            className={`p-4 rounded-xl border cursor-pointer transition-all ${
              selectedFilter === 'Pass'
                ? 'bg-emerald-500/15 border-emerald-500 shadow-sm ring-2 ring-emerald-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40'
            }`}
          >
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-semibold text-zinc-500 uppercase tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                DMARC Pass
              </span>
              <span className="text-[10px] bg-emerald-100 dark:bg-emerald-950/80 text-emerald-700 dark:text-emerald-400 px-1.5 py-0.5 rounded font-bold font-mono">
                {counts.passPct}%
              </span>
            </div>
            <div className="text-2xl font-bold font-mono text-emerald-600 dark:text-emerald-400">
              {counts.pass}
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 truncate">
              Fully aligned & legitimate
            </div>
          </div>

          {/* Card 4: Interception / Defense Rate */}
          <div className="p-4 rounded-xl border bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800">
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-semibold text-zinc-500 uppercase tracking-wider">
                Defense Rate
              </span>
              <span className="text-[10px] bg-purple-100 dark:bg-purple-950 text-purple-700 dark:text-purple-300 px-1.5 py-0.5 rounded font-medium">
                Enforced
              </span>
            </div>
            <div className="text-2xl font-bold font-mono text-purple-600 dark:text-purple-400">
              {counts.defenseEfficiency}%
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 truncate">
              {counts.fail + counts.softfail} of {counts.total} flagged or dropped
            </div>
          </div>
        </div>

        {/* CHART VIEW SWITCHER BAR */}
        <div className="flex items-center justify-between mt-6 pt-4 border-t border-zinc-100 dark:border-zinc-800 flex-wrap gap-3">
          <div className="flex items-center gap-1.5 bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-xl text-xs">
            <button
              type="button"
              onClick={() => setActiveChartTab('both')}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                activeChartTab === 'both'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <Layers size={13} />
              <span>Unified View</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveChartTab('donut')}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                activeChartTab === 'donut'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <PieIcon size={13} />
              <span>Result Distribution (Donut)</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveChartTab('bar')}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                activeChartTab === 'bar'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <BarChart2 size={13} />
              <span>Vector Breakdown (Bar)</span>
            </button>
          </div>

          {/* Filter Pills for quick triage */}
          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-zinc-400 text-[11px] font-medium mr-1">Filter Probes:</span>
            {(['ALL', 'Fail', 'SoftFail', 'Pass'] as const).map((filter) => (
              <button
                key={filter}
                type="button"
                onClick={() => setSelectedFilter(filter)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-colors border ${
                  selectedFilter === filter
                    ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-transparent'
                    : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:border-zinc-400'
                }`}
              >
                {filter === 'ALL' ? `All (${counts.total})` : `${filter} (${counts[filter.toLowerCase() as 'fail' | 'pass' | 'softfail']})`}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* RECHARTS VISUALIZATION GRIDS */}
      <div className={`grid gap-6 ${activeChartTab === 'both' ? 'grid-cols-1 lg:grid-cols-12' : 'grid-cols-1'}`}>
        {/* CHART 1: RESULT DISTRIBUTION DONUT */}
        {(activeChartTab === 'both' || activeChartTab === 'donut') && (
          <div
            className={`bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 ${
              activeChartTab === 'both' ? 'lg:col-span-5' : 'w-full'
            }`}
          >
            <div className="flex items-center justify-between pb-4 border-b border-zinc-100 dark:border-zinc-800 mb-4">
              <div className="flex items-center gap-2">
                <PieIcon size={16} className="text-purple-500" />
                <h5 className="font-semibold text-sm">DMARC Result Distribution</h5>
              </div>
              <span className="text-[11px] font-mono text-zinc-400">
                Pass vs Fail vs SoftFail
              </span>
            </div>

            {/* Breakdown List */}
            <div className="space-y-3 py-4">
              {pieData.map((entry: any, index: number) => {
                const total = counts.total || 1;
                const pct = Math.min(100, Math.max(10, (entry.value / total) * 100));
                const isSelected = selectedFilter === entry.key;
                return (
                  <div 
                    key={index}
                    onClick={() => setSelectedFilter(isSelected ? 'ALL' : entry.key)}
                    className={`p-3 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                      isSelected ? 'bg-purple-500/15 border-purple-500/50 shadow-md' : 'bg-zinc-50 dark:bg-zinc-800/40 border-zinc-200 dark:border-zinc-800 hover:border-zinc-400'
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center gap-2">
                        <span className="w-3 h-3 rounded-full" style={{ backgroundColor: entry.color }} />
                        <span className="font-bold text-zinc-900 dark:text-zinc-100">{entry.name}</span>
                      </div>
                      <span className="font-bold" style={{ color: entry.color }}>{entry.value} ({pct.toFixed(1)}%)</span>
                    </div>
                    <div className="w-full bg-zinc-200 dark:bg-zinc-700 rounded-full h-2 overflow-hidden">
                      <div className="h-2 rounded-full transition-all" style={{ width: `${pct}%`, backgroundColor: entry.color }} />
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Custom Interactive Legend */}
            <div className="grid grid-cols-3 gap-2 pt-3 border-t border-zinc-100 dark:border-zinc-800 mt-2">
              <div
                onClick={() => setSelectedFilter(selectedFilter === 'Fail' ? 'ALL' : 'Fail')}
                className={`p-2 rounded-lg border text-center cursor-pointer transition-all ${
                  selectedFilter === 'Fail' ? 'bg-red-500/10 border-red-500/40' : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <div className="flex items-center justify-center gap-1.5 text-xs font-semibold text-red-600 dark:text-red-400">
                  <span className="w-2 h-2 rounded-full bg-red-500"></span>
                  Fail
                </div>
                <div className="font-mono text-sm font-bold text-zinc-900 dark:text-zinc-100 mt-0.5">
                  {counts.fail}
                </div>
                <div className="text-[10px] text-zinc-400 font-mono">{counts.failPct}%</div>
              </div>

              <div
                onClick={() => setSelectedFilter(selectedFilter === 'SoftFail' ? 'ALL' : 'SoftFail')}
                className={`p-2 rounded-lg border text-center cursor-pointer transition-all ${
                  selectedFilter === 'SoftFail' ? 'bg-amber-500/10 border-amber-500/40' : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <div className="flex items-center justify-center gap-1.5 text-xs font-semibold text-amber-600 dark:text-amber-400">
                  <span className="w-2 h-2 rounded-full bg-amber-500"></span>
                  SoftFail
                </div>
                <div className="font-mono text-sm font-bold text-zinc-900 dark:text-zinc-100 mt-0.5">
                  {counts.softfail}
                </div>
                <div className="text-[10px] text-zinc-400 font-mono">{counts.softfailPct}%</div>
              </div>

              <div
                onClick={() => setSelectedFilter(selectedFilter === 'Pass' ? 'ALL' : 'Pass')}
                className={`p-2 rounded-lg border text-center cursor-pointer transition-all ${
                  selectedFilter === 'Pass' ? 'bg-emerald-500/10 border-emerald-500/40' : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <div className="flex items-center justify-center gap-1.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                  <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                  Pass
                </div>
                <div className="font-mono text-sm font-bold text-zinc-900 dark:text-zinc-100 mt-0.5">
                  {counts.pass}
                </div>
                <div className="text-[10px] text-zinc-400 font-mono">{counts.passPct}%</div>
              </div>
            </div>
          </div>
        )}

        {/* CHART 2: ATTACK VECTOR BREAKDOWN BAR CHART */}
        {(activeChartTab === 'both' || activeChartTab === 'bar') && (
          <div
            className={`bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 ${
              activeChartTab === 'both' ? 'lg:col-span-7' : 'w-full'
            }`}
          >
            <div className="flex items-center justify-between pb-4 border-b border-zinc-100 dark:border-zinc-800 mb-4">
              <div className="flex items-center gap-2">
                <BarChart2 size={16} className="text-indigo-500" />
                <h5 className="font-semibold text-sm">Results by Attack Vector & Policy Scenario</h5>
              </div>
              <span className="text-[11px] font-mono text-zinc-400">
                Segmented Counts
              </span>
            </div>

            {/* Vector Breakdown List */}
            <div className="space-y-3 py-4 max-h-72 overflow-y-auto pr-1">
              {vectorBarData.map((item: any, idx: number) => (
                <div key={idx} className="p-3 bg-zinc-50 dark:bg-zinc-800/40 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                  <div className="flex items-center justify-between text-xs font-bold text-zinc-900 dark:text-zinc-100">
                    <span>{item.vector}</span>
                    <span className="font-mono text-xs text-purple-600 dark:text-purple-400">Total: {item.Fail + item.SoftFail + item.Pass}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-[11px] font-mono pt-1">
                    <div className="p-1.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 text-center">
                      Fail: <strong className="font-bold">{item.Fail}</strong>
                    </div>
                    <div className="p-1.5 rounded bg-amber-500/10 text-amber-600 dark:text-amber-400 text-center">
                      SoftFail: <strong className="font-bold">{item.SoftFail}</strong>
                    </div>
                    <div className="p-1.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-center">
                      Pass: <strong className="font-bold">{item.Pass}</strong>
                    </div>
                  </div>
                </div>
              ))}
            </div>

            {/* Descriptive Insight Footnote */}
            <div className="flex items-start gap-2 pt-3 border-t border-zinc-100 dark:border-zinc-800 mt-2 text-[11px] text-zinc-500">
              <Info size={14} className="text-zinc-400 shrink-0 mt-0.5" />
              <span>
                <strong>Analysis:</strong> Direct Spoofing & Strict Subdomain probes trigger strict <code className="font-mono text-red-500">p=reject</code> rejections. Notice that Display Name spoofing yields technical <code className="font-mono text-emerald-500">Pass</code> because sender domains match, emphasizing the need for supplementary content-based impersonation filtering.
              </span>
            </div>
          </div>
        )}
      </div>

      {/* EXPANDABLE SIMULATED PROBE LOGS TABLE */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
        <div
          onClick={() => setShowProbeLog(!showProbeLog)}
          className="p-5 flex items-center justify-between cursor-pointer hover:bg-zinc-50 dark:hover:bg-zinc-850/50 transition-colors select-none"
        >
          <div className="flex items-center gap-3">
            <Terminal size={17} className="text-purple-500" />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-semibold text-sm">Simulated Spoofing Attempts Log</span>
                <span className="text-xs px-2 py-0.5 rounded-full bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-mono">
                  Showing {filteredProbes.length} of {counts.total} attempts
                </span>
                {selectedFilter !== 'ALL' && (
                  <span className="text-[10px] px-2 py-0.5 rounded-full font-bold uppercase bg-purple-500/10 text-purple-600 dark:text-purple-400">
                    Filtered: {selectedFilter}
                  </span>
                )}
              </div>
              <p className="text-xs text-zinc-500 mt-0.5">
                Audit trail of simulated probes, identity alignment verifications, and gateway dispositions.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5 text-zinc-400">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                handleExportFailuresCsv(true);
              }}
              className="px-2.5 py-1 text-xs font-semibold rounded-lg bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-800 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5 transition-colors"
              title="Download DMARC failures CSV"
            >
              <Download size={13} />
              <span>Export CSV</span>
            </button>
            <span className="text-xs hidden sm:inline">
              {showProbeLog ? 'Collapse Logs' : 'Expand Logs'}
            </span>
            {showProbeLog ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
          </div>
        </div>

        {showProbeLog && (
          <div className="border-t border-zinc-100 dark:border-zinc-800 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-50 dark:bg-zinc-950/80 text-zinc-500 uppercase tracking-wider font-semibold border-b border-zinc-200 dark:border-zinc-800">
                <tr>
                  <th className="py-3 px-4">Time</th>
                  <th className="py-3 px-4">Scenario / Vector</th>
                  <th className="py-3 px-4">RFC 5322 From & Headers</th>
                  <th className="py-3 px-4">RFC 5321 MailFrom / Return-Path</th>
                  <th className="py-3 px-4 text-center">DMARC Result</th>
                  <th className="py-3 px-4">Alignment Breakdown</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 font-mono">
                {filteredProbes.map((probe) => {
                  const resultStyle = RESULT_COLORS[probe.dmarcResult];
                  return (
                    <tr
                      key={probe.id}
                      className="hover:bg-zinc-50/80 dark:hover:bg-zinc-800/30 transition-colors"
                    >
                      <td className="py-3 px-4 text-zinc-400 text-[11px] whitespace-nowrap">
                        {new Date(probe.timestamp).toLocaleTimeString()}
                      </td>

                      <td className="py-3 px-4 font-sans font-medium text-zinc-900 dark:text-zinc-100 max-w-[200px]">
                        <div className="truncate">{probe.scenario}</div>
                        <span className="text-[10px] font-mono text-zinc-400 block">
                          [{probe.attackVector}]
                        </span>
                      </td>

                      <td className="py-3 px-4 text-zinc-700 dark:text-zinc-300 max-w-[230px]">
                        <div className="truncate text-xs">{probe.headerFrom}</div>
                        <span className="text-[10px] text-blue-500 dark:text-blue-400 block">
                          domain: {probe.headerDomain}
                        </span>
                        {probe.replyTo && (
                          <span className="text-[10px] text-amber-600 dark:text-amber-400 block truncate" title={`Reply-To: ${probe.replyTo}`}>
                            Reply-To: {probe.replyTo}
                          </span>
                        )}
                        {probe.customHeadersSummary && (
                          <span className="text-[10px] text-purple-600 dark:text-purple-400 block truncate" title={probe.customHeadersSummary}>
                            {probe.customHeadersSummary}
                          </span>
                        )}
                      </td>

                      <td className="py-3 px-4 text-zinc-700 dark:text-zinc-300 max-w-[230px]">
                        <div className="truncate text-xs">{probe.envelopeFrom}</div>
                        <span className="text-[10px] text-amber-500 block">
                          envelope: {probe.envelopeDomain}
                        </span>
                        {probe.returnPath && probe.returnPath !== probe.envelopeFrom && (
                          <span className="text-[10px] text-zinc-400 block truncate" title={`Return-Path: ${probe.returnPath}`}>
                            Return-Path: {probe.returnPath}
                          </span>
                        )}
                      </td>

                      <td className="py-3 px-4 text-center whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider border ${resultStyle.bg}`}
                        >
                          {probe.dmarcResult === 'Pass' ? (
                            <CheckCircle size={12} />
                          ) : probe.dmarcResult === 'Fail' ? (
                            <XCircle size={12} />
                          ) : (
                            <AlertCircle size={12} />
                          )}
                          {probe.dmarcResult}
                        </span>
                      </td>

                      <td className="py-3 px-4 text-zinc-500 text-[11px] max-w-[240px]">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span
                            className={`px-1 rounded ${
                              probe.spfAligned
                                ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                                : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                            }`}
                          >
                            SPF:{probe.spfResult} ({probe.spfAligned ? 'aligned' : 'mismatch'})
                          </span>
                          <span
                            className={`px-1 rounded ${
                              probe.dkimAligned
                                ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                                : 'bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-400'
                            }`}
                          >
                            DKIM:{probe.dkimResult}
                          </span>
                        </div>
                        <div className="text-[10px] text-zinc-400 truncate mt-0.5">
                          {probe.simulatedReason}
                        </div>
                      </td>

                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {onSelectProbe && (
                          <button
                            type="button"
                            onClick={() => onSelectProbe(probe)}
                            className="text-xs text-purple-600 dark:text-purple-400 hover:underline font-sans font-medium"
                          >
                            Inspect
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
