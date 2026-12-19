import React, { useEffect, useState } from 'react';
import {
  Zap,
  ShieldAlert,
  ShieldBan,
  FolderPlus,
  Globe,
  Bell,
  Plus,
  Trash2,
  CheckCircle2,
  XCircle,
  Play,
  FlaskConical,
  ArrowDown,
  GitBranch,
  Sparkles,
  Loader2,
  Link2,
  Radio,
  Radar,
  Crosshair,
  Sliders,
  Lock,
  Rocket,
  Save,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useToast } from './Toast';

export type SoarSeverity = 'Low' | 'Medium' | 'High' | 'Critical';
export type SoarTriggerType = 'any' | 'alert' | 'correlation' | 'ioc_match';
export type SoarActionType = 'add_to_edl' | 'create_case' | 'enrich_ioc' | 'notify_webhooks';
export type SoarConditionLogic = 'ALL' | 'ANY';
export type SoarConditionField =
  | 'title'
  | 'summary'
  | 'mitreTactic'
  | 'targetHost'
  | 'targetIp'
  | 'geoCountry';
export type SoarConditionOperator =
  | 'contains'
  | 'not_contains'
  | 'equals'
  | 'not_equals'
  | 'starts_with'
  | 'in_cidr'
  | 'matches_regex';

export interface SoarConditionRule {
  id: string;
  field: SoarConditionField;
  operator: SoarConditionOperator;
  value: string;
}

export interface SoarActionConfig {
  caseTitleTemplate?: string;
  caseAssignee?: string;
  caseSeverity?: 'match_event' | SoarSeverity;
  caseTags?: string[];
  enrichVerdict?: 'Malicious' | 'Suspicious';
  enrichConfidence?: number;
  enrichTags?: string[];
  enrichPerformRdns?: boolean;
  edlTtlHours?: number;
}

export interface SoarPlaybook {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  triggerType: SoarTriggerType;
  minSeverity: SoarSeverity;
  keywordFilter: string;
  publicIpOnly: boolean;
  requireApproval: boolean;
  conditionLogic: SoarConditionLogic;
  conditions: SoarConditionRule[];
  actionConfig: SoarActionConfig;
  actions: SoarActionType[];
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
}

interface DryRunResult {
  matched: boolean;
  geo: { country: string; city: string; lat: number | null; lon: number | null } | null;
  checks: Array<{ label: string; passed: boolean; actual: string }>;
  previewCaseTitle: string;
  previewActions: SoarActionType[];
}

interface SoarPlaybookBuilderProps {
  editingPlaybook: SoarPlaybook | null;
  onSaved: (playbooks: SoarPlaybook[], savedPlaybook?: SoarPlaybook) => void;
  onCancel: () => void;
  onLiveSimulated?: () => void;
}

const FIELD_OPTIONS: Array<{ value: SoarConditionField; label: string; placeholder: string }> = [
  { value: 'title', label: 'Alert Title', placeholder: 'e.g., brute-force, vpn, ransomware' },
  { value: 'summary', label: 'Alert Summary / Message', placeholder: 'e.g., failed logins, payload' },
  { value: 'mitreTactic', label: 'MITRE ATT&CK Tactic', placeholder: 'e.g., Credential Access, T1110' },
  { value: 'targetHost', label: 'Target Host / Sensor', placeholder: 'e.g., edge-fw-01, dc-, vpn-gw' },
  { value: 'targetIp', label: 'Attacker IP Address', placeholder: 'e.g., 185.220.0.0/16 or 45.155.' },
  { value: 'geoCountry', label: 'GeoIP Country (ISO-2)', placeholder: 'e.g., RU, CN, DE, US' },
];

const OPERATOR_OPTIONS: Array<{ value: SoarConditionOperator; label: string }> = [
  { value: 'contains', label: 'contains' },
  { value: 'not_contains', label: 'does not contain' },
  { value: 'equals', label: 'equals' },
  { value: 'not_equals', label: 'does not equal' },
  { value: 'starts_with', label: 'starts with' },
  { value: 'in_cidr', label: 'in CIDR subnet' },
  { value: 'matches_regex', label: 'matches regex' },
];

const TRIGGER_CARDS: Array<{
  value: SoarTriggerType;
  label: string;
  desc: string;
  icon: React.ComponentType<{ size?: number; className?: string }>;
}> = [
  { value: 'any', label: 'Any Detection', desc: 'All SIEM alerts, correlations & IOC hits', icon: Radar },
  { value: 'alert', label: 'SIEM Rule Alert', desc: 'Threshold & pattern syslog detections', icon: ShieldAlert },
  { value: 'correlation', label: 'Multi-Stage Correlation', desc: 'Cross-event attack chains', icon: GitBranch },
  { value: 'ioc_match', label: 'IOC Threat Match', desc: 'Known malicious IP/domain sightings', icon: Crosshair },
];

const SEVERITIES: SoarSeverity[] = ['Low', 'Medium', 'High', 'Critical'];

const SAMPLE_EVENT_PRESETS = [
  {
    label: 'SSH Brute-Force (DE)',
    event: {
      triggerType: 'alert' as const,
      severity: 'Critical' as SoarSeverity,
      title: 'SSH Brute-Force Surge Targeting Perimeter Gateway',
      summary: '48 failed SSH logins detected from external Tor exit node 185.220.101.44 against edge-fw-01.',
      targetIp: '185.220.101.44',
      targetHost: 'edge-fw-01',
      mitreTactic: 'Credential Access (T1110)',
    },
  },
  {
    label: 'VPN Credential Stuffing (US)',
    event: {
      triggerType: 'correlation' as const,
      severity: 'High' as SoarSeverity,
      title: 'Multi-Stage VPN Login Failure Followed by Port Sweep',
      summary: 'Correlated SSL VPN credential spray followed by rapid port discovery on vpn-gw-02.',
      targetIp: '8.8.8.8',
      targetHost: 'vpn-gw-02',
      mitreTactic: 'Initial Access (T1133)',
    },
  },
  {
    label: 'Internal Lateral Probe (LAN)',
    event: {
      triggerType: 'alert' as const,
      severity: 'High' as SoarSeverity,
      title: 'Internal SMB Port Scan Detected',
      summary: 'Lateral movement scan from RFC1918 host 10.0.42.19 against dc-01.',
      targetIp: '10.0.42.19',
      targetHost: 'dc-01',
      mitreTactic: 'Lateral Movement (T1021)',
    },
  },
];

function makeRuleId(): string {
  return `cond-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
}

function parseTagString(raw: string): string[] {
  return raw
    .split(/[,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 12);
}

export default function SoarPlaybookBuilder({
  editingPlaybook,
  onSaved,
  onCancel,
  onLiveSimulated,
}: SoarPlaybookBuilderProps) {
  const { authFetch } = useSocAuth();
  const { showToast } = useToast();

  // Playbook identity
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');

  // Node 1: WHEN
  const [triggerType, setTriggerType] = useState<SoarTriggerType>('any');
  const [minSeverity, setMinSeverity] = useState<SoarSeverity>('High');
  const [publicIpOnly, setPublicIpOnly] = useState(true);

  // Node 2: IF
  const [conditionLogic, setConditionLogic] = useState<SoarConditionLogic>('ALL');
  const [conditions, setConditions] = useState<SoarConditionRule[]>([
    { id: makeRuleId(), field: 'title', operator: 'contains', value: 'brute' },
  ]);
  const [keywordFilter, setKeywordFilter] = useState('');

  // Node 3: THEN
  const [actions, setActions] = useState<SoarActionType[]>(['enrich_ioc', 'create_case']);
  const [caseTitleTemplate, setCaseTitleTemplate] = useState('[SOAR] {title} — {ip} ({country})');
  const [caseAssignee, setCaseAssignee] = useState('Tier-2 IR');
  const [caseSeverity, setCaseSeverity] = useState<'match_event' | SoarSeverity>('match_event');
  const [caseTagsRaw, setCaseTagsRaw] = useState('soar-auto, enriched');
  const [enrichVerdict, setEnrichVerdict] = useState<'Malicious' | 'Suspicious'>('Malicious');
  const [enrichConfidence, setEnrichConfidence] = useState(90);
  const [enrichTagsRaw, setEnrichTagsRaw] = useState('soar-enriched, auto-triage');
  const [enrichPerformRdns, setEnrichPerformRdns] = useState(true);
  const [edlTtlHours, setEdlTtlHours] = useState(72);

  // Node 4: RUN
  const [requireApproval, setRequireApproval] = useState(false);

  // UI & Tester state
  const [saving, setSaving] = useState(false);
  const [showTester, setShowTester] = useState(true);
  const [testingDryRun, setTestingDryRun] = useState(false);
  const [firingLive, setFiringLive] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<DryRunResult | null>(null);

  const [sampleEvent, setSampleEvent] = useState(SAMPLE_EVENT_PRESETS[0].event);

  useEffect(() => {
    if (!editingPlaybook) return;
    setName(editingPlaybook.name);
    setDescription(editingPlaybook.description || '');
    setTriggerType(editingPlaybook.triggerType || 'any');
    setMinSeverity(editingPlaybook.minSeverity || 'High');
    setPublicIpOnly(Boolean(editingPlaybook.publicIpOnly));
    setConditionLogic(editingPlaybook.conditionLogic === 'ANY' ? 'ANY' : 'ALL');
    setConditions(
      Array.isArray(editingPlaybook.conditions) && editingPlaybook.conditions.length > 0
        ? editingPlaybook.conditions.map((c) => ({ ...c, id: c.id || makeRuleId() }))
        : []
    );
    setKeywordFilter(editingPlaybook.keywordFilter || '');
    setActions(Array.isArray(editingPlaybook.actions) ? editingPlaybook.actions : ['enrich_ioc', 'create_case']);
    setRequireApproval(Boolean(editingPlaybook.requireApproval));

    const cfg = editingPlaybook.actionConfig || {};
    setCaseTitleTemplate(cfg.caseTitleTemplate || '[SOAR] {title} — {ip} ({country})');
    setCaseAssignee(cfg.caseAssignee || 'Unassigned');
    setCaseSeverity(cfg.caseSeverity || 'match_event');
    setCaseTagsRaw((cfg.caseTags || []).join(', '));
    setEnrichVerdict(cfg.enrichVerdict || 'Malicious');
    setEnrichConfidence(typeof cfg.enrichConfidence === 'number' ? cfg.enrichConfidence : 90);
    setEnrichTagsRaw((cfg.enrichTags || []).join(', '));
    setEnrichPerformRdns(cfg.enrichPerformRdns !== false);
    setEdlTtlHours(typeof cfg.edlTtlHours === 'number' ? cfg.edlTtlHours : 72);
    setDryRunResult(null);
  }, [editingPlaybook]);

  const applyTemplate = (templateId: 'auto_case_enrich' | 'ssh_vpn_triage' | 'multistage_contain') => {
    setDryRunResult(null);
    if (templateId === 'auto_case_enrich') {
      setName('Auto-Enrich IP & Open Incident Case');
      setDescription('Automatically enriches external attacker IPs (GeoIP + rDNS + IOC DB) and opens a triaged SOC case.');
      setTriggerType('any');
      setMinSeverity('High');
      setPublicIpOnly(true);
      setConditionLogic('ALL');
      setConditions([]);
      setKeywordFilter('');
      setActions(['enrich_ioc', 'create_case']);
      setCaseTitleTemplate('[SOAR] {title} — {ip} ({country})');
      setCaseAssignee('Tier-1 SOC');
      setCaseSeverity('match_event');
      setCaseTagsRaw('soar-auto, ip-enriched');
      setEnrichVerdict('Malicious');
      setEnrichConfidence(90);
      setEnrichTagsRaw('soar-enriched, automated');
      setEnrichPerformRdns(true);
      setRequireApproval(false);
    } else if (templateId === 'ssh_vpn_triage') {
      setName('SSH / VPN Brute-Force Auto-Triage');
      setDescription('Matches credential brute-force or VPN spray alerts, enriches attacker IP, and assigns case to Tier-2 IR.');
      setTriggerType('alert');
      setMinSeverity('High');
      setPublicIpOnly(true);
      setConditionLogic('ANY');
      setConditions([
        { id: makeRuleId(), field: 'title', operator: 'contains', value: 'brute' },
        { id: makeRuleId(), field: 'mitreTactic', operator: 'contains', value: 'Credential' },
        { id: makeRuleId(), field: 'title', operator: 'contains', value: 'vpn' },
      ]);
      setKeywordFilter('');
      setActions(['enrich_ioc', 'create_case']);
      setCaseTitleTemplate('[IR] Credential Attack: {title} ({ip} / {country})');
      setCaseAssignee('Tier-2 IR');
      setCaseSeverity('High');
      setCaseTagsRaw('credential-access, brute-force, auto-triage');
      setEnrichVerdict('Malicious');
      setEnrichConfidence(92);
      setEnrichTagsRaw('brute-force, perimeter-threat');
      setEnrichPerformRdns(true);
      setRequireApproval(false);
    } else {
      setName('Perimeter Multi-Stage Containment');
      setDescription('Correlated edge attacks enrich IP, open Critical case, and queue Firewall EDL block for analyst sign-off.');
      setTriggerType('correlation');
      setMinSeverity('High');
      setPublicIpOnly(true);
      setConditionLogic('ALL');
      setConditions([
        { id: makeRuleId(), field: 'targetHost', operator: 'starts_with', value: 'edge-' },
      ]);
      setKeywordFilter('');
      setActions(['enrich_ioc', 'create_case', 'add_to_edl', 'notify_webhooks']);
      setCaseTitleTemplate('[CRITICAL-IR] Correlated Attack on {host} from {ip}');
      setCaseAssignee('Incident Commander');
      setCaseSeverity('Critical');
      setCaseTagsRaw('correlation, containment, edl-candidate');
      setEnrichVerdict('Malicious');
      setEnrichConfidence(95);
      setEnrichTagsRaw('correlated-attacker, perimeter-block');
      setEnrichPerformRdns(true);
      setEdlTtlHours(72);
      setRequireApproval(true);
    }
  };

  const addCondition = (presetField?: SoarConditionField, presetOp?: SoarConditionOperator) => {
    setConditions((prev) => [
      ...prev,
      {
        id: makeRuleId(),
        field: presetField || 'title',
        operator: presetOp || 'contains',
        value: '',
      },
    ]);
  };

  const updateCondition = (id: string, patch: Partial<SoarConditionRule>) => {
    setConditions((prev) => prev.map((c) => (c.id === id ? { ...c, ...patch } : c)));
  };

  const removeCondition = (id: string) => {
    setConditions((prev) => prev.filter((c) => c.id !== id));
  };

  const toggleAction = (act: SoarActionType) => {
    setActions((prev) => (prev.includes(act) ? prev.filter((a) => a !== act) : [...prev, act]));
  };

  const buildPlaybookPayload = () => {
    const cleanConditions = conditions
      .map((c) => ({ ...c, value: c.value.trim() }))
      .filter((c) => c.value.length > 0);

    const actionConfig: SoarActionConfig = {
      caseTitleTemplate: caseTitleTemplate.trim() || '[SOAR] {title}',
      caseAssignee: caseAssignee.trim() || 'Unassigned',
      caseSeverity,
      caseTags: parseTagString(caseTagsRaw),
      enrichVerdict,
      enrichConfidence: Math.max(10, Math.min(100, Number(enrichConfidence) || 90)),
      enrichTags: parseTagString(enrichTagsRaw),
      enrichPerformRdns,
      edlTtlHours: Math.max(1, Math.min(8760, Number(edlTtlHours) || 72)),
    };

    return {
      name: name.trim(),
      description: description.trim(),
      triggerType,
      minSeverity,
      keywordFilter: keywordFilter.trim(),
      publicIpOnly,
      requireApproval,
      conditionLogic,
      conditions: cleanConditions,
      actionConfig,
      actions,
      enabled: editingPlaybook ? editingPlaybook.enabled : true,
    };
  };

  const handleDryRunTest = async () => {
    setTestingDryRun(true);
    try {
      const resp = await authFetch('/api/soar/playbooks/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          playbook: buildPlaybookPayload(),
          sampleEvent,
        }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Dry-run evaluation failed.');
      setDryRunResult(d as DryRunResult);
    } catch (err: any) {
      showToast(err?.message || 'Unable to run criteria dry-run test.', 'error');
    } finally {
      setTestingDryRun(false);
    }
  };

  const handleFireLiveSample = async () => {
    setFiringLive(true);
    try {
      const resp = await authFetch('/api/soar/queue/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sampleEvent),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Live event simulation failed.');
      showToast(
        d.triggeredCount > 0
          ? `Live test event matched ${d.triggeredCount} active playbook(s) — check Approval Queue / SOC Cases / IOC DB.`
          : 'Live test event did not match any enabled saved playbooks (save your draft first if testing new criteria).',
        d.triggeredCount > 0 ? 'success' : 'info'
      );
      onLiveSimulated?.();
    } catch (err: any) {
      showToast(err?.message || 'Failed to fire live test event.', 'error');
    } finally {
      setFiringLive(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = buildPlaybookPayload();
    if (!payload.name) {
      showToast('Please enter a playbook name.', 'warning');
      return;
    }
    if (payload.actions.length === 0) {
      showToast('Select at least one THEN automated action.', 'warning');
      return;
    }

    setSaving(true);
    try {
      const url = editingPlaybook
        ? `/api/soar/playbooks/${encodeURIComponent(editingPlaybook.id)}`
        : '/api/soar/playbooks';
      const method = editingPlaybook ? 'PATCH' : 'POST';
      const resp = await authFetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to save SOAR playbook.');
      showToast(
        editingPlaybook
          ? `Updated visual playbook "${d.playbook?.name}".`
          : `Saved visual SOAR playbook "${d.playbook?.name}".`,
        'success'
      );
      onSaved(d.playbooks || [], d.playbook);
    } catch (err: any) {
      showToast(err?.message || 'Failed to save playbook.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const hasEnrich = actions.includes('enrich_ioc');
  const hasCase = actions.includes('create_case');
  const hasEdl = actions.includes('add_to_edl');
  const hasWebhooks = actions.includes('notify_webhooks');

  return (
    <form
      onSubmit={handleSave}
      className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/90 dark:bg-zinc-950/90 p-5 sm:p-6 space-y-5"
    >
      {/* Top Builder Header + Starter Blueprints */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-zinc-200 dark:border-zinc-800">
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center text-emerald-500">
            <Sliders size={16} />
          </div>
          <div>
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
              {editingPlaybook ? `Edit Visual Playbook: ${editingPlaybook.name}` : 'Visual If-Then SOAR Playbook Builder'}
            </h3>
            <p className="text-xs text-zinc-500">
              Connect detection triggers, multi-condition custom criteria, automated IP enrichment, and SOC case creation.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] font-bold uppercase tracking-wider text-zinc-400 mr-1">
            Starter Templates:
          </span>
          <button
            type="button"
            onClick={() => applyTemplate('auto_case_enrich')}
            className="px-2.5 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
          >
            <Sparkles size={11} />
            Auto-Enrich &amp; Case
          </button>
          <button
            type="button"
            onClick={() => applyTemplate('ssh_vpn_triage')}
            className="px-2.5 py-1.5 rounded-lg bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 text-sky-700 dark:text-sky-300 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
          >
            <Zap size={11} />
            SSH / VPN Triage
          </button>
          <button
            type="button"
            onClick={() => applyTemplate('multistage_contain')}
            className="px-2.5 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
          >
            <ShieldBan size={11} />
            Multi-Stage Containment
          </button>
        </div>
      </div>

      {/* Playbook Name & Description */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div>
          <label className="block text-[11px] font-semibold text-zinc-600 dark:text-zinc-400 mb-1">
            Playbook Name *
          </label>
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g., Auto-Enrich External Attackers & Open Tier-2 Case"
            className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
        </div>
        <div>
          <label className="block text-[11px] font-semibold text-zinc-600 dark:text-zinc-400 mb-1">
            Analyst Description
          </label>
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Explain what this automation detects and how analysts should follow up"
            className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
        </div>
      </div>

      {/* Visual Vertical Node-Flow Canvas */}
      <div className="relative rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-[radial-gradient(circle_at_1px_1px,rgba(148,163,184,0.16)_1px,transparent_0)] [background-size:18px_18px] p-4 sm:p-5 space-y-2">
        {/* ================================================================ */}
        {/* NODE 1: WHEN — DETECTION TRIGGER                                 */}
        {/* ================================================================ */}
        <div className="rounded-2xl border border-sky-500/35 bg-white dark:bg-zinc-900/95 shadow-sm overflow-hidden">
          <div className="px-4 py-2.5 bg-sky-500/10 border-b border-sky-500/20 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-sky-500 text-white text-[10px] font-extrabold uppercase tracking-wider">
                1 · WHEN
              </span>
              <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                Detection Trigger &amp; Severity Gate
              </span>
            </div>
            <span className="text-[11px] text-sky-600 dark:text-sky-400 font-mono">
              {triggerType === 'any' ? 'ALL SOURCES' : triggerType.toUpperCase()} · ≥ {minSeverity.toUpperCase()}
            </span>
          </div>

          <div className="p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              {TRIGGER_CARDS.map((card) => {
                const Icon = card.icon;
                const active = triggerType === card.value;
                return (
                  <button
                    key={card.value}
                    type="button"
                    onClick={() => setTriggerType(card.value)}
                    className={clsx(
                      'p-3 rounded-xl border text-left transition-all',
                      active
                        ? 'bg-sky-500/12 border-sky-500/50 ring-1 ring-sky-500/30'
                        : 'bg-zinc-50 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={clsx('text-xs font-bold', active ? 'text-sky-600 dark:text-sky-300' : 'text-zinc-800 dark:text-zinc-200')}>
                        {card.label}
                      </span>
                      <Icon size={14} className={active ? 'text-sky-500' : 'text-zinc-400'} />
                    </div>
                    <p className="text-[11px] text-zinc-500 mt-1 leading-snug">{card.desc}</p>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                  Minimum Severity:
                </span>
                <div className="inline-flex rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-0.5">
                  {SEVERITIES.map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setMinSeverity(sev)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors',
                        minSeverity === sev
                          ? sev === 'Critical'
                            ? 'bg-rose-600 text-white'
                            : sev === 'High'
                            ? 'bg-orange-500 text-white'
                            : sev === 'Medium'
                            ? 'bg-amber-500 text-white'
                            : 'bg-sky-600 text-white'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      )}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={publicIpOnly}
                  onChange={(e) => setPublicIpOnly(e.target.checked)}
                  className="rounded border-zinc-400 accent-sky-500"
                />
                <span>Only match external / public attacker IPs (ignore RFC1918 LAN)</span>
              </label>
            </div>
          </div>
        </div>

        {/* Flow Connector 1 -> 2 */}
        <div className="flex justify-center py-0.5">
          <div className="flex flex-col items-center">
            <div className="w-0.5 h-3 bg-gradient-to-b from-sky-500/60 to-violet-500/60" />
            <div className="w-6 h-6 rounded-full bg-zinc-100 dark:bg-zinc-900 border border-violet-500/40 flex items-center justify-center text-violet-500">
              <ArrowDown size={12} />
            </div>
            <div className="w-0.5 h-3 bg-gradient-to-b from-violet-500/60 to-violet-500/30" />
          </div>
        </div>

        {/* ================================================================ */}
        {/* NODE 2: IF — CUSTOM MULTI-CONDITION CRITERIA                     */}
        {/* ================================================================ */}
        <div className="rounded-2xl border border-violet-500/35 bg-white dark:bg-zinc-900/95 shadow-sm overflow-hidden">
          <div className="px-4 py-2.5 bg-violet-500/10 border-b border-violet-500/20 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-violet-600 text-white text-[10px] font-extrabold uppercase tracking-wider">
                2 · IF
              </span>
              <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                Custom Matching Criteria ({conditions.length} {conditions.length === 1 ? 'rule' : 'rules'})
              </span>
            </div>

            <div className="inline-flex items-center gap-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 p-0.5 border border-zinc-200 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setConditionLogic('ALL')}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-[11px] font-bold transition-colors',
                  conditionLogic === 'ALL'
                    ? 'bg-violet-600 text-white'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                )}
              >
                Match ALL (AND)
              </button>
              <button
                type="button"
                onClick={() => setConditionLogic('ANY')}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-[11px] font-bold transition-colors',
                  conditionLogic === 'ANY'
                    ? 'bg-violet-600 text-white'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                )}
              >
                Match ANY (OR)
              </button>
            </div>
          </div>

          <div className="p-4 space-y-3">
            {conditions.length === 0 ? (
              <div className="rounded-xl border border-dashed border-zinc-300 dark:border-zinc-700 p-4 text-center space-y-1.5">
                <p className="text-xs text-zinc-600 dark:text-zinc-400">
                  No extra field filters added — playbook will trigger for every detection matching the WHEN gate above.
                </p>
                <p className="text-[11px] text-zinc-500">
                  Add custom criteria below to filter by alert title, MITRE tactic, target host, attacker CIDR, or GeoIP country.
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {conditions.map((cond, idx) => {
                  const fieldMeta = FIELD_OPTIONS.find((f) => f.value === cond.field) || FIELD_OPTIONS[0];
                  return (
                    <div key={cond.id} className="space-y-2">
                      {idx > 0 && (
                        <div className="flex items-center gap-2 pl-2">
                          <span className="text-[10px] font-extrabold uppercase tracking-wider px-2 py-0.5 rounded bg-violet-500/15 text-violet-600 dark:text-violet-300 border border-violet-500/30">
                            {conditionLogic === 'ALL' ? 'AND' : 'OR'}
                          </span>
                          <div className="h-px flex-1 bg-zinc-200 dark:bg-zinc-800" />
                        </div>
                      )}
                      <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800">
                        <div className="md:col-span-3">
                          <select
                            value={cond.field}
                            onChange={(e) => updateCondition(cond.id, { field: e.target.value as SoarConditionField })}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-semibold text-zinc-900 dark:text-zinc-100"
                          >
                            {FIELD_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="md:col-span-3">
                          <select
                            value={cond.operator}
                            onChange={(e) =>
                              updateCondition(cond.id, { operator: e.target.value as SoarConditionOperator })
                            }
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-violet-700 dark:text-violet-300"
                          >
                            {OPERATOR_OPTIONS.map((op) => (
                              <option key={op.value} value={op.value}>
                                {op.label}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="md:col-span-5">
                          <input
                            type="text"
                            value={cond.value}
                            onChange={(e) => updateCondition(cond.id, { value: e.target.value })}
                            placeholder={fieldMeta.placeholder}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-violet-500"
                          />
                        </div>

                        <div className="md:col-span-1 flex justify-end">
                          <button
                            type="button"
                            onClick={() => removeCondition(cond.id)}
                            className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10 transition-colors"
                            title="Remove condition"
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => addCondition('title', 'contains')}
                  className="px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
                >
                  <Plus size={13} />
                  Add Custom Criterion
                </button>
                <button
                  type="button"
                  onClick={() => addCondition('geoCountry', 'equals')}
                  className="px-2.5 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-[11px] font-semibold transition-colors"
                >
                  + GeoIP Country
                </button>
                <button
                  type="button"
                  onClick={() => addCondition('mitreTactic', 'contains')}
                  className="px-2.5 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-[11px] font-semibold transition-colors"
                >
                  + MITRE Tactic
                </button>
                <button
                  type="button"
                  onClick={() => addCondition('targetIp', 'in_cidr')}
                  className="px-2.5 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-[11px] font-semibold transition-colors"
                >
                  + Attacker CIDR
                </button>
              </div>

              {keywordFilter && (
                <div className="flex items-center gap-1.5 text-[11px] text-zinc-500">
                  <span>Legacy Keyword:</span>
                  <input
                    type="text"
                    value={keywordFilter}
                    onChange={(e) => setKeywordFilter(e.target.value)}
                    className="px-2 py-1 rounded bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-[11px] font-mono w-32"
                  />
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Flow Connector 2 -> 3 */}
        <div className="flex justify-center py-0.5">
          <div className="flex flex-col items-center">
            <div className="w-0.5 h-3 bg-gradient-to-b from-violet-500/60 to-emerald-500/60" />
            <div className="w-6 h-6 rounded-full bg-zinc-100 dark:bg-zinc-900 border border-emerald-500/40 flex items-center justify-center text-emerald-500">
              <ArrowDown size={12} />
            </div>
            <div className="w-0.5 h-3 bg-gradient-to-b from-emerald-500/60 to-emerald-500/30" />
          </div>
        </div>

        {/* ================================================================ */}
        {/* NODE 3: THEN — AUTOMATED RESPONSE ACTIONS                        */}
        {/* ================================================================ */}
        <div className="rounded-2xl border border-emerald-500/35 bg-white dark:bg-zinc-900/95 shadow-sm overflow-hidden">
          <div className="px-4 py-2.5 bg-emerald-500/10 border-b border-emerald-500/20 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-emerald-600 text-white text-[10px] font-extrabold uppercase tracking-wider">
                3 · THEN
              </span>
              <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                Automated Response Pipeline ({actions.length} enabled)
              </span>
            </div>
            {hasEnrich && hasCase && (
              <span className="inline-flex items-center gap-1 text-[10px] font-bold px-2 py-0.5 rounded-md bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">
                <Link2 size={11} />
                IP Enrichment feeds directly into Created Case
              </span>
            )}
          </div>

          <div className="p-4 space-y-3">
            {/* Primary Action 1: Enrich IP Address */}
            <div
              className={clsx(
                'rounded-xl border transition-all overflow-hidden',
                hasEnrich
                  ? 'border-amber-500/45 bg-amber-500/5'
                  : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40'
              )}
            >
              <button
                type="button"
                onClick={() => toggleAction('enrich_ioc')}
                className="w-full px-4 py-3 flex items-center justify-between gap-3 text-left"
              >
                <div className="flex items-center gap-3">
                  <div
                    className={clsx(
                      'w-8 h-8 rounded-lg flex items-center justify-center border',
                      hasEnrich
                        ? 'bg-amber-500/20 border-amber-500/40 text-amber-500'
                        : 'bg-zinc-100 dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-400'
                    )}
                  >
                    <Globe size={16} />
                  </div>
                  <div>
                    <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                      <span>Enrich IP Address (GeoIP + Reverse DNS + IOC DB)</span>
                      {hasEnrich && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-600 dark:text-amber-300">
                          STEP 1
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-zinc-500">
                      Resolves geolocation, coordinates, and PTR hostname, then upserts the IP into the IOC Database and refreshes SIEM live matching.
                    </p>
                  </div>
                </div>
                <CheckCircle2 size={18} className={hasEnrich ? 'text-amber-500 shrink-0' : 'text-zinc-300 dark:text-zinc-700 shrink-0'} />
              </button>

              {hasEnrich && (
                <div className="px-4 pb-4 pt-2 border-t border-amber-500/20 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                      IOC Verdict
                    </label>
                    <select
                      value={enrichVerdict}
                      onChange={(e) => setEnrichVerdict(e.target.value as 'Malicious' | 'Suspicious')}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-semibold text-zinc-900 dark:text-zinc-100"
                    >
                      <option value="Malicious">Malicious</option>
                      <option value="Suspicious">Suspicious</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                      Confidence ({enrichConfidence}%)
                    </label>
                    <input
                      type="range"
                      min={10}
                      max={100}
                      step={5}
                      value={enrichConfidence}
                      onChange={(e) => setEnrichConfidence(Number(e.target.value))}
                      className="w-full accent-amber-500 mt-1.5"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                      IOC Tags (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={enrichTagsRaw}
                      onChange={(e) => setEnrichTagsRaw(e.target.value)}
                      placeholder="soar-enriched, brute-force"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </div>
                  <div className="flex items-end pb-1">
                    <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={enrichPerformRdns}
                        onChange={(e) => setEnrichPerformRdns(e.target.checked)}
                        className="rounded accent-amber-500"
                      />
                      <span>Perform Reverse DNS (PTR)</span>
                    </label>
                  </div>
                </div>
              )}
            </div>

            {/* Primary Action 2: Auto-Create SOC Incident Case */}
            <div
              className={clsx(
                'rounded-xl border transition-all overflow-hidden',
                hasCase
                  ? 'border-sky-500/45 bg-sky-500/5'
                  : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40'
              )}
            >
              <button
                type="button"
                onClick={() => toggleAction('create_case')}
                className="w-full px-4 py-3 flex items-center justify-between gap-3 text-left"
              >
                <div className="flex items-center gap-3">
                  <div
                    className={clsx(
                      'w-8 h-8 rounded-lg flex items-center justify-center border',
                      hasCase
                        ? 'bg-sky-500/20 border-sky-500/40 text-sky-500'
                        : 'bg-zinc-100 dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-400'
                    )}
                  >
                    <FolderPlus size={16} />
                  </div>
                  <div>
                    <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                      <span>Auto-Create SOC Incident Case</span>
                      {hasCase && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-600 dark:text-sky-300">
                          {hasEnrich ? 'STEP 2 · RECEIVES ENRICHMENT' : 'STEP 1'}
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-zinc-500">
                      Opens a tracked SOC Incident Case with templated title, owner assignment, tags, and attached attacker IP intelligence.
                    </p>
                  </div>
                </div>
                <CheckCircle2 size={18} className={hasCase ? 'text-sky-500 shrink-0' : 'text-zinc-300 dark:text-zinc-700 shrink-0'} />
              </button>

              {hasCase && (
                <div className="px-4 pb-4 pt-2 border-t border-sky-500/20 space-y-3">
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                    <div className="lg:col-span-6">
                      <div className="flex items-center justify-between mb-1">
                        <label className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                          Case Title Template
                        </label>
                        <div className="flex items-center gap-1">
                          {['{title}', '{ip}', '{host}', '{country}', '{severity}'].map((tok) => (
                            <button
                              key={tok}
                              type="button"
                              onClick={() => setCaseTitleTemplate((prev) => `${prev} ${tok}`.trim())}
                              className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 text-sky-600 dark:text-sky-300 transition-colors"
                              title={`Insert ${tok}`}
                            >
                              {tok}
                            </button>
                          ))}
                        </div>
                      </div>
                      <input
                        type="text"
                        value={caseTitleTemplate}
                        onChange={(e) => setCaseTitleTemplate(e.target.value)}
                        placeholder="[SOAR] {title} — {ip} ({country})"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                      />
                    </div>
                    <div className="lg:col-span-2">
                      <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                        Assignee
                      </label>
                      <input
                        type="text"
                        value={caseAssignee}
                        onChange={(e) => setCaseAssignee(e.target.value)}
                        placeholder="Tier-2 IR"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                      />
                    </div>
                    <div className="lg:col-span-2">
                      <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                        Case Severity
                      </label>
                      <select
                        value={caseSeverity}
                        onChange={(e) => setCaseSeverity(e.target.value as 'match_event' | SoarSeverity)}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                      >
                        <option value="match_event">Match Event</option>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>
                    <div className="lg:col-span-2">
                      <label className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 mb-1">
                        Case Tags
                      </label>
                      <input
                        type="text"
                        value={caseTagsRaw}
                        onChange={(e) => setCaseTagsRaw(e.target.value)}
                        placeholder="soar-auto, ir"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Secondary Actions: Firewall EDL & Alert Webhooks */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div
                className={clsx(
                  'rounded-xl border transition-all overflow-hidden',
                  hasEdl
                    ? 'border-rose-500/45 bg-rose-500/5'
                    : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40'
                )}
              >
                <button
                  type="button"
                  onClick={() => toggleAction('add_to_edl')}
                  className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left"
                >
                  <div className="flex items-center gap-2.5">
                    <ShieldBan size={15} className={hasEdl ? 'text-rose-500' : 'text-zinc-400'} />
                    <div>
                      <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">Add IP to Firewall EDL</div>
                      <div className="text-[11px] text-zinc-500">Blocks attacker on perimeter firewalls</div>
                    </div>
                  </div>
                  <CheckCircle2 size={16} className={hasEdl ? 'text-rose-500 shrink-0' : 'text-zinc-300 dark:text-zinc-700 shrink-0'} />
                </button>
                {hasEdl && (
                  <div className="px-3.5 pb-3 pt-2 border-t border-rose-500/20 flex items-center gap-2">
                    <label className="text-[11px] text-zinc-500 shrink-0">Blocklist TTL (hours):</label>
                    <input
                      type="number"
                      min={1}
                      max={8760}
                      value={edlTtlHours}
                      onChange={(e) => setEdlTtlHours(Number(e.target.value))}
                      className="w-24 px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </div>
                )}
              </div>

              <div
                className={clsx(
                  'rounded-xl border transition-all',
                  hasWebhooks
                    ? 'border-purple-500/45 bg-purple-500/5'
                    : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40'
                )}
              >
                <button
                  type="button"
                  onClick={() => toggleAction('notify_webhooks')}
                  className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left"
                >
                  <div className="flex items-center gap-2.5">
                    <Bell size={15} className={hasWebhooks ? 'text-purple-500' : 'text-zinc-400'} />
                    <div>
                      <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">Notify Alert Webhooks</div>
                      <div className="text-[11px] text-zinc-500">Push alert to Slack, Teams, Discord or Email</div>
                    </div>
                  </div>
                  <CheckCircle2 size={16} className={hasWebhooks ? 'text-purple-500 shrink-0' : 'text-zinc-300 dark:text-zinc-700 shrink-0'} />
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Flow Connector 3 -> 4 */}
        <div className="flex justify-center py-0.5">
          <div className="flex flex-col items-center">
            <div className="w-0.5 h-3 bg-gradient-to-b from-emerald-500/60 to-amber-500/60" />
            <div className="w-6 h-6 rounded-full bg-zinc-100 dark:bg-zinc-900 border border-amber-500/40 flex items-center justify-center text-amber-500">
              <ArrowDown size={12} />
            </div>
            <div className="w-0.5 h-3 bg-gradient-to-b from-amber-500/60 to-amber-500/30" />
          </div>
        </div>

        {/* ================================================================ */}
        {/* NODE 4: RUN — EXECUTION POLICY                                   */}
        {/* ================================================================ */}
        <div className="rounded-2xl border border-amber-500/35 bg-white dark:bg-zinc-900/95 shadow-sm overflow-hidden">
          <div className="px-4 py-2.5 bg-amber-500/10 border-b border-amber-500/20 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-amber-500 text-zinc-950 text-[10px] font-extrabold uppercase tracking-wider">
                4 · RUN
              </span>
              <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                Execution Policy
              </span>
            </div>
            <span className="text-[11px] text-zinc-500">
              {requireApproval ? 'Human-in-the-loop sign-off' : 'Autonomous instant execution'}
            </span>
          </div>

          <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setRequireApproval(false)}
              className={clsx(
                'p-3.5 rounded-xl border text-left transition-all flex items-start gap-3',
                !requireApproval
                  ? 'bg-emerald-500/10 border-emerald-500/45 ring-1 ring-emerald-500/30'
                  : 'bg-zinc-50 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800'
              )}
            >
              <Rocket size={16} className={!requireApproval ? 'text-emerald-500 mt-0.5 shrink-0' : 'text-zinc-400 mt-0.5 shrink-0'} />
              <div>
                <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                  Auto-Execute Immediately
                </div>
                <p className="text-[11px] text-zinc-500 mt-0.5">
                  Best for IP enrichment and automatic SOC case creation — executes the instant a detection matches your criteria.
                </p>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setRequireApproval(true)}
              className={clsx(
                'p-3.5 rounded-xl border text-left transition-all flex items-start gap-3',
                requireApproval
                  ? 'bg-amber-500/10 border-amber-500/45 ring-1 ring-amber-500/30'
                  : 'bg-zinc-50 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800'
              )}
            >
              <Lock size={16} className={requireApproval ? 'text-amber-500 mt-0.5 shrink-0' : 'text-zinc-400 mt-0.5 shrink-0'} />
              <div>
                <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                  Approve-First Queue
                </div>
                <p className="text-[11px] text-zinc-500 mt-0.5">
                  Recommended when blocking IPs on Firewall EDL — pauses actions in the Analyst Approval Queue for one-click review.
                </p>
              </div>
            </button>
          </div>
        </div>
      </div>

      {/* ================================================================ */}
      {/* LIVE CRITERIA DRY-RUN TESTER                                     */}
      {/* ================================================================ */}
      <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/80 overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setShowTester((v) => !v)}
            className="flex items-center gap-2 text-xs font-bold text-zinc-900 dark:text-zinc-100"
          >
            <FlaskConical size={15} className="text-emerald-500" />
            <span>Live Criteria Dry-Run Tester</span>
            <span className="text-[11px] font-normal text-zinc-500">
              (Verify your IF rules and preview the generated Case title before saving)
            </span>
          </button>

          <div className="flex flex-wrap items-center gap-1.5">
            {SAMPLE_EVENT_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setSampleEvent(preset.event);
                  setDryRunResult(null);
                  setShowTester(true);
                }}
                className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-[10px] font-semibold text-zinc-700 dark:text-zinc-300 transition-colors"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        {showTester && (
          <div className="p-4 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
              <div className="lg:col-span-2">
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Sample Alert Title
                </label>
                <input
                  type="text"
                  value={sampleEvent.title}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, title: e.target.value }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Trigger Type
                </label>
                <select
                  value={sampleEvent.triggerType}
                  onChange={(e) =>
                    setSampleEvent((s) => ({ ...s, triggerType: e.target.value as 'alert' | 'correlation' | 'ioc_match' }))
                  }
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                >
                  <option value="alert">alert</option>
                  <option value="correlation">correlation</option>
                  <option value="ioc_match">ioc_match</option>
                </select>
              </div>
              <div>
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Severity
                </label>
                <select
                  value={sampleEvent.severity}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, severity: e.target.value as SoarSeverity }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                >
                  {SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Attacker IP
                </label>
                <input
                  type="text"
                  value={sampleEvent.targetIp}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, targetIp: e.target.value }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Target Host
                </label>
                <input
                  type="text"
                  value={sampleEvent.targetHost}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, targetHost: e.target.value }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-end">
              <div className="lg:col-span-4">
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  MITRE Tactic
                </label>
                <input
                  type="text"
                  value={sampleEvent.mitreTactic}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, mitreTactic: e.target.value }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <div className="lg:col-span-5">
                <label className="block text-[10px] font-semibold uppercase text-zinc-500 mb-1">
                  Sample Summary
                </label>
                <input
                  type="text"
                  value={sampleEvent.summary}
                  onChange={(e) => setSampleEvent((s) => ({ ...s, summary: e.target.value }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <div className="lg:col-span-3 flex items-center gap-2 justify-end">
                <button
                  type="button"
                  disabled={testingDryRun}
                  onClick={() => void handleDryRunTest()}
                  className="px-3 py-1.5 rounded-xl bg-violet-600 hover:bg-violet-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50 transition-colors"
                >
                  {testingDryRun ? <Loader2 size={13} className="animate-spin" /> : <FlaskConical size={13} />}
                  Test Criteria
                </button>
                <button
                  type="button"
                  disabled={firingLive}
                  onClick={() => void handleFireLiveSample()}
                  title="Send this sample event through all enabled saved playbooks"
                  className="px-3 py-1.5 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50 transition-colors"
                >
                  {firingLive ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                  Fire Live
                </button>
              </div>
            </div>

            {dryRunResult && (
              <div
                className={clsx(
                  'rounded-xl border p-3.5 space-y-2.5',
                  dryRunResult.matched
                    ? 'border-emerald-500/40 bg-emerald-500/8'
                    : 'border-rose-500/35 bg-rose-500/8'
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {dryRunResult.matched ? (
                      <CheckCircle2 size={16} className="text-emerald-500" />
                    ) : (
                      <XCircle size={16} className="text-rose-500" />
                    )}
                    <span
                      className={clsx(
                        'text-xs font-bold',
                        dryRunResult.matched ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'
                      )}
                    >
                      {dryRunResult.matched
                        ? 'MATCHED — Playbook will trigger on this detection'
                        : 'DID NOT MATCH — One or more required criteria failed'}
                    </span>
                  </div>
                  {dryRunResult.geo && (
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-zinc-900/10 dark:bg-zinc-950/60 text-zinc-700 dark:text-zinc-300">
                      GeoIP: {[dryRunResult.geo.city, dryRunResult.geo.country].filter(Boolean).join(', ')}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-1.5">
                  {dryRunResult.checks.map((chk, i) => (
                    <div
                      key={`chk-${i}`}
                      className={clsx(
                        'px-2.5 py-1.5 rounded-lg border text-[11px] flex items-start gap-2',
                        chk.passed
                          ? 'bg-white/70 dark:bg-zinc-900/70 border-emerald-500/30 text-zinc-800 dark:text-zinc-200'
                          : 'bg-white/70 dark:bg-zinc-900/70 border-rose-500/30 text-zinc-800 dark:text-zinc-200'
                      )}
                    >
                      {chk.passed ? (
                        <CheckCircle2 size={13} className="text-emerald-500 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle size={13} className="text-rose-500 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="font-semibold truncate">{chk.label}</div>
                        <div className="text-[10px] font-mono text-zinc-500 truncate">Actual: {chk.actual}</div>
                      </div>
                    </div>
                  ))}
                </div>

                {dryRunResult.matched && hasCase && (
                  <div className="pt-2 border-t border-emerald-500/20 text-[11px] flex flex-wrap items-center gap-2 text-zinc-700 dark:text-zinc-300">
                    <Radio size={12} className="text-sky-500" />
                    <span className="font-semibold">Previewed Case Title:</span>
                    <span className="font-mono px-2 py-0.5 rounded bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700">
                      {dryRunResult.previewCaseTitle}
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Footer Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="text-[11px] text-zinc-500">
          {hasEnrich && hasCase
            ? 'Pipeline order: 1. Enrich IP (GeoIP + rDNS + IOC DB) → 2. Create SOC Case (with enrichment dossier)'
            : `${actions.length} automated action(s) configured · ${requireApproval ? 'Approve-First' : 'Auto-Execute'}`}
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-2 rounded-xl bg-zinc-200/80 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <X size={14} />
            Cancel
          </button>
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            {saving ? <Loader2 size={14} className="animate-spin" /> : <Save size={14} />}
            {editingPlaybook ? 'Update Playbook' : 'Save Visual Playbook'}
          </button>
        </div>
      </div>
    </form>
  );
}
