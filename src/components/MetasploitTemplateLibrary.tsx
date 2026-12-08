import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDownToLine,
  Check,
  Copy,
  CornerDownRight,
  Library,
  Play,
  Plus,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Star,
  Terminal,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import type { MacroScopeId, MsfCategoryId } from './MetasploitWorkspace';

export type TemplateDifficulty = 'Baseline' | 'Intermediate' | 'Advanced';
export type TemplateSortOrder = 'featured' | 'steps_asc' | 'name_asc' | 'category';

export interface TemplateParameter {
  key: string;
  label: string;
  defaultValue: string;
  placeholder: string;
}

export interface MacroTemplate {
  id: string;
  name: string;
  category: MsfCategoryId;
  taskArea: string;
  difficulty: TemplateDifficulty;
  tags: string[];
  description: string;
  defensiveTip: string;
  parameters: TemplateParameter[];
  commands: string[];
}

const FAVORITE_TEMPLATES_STORAGE_KEY = 'netsec_msf_favorite_templates_v1';

const SCOPE_LABELS: Record<MacroScopeId, string> = {
  all: 'All',
  exploit: 'Exploit',
  payload: 'Payload',
  auxiliary: 'Auxiliary',
  msfconsole: 'msfconsole',
};

export const MACRO_TEMPLATE_LIBRARY: MacroTemplate[] = [
  {
    id: 'tpl-http-header-hardening',
    name: 'HTTP Security Header Hardening Audit',
    category: 'auxiliary',
    taskArea: 'Web Hardening',
    difficulty: 'Baseline',
    tags: ['http', 'headers', 'hsts', 'csp'],
    description:
      'Loads the HTTP header auditor, configures target scope and thread concurrency, reviews options, and runs the hardening check.',
    defensiveTip:
      'Enforce HSTS, Content-Security-Policy, and X-Frame-Options while stripping verbose Server version headers.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Lab', defaultValue: '192.0.2.0/28', placeholder: '192.0.2.0/28' },
      { key: 'PORT', label: 'Port', defaultValue: '443', placeholder: '443' },
      { key: 'THREADS', label: 'Threads', defaultValue: '8', placeholder: '8' },
    ],
    commands: [
      'use lab/auxiliary/scanner_http_headers',
      'set TARGET_LAB 192.0.2.0/28',
      'set PORT 443',
      'set THREADS 8',
      'options',
      'run',
    ],
  },
  {
    id: 'tpl-legacy-protocol-check',
    name: 'Legacy Protocol Patch Verification',
    category: 'exploit',
    taskArea: 'Patch Readiness',
    difficulty: 'Intermediate',
    tags: ['patch', 'protocol', 'smb', 'check-only'],
    description:
      'Selects the legacy protocol exposure drill, enforces non-intrusive check-only mode with a custom timeout, and verifies patch status.',
    defensiveTip:
      'Disable deprecated protocol dialects and isolate internal management services from broad user subnets.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Host', defaultValue: '192.0.2.25', placeholder: '192.0.2.25' },
      { key: 'MODE', label: 'Mode', defaultValue: 'check-only', placeholder: 'check-only' },
      { key: 'TIMEOUT', label: 'Timeout', defaultValue: '10s', placeholder: '10s' },
    ],
    commands: [
      'use lab/exploit/legacy_protocol_audit',
      'set TARGET_LAB 192.0.2.25',
      'set MODE check-only',
      'set TIMEOUT 10s',
      'info',
      'check',
    ],
  },
  {
    id: 'tpl-auth-boundary-review',
    name: 'API Auth Boundary Inspection',
    category: 'exploit',
    taskArea: 'Access Control',
    difficulty: 'Intermediate',
    tags: ['api', 'auth', 'rbac', 'session'],
    description:
      'Loads the authentication boundary simulation, targets an API status path over HTTPS, and executes a dry-run verification.',
    defensiveTip:
      'Validate session tokens and RBAC claims server-side on every endpoint and alert on unexpected privilege transitions.',
    parameters: [
      { key: 'PORT', label: 'Port', defaultValue: '443', placeholder: '443' },
      { key: 'APP_PATH', label: 'API Path', defaultValue: '/api/v1/status', placeholder: '/api/v1/status' },
      { key: 'MODE', label: 'Mode', defaultValue: 'dry-run', placeholder: 'dry-run' },
    ],
    commands: [
      'use lab/exploit/auth_boundary_review',
      'set PORT 443',
      'set APP_PATH /api/v1/status',
      'set MODE dry-run',
      'options',
      'check',
    ],
  },
  {
    id: 'tpl-service-banner-inventory',
    name: 'Subnet Service Banner Reconciliation',
    category: 'auxiliary',
    taskArea: 'Asset Discovery',
    difficulty: 'Baseline',
    tags: ['inventory', 'banners', 'ports', 'discovery'],
    description:
      'Catalogs exposed SSH, HTTP, and HTTPS service banners across the lab range to reconcile against approved inventory.',
    defensiveTip:
      'Continuously compare discovered banners against CMDB records and block unapproved listeners at host firewalls.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Range', defaultValue: '192.0.2.10-20', placeholder: '192.0.2.10-20' },
      { key: 'PORTS', label: 'Ports', defaultValue: '22,80,443,8443', placeholder: '22,80,443,8443' },
      { key: 'THREADS', label: 'Threads', defaultValue: '8', placeholder: '8' },
    ],
    commands: [
      'use lab/auxiliary/scanner_service_banner',
      'set TARGET_LAB 192.0.2.10-20',
      'set PORTS 22,80,443,8443',
      'set THREADS 8',
      'options',
      'run',
    ],
  },
  {
    id: 'tpl-channel-telemetry-baseline',
    name: 'Egress Channel Telemetry Baseline',
    category: 'payload',
    taskArea: 'Detection Tuning',
    difficulty: 'Intermediate',
    tags: ['telemetry', 'egress', 'ndr', 'tls'],
    description:
      'Loads the interactive channel telemetry model over TLS with verbose logging to tune IDS and NDR beacon alerts.',
    defensiveTip:
      'Baseline approved outbound TLS destinations and alert on persistent beacon intervals on non-standard ports.',
    parameters: [
      { key: 'LISTENER_LAB', label: 'Lab Listener', defaultValue: '198.51.100.5', placeholder: '198.51.100.5' },
      { key: 'PORT', label: 'Port', defaultValue: '8443', placeholder: '8443' },
      { key: 'LOGGING', label: 'Logging', defaultValue: 'verbose', placeholder: 'verbose' },
    ],
    commands: [
      'use lab/payload/interactive_channel_model',
      'set LISTENER_LAB 198.51.100.5',
      'set PORT 8443',
      'set LOGGING verbose',
      'info',
      'run',
    ],
  },
  {
    id: 'tpl-full-console-triage',
    name: 'Unified Console Discovery & Triage',
    category: 'msfconsole',
    taskArea: 'Incident Triage',
    difficulty: 'Advanced',
    tags: ['triage', 'console', 'tls', 'search'],
    description:
      'Reviews workspace status, searches TLS modules, loads the TLS cipher inspector with TLS 1.3 minimum, and runs a baseline sweep.',
    defensiveTip:
      'Standardize triage checklists in msfconsole to rapidly verify TLS posture during incident response.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Host', defaultValue: '192.0.2.15', placeholder: '192.0.2.15' },
      { key: 'MIN_TLS', label: 'Min TLS', defaultValue: '1.3', placeholder: '1.3' },
    ],
    commands: [
      'status',
      'search tls',
      'use lab/auxiliary/scanner_tls_ciphers',
      'set TARGET_LAB 192.0.2.15',
      'set MIN_TLS 1.3',
      'run',
    ],
  },
  {
    id: 'tpl-web-misconfig-drill',
    name: 'Web Service Baseline & Dry-Run Audit',
    category: 'exploit',
    taskArea: 'Web Hardening',
    difficulty: 'Baseline',
    tags: ['web', 'config', 'waf', 'dry-run'],
    description:
      'Loads the web service misconfiguration drill with TLS enabled in dry-run mode to validate baseline hardening controls.',
    defensiveTip:
      'Disable default administrative consoles, enforce hardened configuration templates, and monitor WAF anomaly rules.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Host', defaultValue: '192.0.2.10', placeholder: '192.0.2.10' },
      { key: 'PORT', label: 'Port', defaultValue: '8080', placeholder: '8080' },
      { key: 'TLS', label: 'TLS', defaultValue: 'true', placeholder: 'true' },
    ],
    commands: [
      'use lab/exploit/web_misconfig_validation',
      'set TARGET_LAB 192.0.2.10',
      'set PORT 8080',
      'set TLS true',
      'set MODE dry-run',
      'check',
    ],
  },
  {
    id: 'tpl-tls-cipher-compliance',
    name: 'TLS 1.3 Cipher Compliance Sweep',
    category: 'auxiliary',
    taskArea: 'Cryptography',
    difficulty: 'Intermediate',
    tags: ['tls', 'ciphers', 'certs', 'compliance'],
    description:
      'Audits negotiated TLS protocol versions and certificate validity windows against strict TLS 1.3 organizational policies.',
    defensiveTip:
      'Retire TLS 1.0/1.1 and weak CBC ciphers across edge load balancers and automate certificate rotation.',
    parameters: [
      { key: 'TARGET_LAB', label: 'Target Host', defaultValue: '192.0.2.15', placeholder: '192.0.2.15' },
      { key: 'PORT', label: 'Port', defaultValue: '443', placeholder: '443' },
      { key: 'MIN_TLS', label: 'Min TLS', defaultValue: '1.3', placeholder: '1.3' },
    ],
    commands: [
      'use lab/auxiliary/scanner_tls_ciphers',
      'set TARGET_LAB 192.0.2.15',
      'set PORT 443',
      'set MIN_TLS 1.3',
      'options',
      'run',
    ],
  },
  {
    id: 'tpl-staged-loader-detection',
    name: 'Staged Loader Detection Model',
    category: 'payload',
    taskArea: 'Blue-Team EDR',
    difficulty: 'Advanced',
    tags: ['edr', 'staged', 'lineage', 'detection'],
    description:
      'Models staged vs. stageless loader telemetry profiles with verbose output to validate EDR process-tree detections.',
    defensiveTip:
      'Correlate parent-child process lineage with unexpected outbound staging requests in EDR telemetry.',
    parameters: [
      { key: 'LISTENER_LAB', label: 'Lab Listener', defaultValue: '198.51.100.5', placeholder: '198.51.100.5' },
      { key: 'PORT', label: 'Port', defaultValue: '4444', placeholder: '4444' },
      { key: 'PROFILE', label: 'Profile', defaultValue: 'staged-concept', placeholder: 'staged-concept' },
    ],
    commands: [
      'use lab/payload/staged_architecture_demo',
      'set LISTENER_LAB 198.51.100.5',
      'set PORT 4444',
      'set PROFILE staged-concept',
      'options',
      'run',
    ],
  },
  {
    id: 'tpl-encoding-behavior-drill',
    name: 'Behavioral Encoding Telemetry Drill',
    category: 'payload',
    taskArea: 'Blue-Team EDR',
    difficulty: 'Intermediate',
    tags: ['behavioral', 'encoding', 'logging', 'edr'],
    description:
      'Demonstrates behavioral detection tuning over static signature matching using multi-iteration conceptual profiles.',
    defensiveTip:
      'Enable script block logging, AMSI telemetry, and application allowlisting to detect obfuscated runtime behavior.',
    parameters: [
      { key: 'ITERATIONS', label: 'Iterations', defaultValue: '3', placeholder: '3' },
      { key: 'DETECTION_MODE', label: 'Detection Mode', defaultValue: 'behavioral', placeholder: 'behavioral' },
    ],
    commands: [
      'use lab/payload/encoding_telemetry_demo',
      'set ITERATIONS 3',
      'set DETECTION_MODE behavioral',
      'info',
      'options',
      'run',
    ],
  },
];

export function resolveTemplateCommands(
  template: MacroTemplate,
  paramOverrides?: Record<string, string>,
  selectedIndices?: number[]
): string[] {
  const normalizedOverrides = new Map<string, string>();
  if (paramOverrides) {
    Object.entries(paramOverrides).forEach(([k, v]) => {
      const clean = v.trim();
      if (clean && clean.length <= 64) {
        normalizedOverrides.set(k.toUpperCase(), clean);
      }
    });
  }

  const substituted = template.commands.map((cmd) => {
    const match = cmd.match(/^set\s+([A-Za-z][A-Za-z0-9_]{0,31})\s+(.+)$/i);
    if (!match) return cmd;
    const key = match[1];
    const override = normalizedOverrides.get(key.toUpperCase());
    return override !== undefined ? `set ${key} ${override}` : cmd;
  });

  if (!selectedIndices) return substituted;
  const indexSet = new Set(selectedIndices);
  return substituted.filter((_, idx) => indexSet.has(idx));
}

function loadFavoriteTemplateIds(): string[] {
  try {
    const raw = localStorage.getItem(FAVORITE_TEMPLATES_STORAGE_KEY);
    if (!raw) return ['tpl-http-header-hardening', 'tpl-full-console-triage'];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((id): id is string => typeof id === 'string');
    }
  } catch {
    // ignore storage errors
  }
  return ['tpl-http-header-hardening', 'tpl-full-console-triage'];
}

export interface MetasploitTemplateLibraryProps {
  activeCategory: MsfCategoryId;
  isMacroFormOpen: boolean;
  isTemplateSaved: (template: MacroTemplate, resolvedCommands?: string[]) => boolean;
  onAddTemplateToSaved: (template: MacroTemplate, resolvedCommands?: string[]) => void;
  onAddAllFilteredTemplates: (templates: MacroTemplate[]) => void;
  onInsertIntoEditor: (
    template: MacroTemplate,
    mode: 'replace' | 'append' | 'cursor',
    resolvedCommands?: string[]
  ) => void;
  onInsertSingleCommand: (command: string, target: 'editor' | 'prompt') => void;
  onRunTemplateNow: (template: MacroTemplate, resolvedCommands?: string[]) => void;
}

export default function MetasploitTemplateLibrary({
  isMacroFormOpen,
  isTemplateSaved,
  onAddTemplateToSaved,
  onAddAllFilteredTemplates,
  onInsertIntoEditor,
  onInsertSingleCommand,
  onRunTemplateNow,
}: MetasploitTemplateLibraryProps) {
  const [categoryFilter, setCategoryFilter] = useState<MacroScopeId>('all');
  const [difficultyFilter, setDifficultyFilter] = useState<'all' | TemplateDifficulty>('all');
  const [favoritesOnly, setFavoritesOnly] = useState(false);
  const [sortOrder, setSortOrder] = useState<TemplateSortOrder>('featured');
  const [searchQuery, setSearchQuery] = useState('');
  const [favoriteIds, setFavoriteIds] = useState<string[]>(loadFavoriteTemplateIds);

  // Interactive Inspector & Parameter Customizer state
  const [inspectedTemplateId, setInspectedTemplateId] = useState<string | null>(null);
  const [paramDraftsByTemplate, setParamDraftsByTemplate] = useState<
    Record<string, Record<string, string>>
  >({});
  const [selectedStepIndicesByTemplate, setSelectedStepIndicesByTemplate] = useState<
    Record<string, number[]>
  >({});
  const [copiedTemplateId, setCopiedTemplateId] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(FAVORITE_TEMPLATES_STORAGE_KEY, JSON.stringify(favoriteIds));
    } catch {
      // ignore storage errors
    }
  }, [favoriteIds]);

  const favoriteIdSet = useMemo(() => new Set(favoriteIds), [favoriteIds]);

  const toggleFavorite = (templateId: string) => {
    setFavoriteIds((prev) =>
      prev.includes(templateId) ? prev.filter((id) => id !== templateId) : [...prev, templateId]
    );
  };

  const inspectedTemplate = useMemo(
    () => MACRO_TEMPLATE_LIBRARY.find((t) => t.id === inspectedTemplateId) || null,
    [inspectedTemplateId]
  );

  const getTemplateParamValues = (template: MacroTemplate): Record<string, string> => {
    const defaults: Record<string, string> = {};
    template.parameters.forEach((p) => {
      defaults[p.key] = p.defaultValue;
    });
    return { ...defaults, ...(paramDraftsByTemplate[template.id] || {}) };
  };

  const getTemplateSelectedIndices = (template: MacroTemplate): number[] => {
    const custom = selectedStepIndicesByTemplate[template.id];
    if (custom) return custom;
    return template.commands.map((_, idx) => idx);
  };

  const handleToggleInspect = (template: MacroTemplate) => {
    setInspectedTemplateId((prev) => (prev === template.id ? null : template.id));
  };

  const handleParamChange = (templateId: string, key: string, value: string) => {
    setParamDraftsByTemplate((prev) => ({
      ...prev,
      [templateId]: {
        ...(prev[templateId] || {}),
        [key]: value,
      },
    }));
  };

  const handleResetTemplateCustomization = (template: MacroTemplate) => {
    setParamDraftsByTemplate((prev) => {
      const next = { ...prev };
      delete next[template.id];
      return next;
    });
    setSelectedStepIndicesByTemplate((prev) => {
      const next = { ...prev };
      delete next[template.id];
      return next;
    });
  };

  const handleToggleStepIndex = (template: MacroTemplate, stepIdx: number) => {
    const current = getTemplateSelectedIndices(template);
    const next = current.includes(stepIdx)
      ? current.filter((i) => i !== stepIdx)
      : [...current, stepIdx].sort((a, b) => a - b);
    setSelectedStepIndicesByTemplate((prev) => ({
      ...prev,
      [template.id]: next,
    }));
  };

  const handleCopyCommands = async (template: MacroTemplate, commands: string[]) => {
    if (commands.length === 0) return;
    try {
      await navigator.clipboard.writeText(commands.join('\n'));
      setCopiedTemplateId(template.id);
      window.setTimeout(() => {
        setCopiedTemplateId((prev) => (prev === template.id ? null : prev));
      }, 1600);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  const filteredTemplates = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = MACRO_TEMPLATE_LIBRARY.filter((tpl) => {
      if (categoryFilter !== 'all' && tpl.category !== categoryFilter) return false;
      if (difficultyFilter !== 'all' && tpl.difficulty !== difficultyFilter) return false;
      if (favoritesOnly && !favoriteIdSet.has(tpl.id)) return false;
      if (!q) return true;
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.taskArea.toLowerCase().includes(q) ||
        tpl.description.toLowerCase().includes(q) ||
        tpl.tags.some((tag) => tag.toLowerCase().includes(q)) ||
        tpl.commands.some((cmd) => cmd.toLowerCase().includes(q))
      );
    });

    return [...list].sort((a, b) => {
      if (sortOrder === 'featured') {
        const favDiff = Number(favoriteIdSet.has(b.id)) - Number(favoriteIdSet.has(a.id));
        if (favDiff !== 0) return favDiff;
        return 0;
      }
      if (sortOrder === 'steps_asc') {
        return a.commands.length - b.commands.length || a.name.localeCompare(b.name);
      }
      if (sortOrder === 'name_asc') {
        return a.name.localeCompare(b.name);
      }
      return a.category.localeCompare(b.category) || a.name.localeCompare(b.name);
    });
  }, [categoryFilter, difficultyFilter, favoritesOnly, favoriteIdSet, searchQuery, sortOrder]);

  const unsavedFilteredTemplates = useMemo(
    () => filteredTemplates.filter((tpl) => !isTemplateSaved(tpl)),
    [filteredTemplates, isTemplateSaved]
  );

  const hasLibraryFilters =
    categoryFilter !== 'all' ||
    difficultyFilter !== 'all' ||
    favoritesOnly ||
    searchQuery.trim().length > 0;

  const resetLibraryFilters = () => {
    setCategoryFilter('all');
    setDifficultyFilter('all');
    setFavoritesOnly(false);
    setSearchQuery('');
  };

  const getDifficultyStyle = (level: TemplateDifficulty) => {
    if (level === 'Advanced') {
      return 'text-amber-700 dark:text-amber-300 bg-amber-500/10 border-amber-500/25';
    }
    if (level === 'Intermediate') {
      return 'text-sky-700 dark:text-sky-300 bg-sky-500/10 border-sky-500/25';
    }
    return 'text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 border-emerald-500/25';
  };

  const inspectedResolvedCommands = inspectedTemplate
    ? resolveTemplateCommands(
        inspectedTemplate,
        getTemplateParamValues(inspectedTemplate),
        getTemplateSelectedIndices(inspectedTemplate)
      )
    : [];

  return (
    <div
      data-testid="msf-template-library-panel"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5"
    >
      {/* Header & Category / Bulk Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 inline-flex items-center gap-2">
              <Library size={15} className="text-emerald-500" />
              Template Library
            </h3>
            <span className="text-xs font-mono tabular-nums text-zinc-500">
              · {MACRO_TEMPLATE_LIBRARY.length} pre-defined security tasks
            </span>
            <span className="text-xs font-mono tabular-nums text-zinc-400">
              · {favoriteIds.length} pinned
            </span>
          </div>
          <p className="text-xs text-zinc-500 dark:text-zinc-400">
            Configure parameters, preview command blocks, run directly in the simulator, or insert full and partial sequences into the Macro Editor.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Filter template library by category"
            className="inline-flex flex-wrap items-center p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs"
          >
            {(['all', 'exploit', 'payload', 'auxiliary', 'msfconsole'] as MacroScopeId[]).map(
              (scope) => {
                const isActive = categoryFilter === scope;
                return (
                  <button
                    key={scope}
                    type="button"
                    data-testid={`msf-template-filter-${scope}`}
                    aria-pressed={isActive}
                    onClick={() => setCategoryFilter(scope)}
                    className={clsx(
                      'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap',
                      isActive
                        ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                    )}
                  >
                    {SCOPE_LABELS[scope]}
                  </button>
                );
              }
            )}
          </div>

          {unsavedFilteredTemplates.length > 0 && (
            <button
              type="button"
              data-testid="msf-add-all-templates-btn"
              onClick={() => onAddAllFilteredTemplates(unsavedFilteredTemplates)}
              className="px-3 py-1.5 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Plus size={13} />
              Add All ({unsavedFilteredTemplates.length})
            </button>
          )}
        </div>
      </div>

      {/* Search, Difficulty Filter, Pinned Filter, & Sort Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search templates by task, tag, command, or module..."
            data-testid="msf-template-search-input"
            aria-label="Search macro template library"
            className="w-full pl-9 pr-8 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="Clear template search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            data-testid="msf-template-favorites-filter"
            aria-pressed={favoritesOnly}
            onClick={() => setFavoritesOnly((prev) => !prev)}
            className={clsx(
              'px-2.5 py-1.5 rounded-xl border font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              favoritesOnly
                ? 'bg-amber-500/15 border-amber-500/40 text-amber-700 dark:text-amber-300'
                : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800'
            )}
          >
            <Star size={12} className={favoritesOnly ? 'fill-current' : ''} />
            <span>Pinned</span>
            <span className="font-mono tabular-nums text-[10px] opacity-80">
              ({favoriteIds.length})
            </span>
          </button>

          <select
            aria-label="Filter templates by difficulty"
            data-testid="msf-template-difficulty-select"
            value={difficultyFilter}
            onChange={(e) => setDifficultyFilter(e.target.value as 'all' | TemplateDifficulty)}
            className="px-2.5 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-300 focus:outline-none focus:border-emerald-500"
          >
            <option value="all">All Levels</option>
            <option value="Baseline">Baseline</option>
            <option value="Intermediate">Intermediate</option>
            <option value="Advanced">Advanced</option>
          </select>

          <select
            aria-label="Sort templates"
            data-testid="msf-template-sort-select"
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value as TemplateSortOrder)}
            className="px-2.5 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-300 focus:outline-none focus:border-emerald-500"
          >
            <option value="featured">Pinned First</option>
            <option value="name_asc">Name (A–Z)</option>
            <option value="steps_asc">Shortest First</option>
            <option value="category">Category</option>
          </select>

          {hasLibraryFilters && (
            <button
              type="button"
              data-testid="msf-template-reset-filters-btn"
              onClick={resetLibraryFilters}
              className="px-2.5 py-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-1 font-medium whitespace-nowrap"
            >
              <RotateCcw size={11} />
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Inline Template Inspector & Parameter Customizer Drawer */}
      {inspectedTemplate && (
        <div
          data-testid="msf-template-inspector"
          className="rounded-2xl border border-emerald-500/35 bg-zinc-50/90 dark:bg-zinc-950/85 p-5 space-y-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
                  Template Inspector &amp; Parameter Builder
                </span>
                <span
                  className={clsx(
                    'px-2 py-0.5 rounded-md border text-[10px] font-semibold',
                    getDifficultyStyle(inspectedTemplate.difficulty)
                  )}
                >
                  {inspectedTemplate.difficulty}
                </span>
              </div>
              <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                {inspectedTemplate.name}
              </h4>
              <p className="text-xs text-zinc-600 dark:text-zinc-400 max-w-2xl">
                {inspectedTemplate.description}
              </p>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                data-testid="msf-inspector-reset-btn"
                onClick={() => handleResetTemplateCustomization(inspectedTemplate)}
                className="px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-medium text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 inline-flex items-center gap-1 whitespace-nowrap"
              >
                <RotateCcw size={11} />
                Reset Defaults
              </button>
              <button
                type="button"
                aria-label="Close template inspector"
                onClick={() => setInspectedTemplateId(null)}
                className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/60 dark:hover:bg-zinc-800"
              >
                <X size={14} />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Parameter Inputs */}
            <div className="lg:col-span-5 space-y-3">
              <div className="text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
                <SlidersHorizontal size={12} className="text-emerald-500" />
                Live Parameter Overrides
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-2.5">
                {inspectedTemplate.parameters.map((param) => {
                  const val = getTemplateParamValues(inspectedTemplate)[param.key] ?? param.defaultValue;
                  return (
                    <label key={param.key} className="block space-y-1">
                      <span className="flex items-center justify-between text-[11px] text-zinc-500 dark:text-zinc-400">
                        <span className="font-medium">{param.label}</span>
                        <span className="font-mono text-[10px] text-zinc-400">{param.key}</span>
                      </span>
                      <input
                        type="text"
                        data-testid={`msf-inspector-param-${param.key}`}
                        value={val}
                        onChange={(e) =>
                          handleParamChange(inspectedTemplate.id, param.key, e.target.value)
                        }
                        placeholder={param.placeholder}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 font-mono text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                      />
                    </label>
                  );
                })}
              </div>
              <div className="p-2.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed">
                <span className="font-semibold text-zinc-800 dark:text-zinc-200">Defensive Focus: </span>
                {inspectedTemplate.defensiveTip}
              </div>
            </div>

            {/* Selectable Command Steps Preview */}
            <div className="lg:col-span-7 space-y-2.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-zinc-700 dark:text-zinc-300">
                  Select Steps to Insert ({inspectedResolvedCommands.length} of{' '}
                  {inspectedTemplate.commands.length})
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedStepIndicesByTemplate((prev) => ({
                        ...prev,
                        [inspectedTemplate.id]: inspectedTemplate.commands.map((_, idx) => idx),
                      }))
                    }
                    className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
                  >
                    Select all
                  </button>
                  <button
                    type="button"
                    data-testid="msf-inspector-copy-btn"
                    onClick={() =>
                      handleCopyCommands(inspectedTemplate, inspectedResolvedCommands)
                    }
                    disabled={inspectedResolvedCommands.length === 0}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 disabled:opacity-40"
                  >
                    {copiedTemplateId === inspectedTemplate.id ? (
                      <>
                        <Check size={11} className="text-emerald-500" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy size={11} />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="rounded-xl bg-zinc-950 border border-zinc-800 divide-y divide-zinc-800/80 font-mono text-xs overflow-hidden">
                {resolveTemplateCommands(
                  inspectedTemplate,
                  getTemplateParamValues(inspectedTemplate)
                ).map((resolvedCmd, idx) => {
                  const selectedIndices = getTemplateSelectedIndices(inspectedTemplate);
                  const isStepChecked = selectedIndices.includes(idx);
                  return (
                    <div
                      key={`${inspectedTemplate.id}-step-${idx}`}
                      className={clsx(
                        'flex items-center justify-between gap-2 px-3 py-1.5 transition-colors',
                        isStepChecked ? 'bg-emerald-500/5' : 'opacity-45'
                      )}
                    >
                      <label className="flex items-center gap-2.5 min-w-0 flex-1 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={isStepChecked}
                          data-testid={`msf-inspector-step-checkbox-${idx}`}
                          onChange={() => handleToggleStepIndex(inspectedTemplate, idx)}
                          className="w-3.5 h-3.5 rounded border-zinc-600 accent-emerald-500 cursor-pointer shrink-0"
                        />
                        <span className="text-zinc-600 tabular-nums select-none w-4 text-right">
                          {idx + 1}.
                        </span>
                        <span className="text-emerald-300 truncate">{resolvedCmd}</span>
                      </label>

                      <button
                        type="button"
                        data-testid={`msf-inspector-step-insert-${idx}`}
                        onClick={() =>
                          onInsertSingleCommand(
                            resolvedCmd,
                            isMacroFormOpen ? 'editor' : 'prompt'
                          )
                        }
                        title={
                          isMacroFormOpen
                            ? 'Insert this command at cursor in Macro Editor'
                            : 'Load this command into the console prompt'
                        }
                        className="px-2 py-0.5 rounded-md text-[10px] font-sans font-medium bg-zinc-800 hover:bg-emerald-600 text-zinc-300 hover:text-white transition-colors whitespace-nowrap shrink-0"
                      >
                        {isMacroFormOpen ? 'Insert Line' : 'To Prompt'}
                      </button>
                    </div>
                  );
                })}
              </div>

              {/* Insertion Mode Action Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    data-testid="msf-inspector-insert-cursor-btn"
                    disabled={inspectedResolvedCommands.length === 0}
                    onClick={() =>
                      onInsertIntoEditor(inspectedTemplate, 'cursor', inspectedResolvedCommands)
                    }
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                  >
                    <CornerDownRight size={12} />
                    Insert at Cursor
                  </button>
                  <button
                    type="button"
                    data-testid="msf-inspector-append-btn"
                    disabled={inspectedResolvedCommands.length === 0}
                    onClick={() =>
                      onInsertIntoEditor(inspectedTemplate, 'append', inspectedResolvedCommands)
                    }
                    className="px-3 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-40 text-zinc-800 dark:text-zinc-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                  >
                    <ArrowDownToLine size={12} />
                    Append to Editor
                  </button>
                  <button
                    type="button"
                    data-testid="msf-inspector-replace-btn"
                    disabled={inspectedResolvedCommands.length === 0}
                    onClick={() =>
                      onInsertIntoEditor(inspectedTemplate, 'replace', inspectedResolvedCommands)
                    }
                    className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-40 text-zinc-600 dark:text-zinc-300 text-xs font-medium transition-colors whitespace-nowrap"
                  >
                    Replace Editor
                  </button>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    data-testid="msf-inspector-run-btn"
                    disabled={inspectedResolvedCommands.length === 0}
                    onClick={() =>
                      onRunTemplateNow(inspectedTemplate, inspectedResolvedCommands)
                    }
                    className="px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 hover:bg-zinc-800 dark:hover:bg-zinc-200 disabled:opacity-40 text-white dark:text-zinc-950 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                  >
                    <Play size={11} />
                    Run Now
                  </button>
                  <button
                    type="button"
                    data-testid="msf-inspector-save-btn"
                    disabled={inspectedResolvedCommands.length === 0}
                    onClick={() =>
                      onAddTemplateToSaved(inspectedTemplate, inspectedResolvedCommands)
                    }
                    className="px-3 py-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 disabled:opacity-40 text-emerald-700 dark:text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                  >
                    <Plus size={12} />
                    Save Configured
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Template Cards Grid */}
      {filteredTemplates.length === 0 ? (
        <div className="p-8 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
          <p className="text-xs text-zinc-500 dark:text-zinc-400">
            No security task templates match your current filter.
          </p>
          <button
            type="button"
            onClick={resetLibraryFilters}
            className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {filteredTemplates.map((template) => {
            const resolvedCommands = resolveTemplateCommands(
              template,
              getTemplateParamValues(template),
              getTemplateSelectedIndices(template)
            );
            const isAlreadySaved = isTemplateSaved(template, resolvedCommands);
            const isFavorited = favoriteIdSet.has(template.id);
            const isInspected = inspectedTemplateId === template.id;

            return (
              <div
                key={template.id}
                data-testid={`msf-template-card-${template.id}`}
                className={clsx(
                  'p-4 rounded-xl border flex flex-col justify-between gap-3 transition-colors',
                  isInspected
                    ? 'bg-emerald-500/8 border-emerald-500/50 ring-1 ring-emerald-500/25'
                    : isAlreadySaved
                    ? 'bg-emerald-500/5 border-emerald-500/30'
                    : 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                )}
              >
                <div className="space-y-2.5 min-w-0">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {template.name}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 font-mono tabular-nums">
                        <span>{template.taskArea}</span>
                        <span aria-hidden="true">·</span>
                        <span>{SCOPE_LABELS[template.category]}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          {resolvedCommands.length} step{resolvedCommands.length === 1 ? '' : 's'}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-1 shrink-0">
                      <span
                        className={clsx(
                          'px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap',
                          getDifficultyStyle(template.difficulty)
                        )}
                      >
                        {template.difficulty}
                      </span>
                      <button
                        type="button"
                        data-testid={`msf-template-fav-${template.id}`}
                        aria-pressed={isFavorited}
                        aria-label={isFavorited ? `Unpin ${template.name}` : `Pin ${template.name}`}
                        onClick={() => toggleFavorite(template.id)}
                        className={clsx(
                          'p-1 rounded-md transition-colors',
                          isFavorited
                            ? 'text-amber-500 hover:bg-amber-500/10'
                            : 'text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/60 dark:hover:bg-zinc-800'
                        )}
                      >
                        <Star size={12} className={isFavorited ? 'fill-current' : ''} />
                      </button>
                    </div>
                  </div>

                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
                    {template.description}
                  </p>

                  {/* Interactive Command Preview Block */}
                  <div className="px-2.5 py-2 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-300 space-y-0.5 max-h-28 overflow-y-auto">
                    {resolvedCommands.map((cmd, idx) => (
                      <div
                        key={`${template.id}-cmd-${idx}`}
                        className="group flex items-center justify-between gap-1.5"
                      >
                        <div className="truncate min-w-0">
                          <span className="text-zinc-600 select-none mr-1.5 tabular-nums">
                            {idx + 1}.
                          </span>
                          <span className="text-emerald-300">{cmd}</span>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            onInsertSingleCommand(cmd, isMacroFormOpen ? 'editor' : 'prompt')
                          }
                          title={
                            isMacroFormOpen
                              ? `Insert "${cmd}" into Macro Editor`
                              : `Load "${cmd}" into terminal prompt`
                          }
                          aria-label={`Insert command ${cmd}`}
                          className="opacity-0 group-hover:opacity-100 focus:opacity-100 p-0.5 rounded text-zinc-400 hover:text-emerald-400 transition-opacity shrink-0"
                        >
                          <Terminal size={10} />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Enhanced Action & Content Insertion Controls */}
                <div className="space-y-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        data-testid={`msf-template-inspect-${template.id}`}
                        aria-expanded={isInspected}
                        onClick={() => handleToggleInspect(template)}
                        className={clsx(
                          'px-2 py-1 rounded-lg text-[11px] font-medium border inline-flex items-center gap-1 transition-colors whitespace-nowrap',
                          isInspected
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-700 dark:text-emerald-300'
                            : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                        )}
                      >
                        <SlidersHorizontal size={11} />
                        {isInspected ? 'Inspecting' : 'Configure'}
                      </button>

                      <button
                        type="button"
                        data-testid={`msf-template-append-${template.id}`}
                        onClick={() => onInsertIntoEditor(template, 'append', resolvedCommands)}
                        title="Append commands to Macro Editor"
                        className="px-2 py-1 rounded-lg text-[11px] font-medium border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                      >
                        <ArrowDownToLine size={11} />
                        Append
                      </button>

                      <button
                        type="button"
                        data-testid={`msf-template-run-${template.id}`}
                        onClick={() => onRunTemplateNow(template, resolvedCommands)}
                        title="Execute this template sequence directly in the simulator"
                        className="px-2 py-1 rounded-lg text-[11px] font-medium border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                      >
                        <Play size={10} />
                        Run
                      </button>
                    </div>

                    <button
                      type="button"
                      data-testid={`msf-template-copy-${template.id}`}
                      onClick={() => handleCopyCommands(template, resolvedCommands)}
                      title="Copy commands to clipboard"
                      aria-label={`Copy commands for ${template.name}`}
                      className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors"
                    >
                      {copiedTemplateId === template.id ? (
                        <Check size={12} className="text-emerald-500" />
                      ) : (
                        <Copy size={12} />
                      )}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      data-testid={`msf-customize-template-${template.id}`}
                      onClick={() => onInsertIntoEditor(template, 'replace', resolvedCommands)}
                      className="text-[11px] font-medium text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 transition-colors whitespace-nowrap"
                    >
                      Customize in Editor
                    </button>

                    <button
                      type="button"
                      data-testid={`msf-add-template-${template.id}`}
                      onClick={() => onAddTemplateToSaved(template, resolvedCommands)}
                      disabled={isAlreadySaved}
                      className={clsx(
                        'px-3 py-1.5 rounded-lg text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
                        isAlreadySaved
                          ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 cursor-default'
                          : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                      )}
                    >
                      {isAlreadySaved ? (
                        <>
                          <Check size={12} />
                          Added
                        </>
                      ) : (
                        <>
                          <Plus size={12} />
                          Add to Saved Macros
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
