import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  BookOpen,
  Bookmark,
  Boxes,
  Check,
  CheckCircle2,
  ChevronRight,
  Compass,
  Download,
  Edit3,
  History,
  Info,
  Library,
  Play,
  Plus,
  RotateCcw,
  Save,
  Search,
  Shield,
  ShieldAlert,
  Terminal,
  Trash2,
  Upload,
  X,
  Zap,
} from 'lucide-react';
import { clsx } from 'clsx';

export type MsfCategoryId = 'exploit' | 'payload' | 'auxiliary' | 'msfconsole';
export type MacroScopeId = MsfCategoryId | 'all';

interface SavedMacro {
  id: string;
  name: string;
  category: MacroScopeId;
  description: string;
  commands: string[];
  createdAt: string;
  lastRunAt?: string;
  autoRun?: boolean;
}

const SAVED_MACROS_STORAGE_KEY = 'netsec_msf_saved_macros_v1';

const DEFAULT_SAVED_MACROS: SavedMacro[] = [
  {
    id: 'macro-default-exploit-audit',
    name: 'Quick Patch Readiness Check',
    category: 'exploit',
    description: 'Loads the web misconfiguration lab drill, inspects parameters, and runs a dry-run check.',
    commands: ['use 1', 'options', 'info', 'check'],
    createdAt: '2026-01-01T00:00:00.000Z',
  },
  {
    id: 'macro-default-aux-tls',
    name: 'TLS & Header Audit Sequence',
    category: 'auxiliary',
    description: 'Selects the TLS cipher inspector, sets port 443, reviews options, and runs the audit drill.',
    commands: ['use 2', 'set PORT 443', 'options', 'run'],
    createdAt: '2026-01-01T00:00:00.000Z',
  },
  {
    id: 'macro-default-console-overview',
    name: 'Console Status & Inventory',
    category: 'msfconsole',
    description: 'Displays simulator status, lists all conceptual modules, and loads the first training item.',
    commands: ['status', 'show all', 'use 1', 'info'],
    createdAt: '2026-01-01T00:00:00.000Z',
  },
];

interface MacroTemplate {
  id: string;
  name: string;
  category: MsfCategoryId;
  taskArea: string;
  description: string;
  commands: string[];
}

const MACRO_TEMPLATE_LIBRARY: MacroTemplate[] = [
  {
    id: 'tpl-http-header-hardening',
    name: 'HTTP Security Header Hardening Audit',
    category: 'auxiliary',
    taskArea: 'Web Hardening',
    description:
      'Loads the HTTP header auditor, configures HTTPS port 443 with 8 threads, reviews parameters, and runs the audit.',
    commands: [
      'use lab/auxiliary/scanner_http_headers',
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
    description:
      'Selects the legacy protocol exposure drill, enforces check-only mode with a 10s timeout, and verifies patch status.',
    commands: [
      'use lab/exploit/legacy_protocol_audit',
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
    description:
      'Loads the authentication boundary simulation, targets the API status endpoint over HTTPS, and executes a dry-run check.',
    commands: [
      'use lab/exploit/auth_boundary_review',
      'set PORT 443',
      'set APP_PATH /api/v1/status',
      'options',
      'check',
    ],
  },
  {
    id: 'tpl-service-banner-inventory',
    name: 'Subnet Service Banner Reconciliation',
    category: 'auxiliary',
    taskArea: 'Asset Discovery',
    description:
      'Catalogs exposed SSH, HTTP, and HTTPS service banners across the lab range to reconcile against approved inventory.',
    commands: [
      'use lab/auxiliary/scanner_service_banner',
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
    description:
      'Loads the interactive channel telemetry model over TLS port 8443 with verbose logging to tune IDS and NDR alerts.',
    commands: [
      'use lab/payload/interactive_channel_model',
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
    description:
      'Reviews workspace status, searches TLS modules, loads the TLS cipher inspector with TLS 1.3 minimum, and runs a baseline check.',
    commands: [
      'status',
      'search tls',
      'use lab/auxiliary/scanner_tls_ciphers',
      'set MIN_TLS 1.3',
      'run',
    ],
  },
];

interface SimulatedModuleItem {
  id: string;
  path: string;
  title: string;
  category: Exclude<MsfCategoryId, 'msfconsole'>;
  stage: string;
  platform: string;
  summary: string;
  defensiveNote: string;
  defaultOptions: Record<string, string>;
}

interface TerminalLine {
  id: string;
  kind: 'input' | 'output' | 'info' | 'success' | 'warn';
  text: string;
}

interface CategoryTerminalState {
  lines: TerminalLine[];
  history: string[];
  activeModuleId: string | null;
  options: Record<string, string>;
}

const SIMULATED_MODULES: SimulatedModuleItem[] = [
  // Exploit category (conceptual lab scenarios only)
  {
    id: 'exp-web-config',
    path: 'lab/exploit/web_misconfig_validation',
    title: 'Web Service Misconfiguration Check',
    category: 'exploit',
    stage: 'Verification Simulation',
    platform: 'HTTP / Lab',
    summary:
      'Demonstrates the workflow of selecting a service validation module, setting lab scope options, and verifying patch status before remediation.',
    defensiveNote:
      'Enforce strict server configuration baselines, disable default administrative paths, and monitor WAF anomaly alerts.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.10',
      PORT: '8080',
      TLS: 'true',
      MODE: 'dry-run',
    },
  },
  {
    id: 'exp-service-patch',
    path: 'lab/exploit/legacy_protocol_audit',
    title: 'Legacy Protocol Exposure Drill',
    category: 'exploit',
    stage: 'Patch Readiness Check',
    platform: 'Network / Lab',
    summary:
      'Simulates checking whether an isolated lab host still advertises deprecated protocol versions that require immediate upgrades.',
    defensiveNote:
      'Decommission legacy protocol dialects, apply vendor security updates, and segment internal management interfaces.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.25',
      PORT: '445',
      TIMEOUT: '5s',
      MODE: 'check-only',
    },
  },
  {
    id: 'exp-auth-boundary',
    path: 'lab/exploit/auth_boundary_review',
    title: 'Authentication Boundary Simulation',
    category: 'exploit',
    stage: 'Access Control Drill',
    platform: 'App / Lab',
    summary:
      'Models how an analyst configures parameters and reviews defensive telemetry when auditing session and role boundaries in a test environment.',
    defensiveNote:
      'Verify server-side session validation, rotate signing keys, and alert on unexpected privilege state transitions.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.40',
      PORT: '443',
      APP_PATH: '/api/v1/status',
      MODE: 'dry-run',
    },
  },

  // Payload category (conceptual architecture & telemetry training only)
  {
    id: 'pay-staged-model',
    path: 'lab/payload/staged_architecture_demo',
    title: 'Staged vs. Stageless Architecture Model',
    category: 'payload',
    stage: 'Conceptual Architecture',
    platform: 'Cross-Platform / Lab',
    summary:
      'Explains the structural difference between multi-stage loaders and single-stage artifacts from a blue-team detection perspective.',
    defensiveNote:
      'Monitor outbound anomalous connections, inspect process lineage in EDR, and enforce strict egress allowlisting.',
    defaultOptions: {
      LISTENER_LAB: '198.51.100.5',
      PORT: '4444',
      PROFILE: 'staged-concept',
      LOGGING: 'verbose',
    },
  },
  {
    id: 'pay-session-channel',
    path: 'lab/payload/interactive_channel_model',
    title: 'Interactive Session Channel Overview',
    category: 'payload',
    stage: 'Telemetry Analysis',
    platform: 'Linux / Lab',
    summary:
      'Walks through how interactive post-assessment channels behave in network telemetry so defenders can tune IDS and NDR rules.',
    defensiveNote:
      'Deploy TLS inspection where authorized, baseline regular egress ports, and track long-lived beacon intervals.',
    defaultOptions: {
      LISTENER_LAB: '198.51.100.5',
      PORT: '8443',
      TRANSPORT: 'tls-demo',
      LOGGING: 'verbose',
    },
  },
  {
    id: 'pay-encoding-detection',
    path: 'lab/payload/encoding_telemetry_demo',
    title: 'Encoding & Signature Detection Drill',
    category: 'payload',
    stage: 'Blue-Team Tuning',
    platform: 'Windows / Lab',
    summary:
      'Illustrates why defenders rely on behavioral and memory telemetry rather than static byte signatures alone.',
    defensiveNote:
      'Enable script block logging, behavioral EDR rules, and application allowlisting policies.',
    defaultOptions: {
      FORMAT: 'concept-only',
      ITERATIONS: '1',
      DETECTION_MODE: 'behavioral',
    },
  },

  // Auxiliary category (defensive discovery & verification concepts)
  {
    id: 'aux-http-headers',
    path: 'lab/auxiliary/scanner_http_headers',
    title: 'HTTP Security Header Auditor',
    category: 'auxiliary',
    stage: 'Configuration Audit',
    platform: 'HTTP / Lab',
    summary:
      'Simulates reviewing HSTS, CSP, X-Frame-Options, and server banner disclosures across an isolated lab subnet.',
    defensiveNote:
      'Set strict Content-Security-Policy, HSTS, and remove verbose server version banners from reverse proxies.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.0/28',
      PORT: '443',
      THREADS: '4',
    },
  },
  {
    id: 'aux-tls-cipher',
    path: 'lab/auxiliary/scanner_tls_ciphers',
    title: 'TLS Version & Cipher Suite Inspector',
    category: 'auxiliary',
    stage: 'Cryptography Audit',
    platform: 'TLS / Lab',
    summary:
      'Simulates enumerating negotiated TLS protocol versions and certificate validity windows in a training network.',
    defensiveNote:
      'Disable TLS 1.0/1.1 and weak ciphers; automate certificate renewal and monitor expiration thresholds.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.15',
      PORT: '443',
      MIN_TLS: '1.2',
    },
  },
  {
    id: 'aux-service-banner',
    path: 'lab/auxiliary/scanner_service_banner',
    title: 'Service Inventory & Banner Check',
    category: 'auxiliary',
    stage: 'Asset Discovery',
    platform: 'TCP / Lab',
    summary:
      'Simulates cataloging active service banners in a lab range to compare exposed ports against an approved asset inventory.',
    defensiveNote:
      'Close unused ports at host and perimeter firewalls and reconcile open services continuously.',
    defaultOptions: {
      TARGET_LAB: '192.0.2.10-20',
      PORTS: '22,80,443',
      THREADS: '8',
    },
  },
];

const CATEGORY_TABS: Array<{
  id: MsfCategoryId;
  label: string;
  shortDesc: string;
  promptPrefix: string;
  icon: React.ComponentType<{ size?: number; className?: string }>;
  quickCommands: string[];
}> = [
  {
    id: 'exploit',
    label: 'Exploit',
    shortDesc: 'Conceptual vulnerability validation workflows, scope options, and patch verification.',
    promptPrefix: 'msf-sim(exploit)',
    icon: ShieldAlert,
    quickCommands: ['help', 'list', 'use 1', 'options', 'check', 'clear'],
  },
  {
    id: 'payload',
    label: 'Payload',
    shortDesc: 'Conceptual payload architecture models, transport mechanics, and detection guidance.',
    promptPrefix: 'msf-sim(payload)',
    icon: Boxes,
    quickCommands: ['help', 'list', 'use 1', 'info', 'options', 'run'],
  },
  {
    id: 'auxiliary',
    label: 'Auxiliary',
    shortDesc: 'Simulated service auditing, TLS inspection, and configuration discovery drills.',
    promptPrefix: 'msf-sim(auxiliary)',
    icon: Compass,
    quickCommands: ['help', 'list', 'use 1', 'options', 'run', 'clear'],
  },
  {
    id: 'msfconsole',
    label: 'msfconsole',
    shortDesc: 'Unified interactive CLI simulator spanning Exploit, Payload, and Auxiliary modules.',
    promptPrefix: 'msf6-sim',
    icon: Terminal,
    quickCommands: ['help', 'show all', 'use 1', 'options', 'check', 'status'],
  },
];

function createLine(kind: TerminalLine['kind'], text: string): TerminalLine {
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    kind,
    text,
  };
}

function buildInitialTerminalState(category: MsfCategoryId): CategoryTerminalState {
  const defaultMod =
    category === 'msfconsole'
      ? null
      : SIMULATED_MODULES.find((m) => m.category === category) || null;

  const welcomeLines: TerminalLine[] = [
    createLine(
      'info',
      `Metasploit Interactive CLI Simulator — ${
        category === 'msfconsole' ? 'Unified Console' : `${category.toUpperCase()} Workspace`
      }`
    ),
    createLine(
      'output',
      'Offline training sandbox active. No live network packets or executable artifacts are generated.'
    ),
    createLine(
      'output',
      'Type "help" for available commands, "list" to view modules, or click any module card to load it.'
    ),
  ];

  return {
    lines: welcomeLines,
    history: [],
    activeModuleId: defaultMod ? defaultMod.id : null,
    options: defaultMod ? { ...defaultMod.defaultOptions } : { WORKSPACE: 'training-lab' },
  };
}

function getCategoryPromptLabel(cat: MsfCategoryId, mod: SimulatedModuleItem | null): string {
  const base = CATEGORY_TABS.find((t) => t.id === cat)?.promptPrefix || 'msf6-sim';
  if (!mod) return `${base} >`;
  const shortName = mod.path.split('/').pop() || mod.id;
  return `${base} [${shortName}] >`;
}

function applySimulatedCommand(
  state: CategoryTerminalState,
  rawCmd: string,
  targetCategory: MsfCategoryId
): CategoryTerminalState {
  const trimmed = rawCmd.trim();
  if (!trimmed) return state;

  const currentMod = SIMULATED_MODULES.find((m) => m.id === state.activeModuleId) || null;
  const availableMods =
    targetCategory === 'msfconsole'
      ? SIMULATED_MODULES
      : SIMULATED_MODULES.filter((m) => m.category === targetCategory);

  const prompt = getCategoryPromptLabel(targetCategory, currentMod);
  const nextLines: TerminalLine[] = [...state.lines, createLine('input', `${prompt} ${trimmed}`)];
  const nextHistory = [trimmed, ...state.history.filter((h) => h !== trimmed)].slice(0, 30);

  let nextModuleId = state.activeModuleId;
  let nextOptions = { ...state.options };

  const parts = trimmed.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const args = parts.slice(1);

  if (cmd === 'clear' || cmd === 'cls') {
    return {
      ...state,
      lines: [createLine('info', 'Terminal buffer cleared. Type "help" for available commands.')],
      history: nextHistory,
    };
  }

  if (cmd === 'help' || cmd === '?') {
    nextLines.push(
      createLine('info', 'Available Simulated CLI Commands:'),
      createLine('output', '  help                 Show command reference for this workspace'),
      createLine('output', '  list | show [all]    List available conceptual modules in this category'),
      createLine('output', '  search <keyword>     Filter simulated modules by path, title, or platform'),
      createLine('output', '  use <index|path>     Load a module into the current simulated context'),
      createLine('output', '  info                 Inspect active module overview and defensive notes'),
      createLine('output', '  options              Display current simulated module parameters'),
      createLine('output', '  set <KEY> <VALUE>    Update a parameter value inside the sandbox'),
      createLine('output', '  unset <KEY>          Clear a parameter value'),
      createLine('output', '  check                Run a non-destructive simulated readiness check'),
      createLine('output', '  run                  Execute the dry-run workflow simulation'),
      createLine('output', '  back                 Unload the active module from context'),
      createLine('output', '  status               Display active simulator workspace summary'),
      createLine('output', '  clear                Clear terminal output')
    );
  } else if (cmd === 'list' || cmd === 'show') {
    const sub = (args[0] || '').toLowerCase();
    if (sub === 'options') {
      nextLines.push(createLine('info', 'Current Simulated Options:'));
      const entries = Object.entries(nextOptions);
      if (entries.length === 0) {
        nextLines.push(createLine('output', '  (no options set)'));
      } else {
        entries.forEach(([k, v]) => {
          nextLines.push(createLine('output', `  ${k.padEnd(18, ' ')} ${v}`));
        });
      }
    } else {
      const subset =
        sub === 'exploits' || sub === 'exploit'
          ? SIMULATED_MODULES.filter((m) => m.category === 'exploit')
          : sub === 'payloads' || sub === 'payload'
          ? SIMULATED_MODULES.filter((m) => m.category === 'payload')
          : sub === 'auxiliary'
          ? SIMULATED_MODULES.filter((m) => m.category === 'auxiliary')
          : availableMods;
      nextLines.push(
        createLine(
          'info',
          `Simulated Modules (${subset.length}) — use "use <number>" or "use <path>" to load:`
        )
      );
      subset.forEach((m, idx) => {
        nextLines.push(
          createLine(
            'output',
            `  [${idx + 1}] ${m.path.padEnd(42, ' ')} (${m.platform}) — ${m.title}`
          )
        );
      });
    }
  } else if (cmd === 'search') {
    const term = args.join(' ').toLowerCase();
    if (!term) {
      nextLines.push(createLine('warn', 'Usage: search <keyword> (e.g. "search tls" or "search web")'));
    } else {
      const matches = availableMods.filter(
        (m) =>
          m.path.toLowerCase().includes(term) ||
          m.title.toLowerCase().includes(term) ||
          m.summary.toLowerCase().includes(term) ||
          m.platform.toLowerCase().includes(term)
      );
      if (matches.length === 0) {
        nextLines.push(createLine('warn', `No simulated modules matched "${term}".`));
      } else {
        nextLines.push(createLine('info', `Matched ${matches.length} module(s) for "${term}":`));
        matches.forEach((m, idx) => {
          nextLines.push(createLine('output', `  [${idx + 1}] ${m.path} — ${m.title}`));
        });
      }
    }
  } else if (cmd === 'use' || cmd === 'select') {
    const target = args.join(' ').trim();
    if (!target) {
      nextLines.push(createLine('warn', 'Usage: use <number|module_path> (run "list" to see options)'));
    } else {
      const numericIdx = Number(target);
      let found: SimulatedModuleItem | undefined;
      if (Number.isInteger(numericIdx) && numericIdx >= 1 && numericIdx <= availableMods.length) {
        found = availableMods[numericIdx - 1];
      } else {
        const lower = target.toLowerCase();
        found =
          availableMods.find((m) => m.path.toLowerCase() === lower || m.id.toLowerCase() === lower) ||
          availableMods.find((m) => m.path.toLowerCase().includes(lower));
      }
      if (!found) {
        nextLines.push(createLine('warn', `Module "${target}" not found in this workspace.`));
      } else {
        nextModuleId = found.id;
        nextOptions = { ...found.defaultOptions };
        nextLines.push(
          createLine('success', `Loaded module: ${found.path}`),
          createLine('output', `  Title: ${found.title} (${found.stage})`),
          createLine('output', '  Run "options" to review parameters or "info" for defensive context.')
        );
      }
    }
  } else if (cmd === 'back') {
    nextModuleId = null;
    nextOptions = { WORKSPACE: 'training-lab' };
    nextLines.push(createLine('info', 'Returned to base workspace context.'));
  } else if (cmd === 'info') {
    if (!currentMod) {
      nextLines.push(createLine('warn', 'No module loaded. Run "list" then "use 1" to inspect a module.'));
    } else {
      nextLines.push(
        createLine('info', `Module Info — ${currentMod.title}`),
        createLine('output', `  Path:       ${currentMod.path}`),
        createLine('output', `  Category:   ${currentMod.category}`),
        createLine('output', `  Stage:      ${currentMod.stage}`),
        createLine('output', `  Platform:   ${currentMod.platform}`),
        createLine('output', `  Overview:   ${currentMod.summary}`),
        createLine('success', `  Defense:    ${currentMod.defensiveNote}`)
      );
    }
  } else if (cmd === 'options') {
    nextLines.push(
      createLine(
        'info',
        currentMod ? `Simulated Options for ${currentMod.path}:` : 'Workspace Options:'
      )
    );
    const entries = Object.entries(nextOptions);
    if (entries.length === 0) {
      nextLines.push(createLine('output', '  (no parameters configured)'));
    } else {
      entries.forEach(([k, v]) => {
        nextLines.push(createLine('output', `  ${k.padEnd(18, ' ')} ${v}`));
      });
    }
  } else if (cmd === 'set') {
    if (args.length < 2) {
      nextLines.push(createLine('warn', 'Usage: set <KEY> <VALUE> (e.g. "set PORT 8443")'));
    } else {
      const key = args[0].toUpperCase().replace(/[^A-Z0-9_]/g, '');
      const val = args.slice(1).join(' ').slice(0, 64);
      if (!key) {
        nextLines.push(createLine('warn', 'Invalid option name. Use alphanumeric keys such as PORT or MODE.'));
      } else {
        nextOptions[key] = val;
        nextLines.push(createLine('success', `${key} => ${val}`));
      }
    }
  } else if (cmd === 'unset') {
    const key = (args[0] || '').toUpperCase();
    if (!key || !(key in nextOptions)) {
      nextLines.push(createLine('warn', `Option "${key || ''}" is not currently set.`));
    } else {
      delete nextOptions[key];
      nextLines.push(createLine('info', `Unset option ${key}.`));
    }
  } else if (cmd === 'status' || cmd === 'workspace') {
    nextLines.push(
      createLine('info', 'Simulator Workspace Status:'),
      createLine('output', '  Mode:           Offline Training Simulation (Zero live network traffic)'),
      createLine('output', `  Active Tab:     ${targetCategory}`),
      createLine('output', `  Loaded Module:  ${currentMod ? currentMod.path : 'None'}`),
      createLine('output', `  Catalog Size:   ${availableMods.length} conceptual modules`)
    );
  } else if (cmd === 'check' || cmd === 'run') {
    if (!currentMod) {
      nextLines.push(
        createLine('warn', 'No module selected. Run "use 1" first to run a dry-run simulation.')
      );
    } else {
      const timestamp = new Date().toLocaleTimeString([], { hour12: false });
      const targetLabel =
        nextOptions.TARGET_LAB || nextOptions.LISTENER_LAB || nextOptions.FORMAT || 'lab-sandbox';
      nextLines.push(
        createLine(
          'info',
          `[${timestamp}] Starting ${cmd === 'check' ? 'readiness check' : 'dry-run simulation'} for ${currentMod.path}`
        ),
        createLine('output', `  [1/3] Validating sandbox parameters -> scope=${targetLabel}`),
        createLine(
          'output',
          `  [2/3] Simulating ${currentMod.stage.toLowerCase()} phase (offline mock — no external hosts contacted)`
        ),
        createLine(
          'success',
          `  [3/3] Completed dry-run. Defensive recommendation: ${currentMod.defensiveNote}`
        )
      );
    }
  } else {
    nextLines.push(
      createLine(
        'warn',
        `Unknown command "${cmd}". Type "help" to view supported simulator commands.`
      )
    );
  }

  return {
    ...state,
    lines: nextLines.slice(-140),
    history: nextHistory,
    activeModuleId: nextModuleId,
    options: nextOptions,
  };
}

function loadSavedMacros(): SavedMacro[] {
  try {
    const raw = localStorage.getItem(SAVED_MACROS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter(
          (item): item is SavedMacro =>
            Boolean(
              item &&
                typeof item.id === 'string' &&
                typeof item.name === 'string' &&
                Array.isArray(item.commands) &&
                item.commands.length > 0
            )
        );
      }
    }
  } catch {
    // ignore storage read errors
  }
  return DEFAULT_SAVED_MACROS;
}

const VALID_MACRO_SCOPES: ReadonlySet<MacroScopeId> = new Set([
  'all',
  'exploit',
  'payload',
  'auxiliary',
  'msfconsole',
]);

const MAX_IMPORT_FILE_BYTES = 512 * 1024;
const MAX_IMPORT_MACROS = 100;

interface ParsedMacroImportResult {
  macros: SavedMacro[];
  skippedCount: number;
  error?: string;
}

const MAX_MACRO_COMMANDS = 20;

const ZERO_ARG_COMMANDS: ReadonlySet<string> = new Set([
  'help',
  '?',
  'clear',
  'cls',
  'back',
  'info',
  'options',
  'status',
  'workspace',
  'check',
  'run',
]);

const VALID_SHOW_SUBCOMMANDS: ReadonlySet<string> = new Set([
  'all',
  'options',
  'exploit',
  'exploits',
  'payload',
  'payloads',
  'auxiliary',
]);

const DISALLOWED_SHELL_OPERATORS_RE = /(?:&&|\|\||[;|`]|(?:\$\())/;
const OPTION_KEY_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}$/;
const MODULE_TARGET_RE = /^[A-Za-z0-9_./-]+$/;

interface MacroCommandValidationIssue {
  lineNumber: number;
  command: string;
  message: string;
}

interface MacroCommandValidationResult {
  commands: string[];
  issues: MacroCommandValidationIssue[];
  isValid: boolean;
}

function validateMacroCommandLine(
  trimmedLine: string,
  lineNumber: number,
  targetScope: MacroScopeId
): MacroCommandValidationIssue | null {
  if (trimmedLine.length > 240) {
    return {
      lineNumber,
      command: trimmedLine.slice(0, 48) + '...',
      message: 'Command exceeds the 240-character limit.',
    };
  }

  if (DISALLOWED_SHELL_OPERATORS_RE.test(trimmedLine)) {
    return {
      lineNumber,
      command: trimmedLine,
      message: 'Put each command on its own line; shell chaining operators (;, |, &&) are not supported.',
    };
  }

  const parts = trimmedLine.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const args = parts.slice(1);

  if (ZERO_ARG_COMMANDS.has(cmd)) {
    if (args.length > 0) {
      return {
        lineNumber,
        command: trimmedLine,
        message: `"${cmd}" does not accept arguments.`,
      };
    }
    return null;
  }

  if (cmd === 'list' || cmd === 'show') {
    if (args.length === 0) return null;
    if (args.length === 1 && VALID_SHOW_SUBCOMMANDS.has(args[0].toLowerCase())) {
      return null;
    }
    return {
      lineNumber,
      command: trimmedLine,
      message: 'Usage: list | show [all|options|exploits|payloads|auxiliary].',
    };
  }

  if (cmd === 'search') {
    if (args.length === 0) {
      return {
        lineNumber,
        command: trimmedLine,
        message: 'Usage: search <keyword> (e.g. "search tls").',
      };
    }
    return null;
  }

  if (cmd === 'use' || cmd === 'select') {
    if (args.length !== 1) {
      return {
        lineNumber,
        command: trimmedLine,
        message: 'Usage: use <number|module_path> (e.g. "use 1" or "use lab/exploit/web_misconfig_validation").',
      };
    }
    const target = args[0];
    const catalog =
      targetScope === 'all' || targetScope === 'msfconsole'
        ? SIMULATED_MODULES
        : SIMULATED_MODULES.filter((m) => m.category === targetScope);

    if (/^-?\d+$/.test(target)) {
      const idx = Number(target);
      if (!Number.isInteger(idx) || idx < 1 || idx > catalog.length) {
        return {
          lineNumber,
          command: trimmedLine,
          message: `Module index "${target}" is out of range for ${MACRO_SCOPE_LABELS[targetScope]} (valid: 1–${catalog.length}).`,
        };
      }
      return null;
    }

    if (!MODULE_TARGET_RE.test(target)) {
      return {
        lineNumber,
        command: trimmedLine,
        message: `Invalid module reference "${target}". Use a module number or path.`,
      };
    }

    const lower = target.toLowerCase();
    const matched = catalog.some(
      (m) =>
        m.path.toLowerCase() === lower ||
        m.id.toLowerCase() === lower ||
        m.path.toLowerCase().includes(lower)
    );
    if (!matched) {
      return {
        lineNumber,
        command: trimmedLine,
        message: `No simulated module matches "${target}" in ${MACRO_SCOPE_LABELS[targetScope]}.`,
      };
    }
    return null;
  }

  if (cmd === 'set') {
    if (args.length < 2) {
      return {
        lineNumber,
        command: trimmedLine,
        message: 'Usage: set <KEY> <VALUE> (e.g. "set PORT 8443").',
      };
    }
    const key = args[0];
    if (!OPTION_KEY_RE.test(key)) {
      return {
        lineNumber,
        command: trimmedLine,
        message: `Invalid option key "${key}". Use letters, numbers, and underscores starting with a letter (e.g. PORT, TARGET_LAB).`,
      };
    }
    const value = args.slice(1).join(' ');
    if (value.length > 64) {
      return {
        lineNumber,
        command: trimmedLine,
        message: `Value for "${key}" exceeds 64 characters.`,
      };
    }
    return null;
  }

  if (cmd === 'unset') {
    if (args.length !== 1 || !OPTION_KEY_RE.test(args[0])) {
      return {
        lineNumber,
        command: trimmedLine,
        message: 'Usage: unset <KEY> (e.g. "unset PORT").',
      };
    }
    return null;
  }

  return {
    lineNumber,
    command: trimmedLine,
    message: `Unknown command "${parts[0]}". Supported: help, list, show, search, use, info, options, set, unset, check, run, back, status, clear.`,
  };
}

function validateMacroCommands(
  rawInput: string,
  targetScope: MacroScopeId
): MacroCommandValidationResult {
  const rawLines = rawInput.split(/\r?\n/);
  const commands: string[] = [];
  const issues: MacroCommandValidationIssue[] = [];

  rawLines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const lineNumber = idx + 1;
    commands.push(trimmed);
    if (commands.length > MAX_MACRO_COMMANDS) {
      if (commands.length === MAX_MACRO_COMMANDS + 1) {
        issues.push({
          lineNumber,
          command: trimmed,
          message: `Maximum of ${MAX_MACRO_COMMANDS} commands per macro exceeded.`,
        });
      }
      return;
    }
    const issue = validateMacroCommandLine(trimmed, lineNumber, targetScope);
    if (issue) {
      issues.push(issue);
    }
  });

  return {
    commands: commands.slice(0, MAX_MACRO_COMMANDS),
    issues,
    isValid: commands.length > 0 && issues.length === 0,
  };
}

function normalizeImportedMacro(raw: unknown, index: number): SavedMacro | null {
  if (!raw || typeof raw !== 'object') return null;
  const candidate = raw as Record<string, unknown>;

  const rawName = typeof candidate.name === 'string' ? candidate.name.trim() : '';
  if (!rawName) return null;
  const name = rawName.slice(0, 80);

  let rawCommands: string[] = [];
  if (Array.isArray(candidate.commands)) {
    rawCommands = candidate.commands
      .filter((c): c is string => typeof c === 'string')
      .map((c) => c.trim())
      .filter((c) => c.length > 0 && !c.startsWith('#'));
  } else if (typeof candidate.commands === 'string') {
    rawCommands = candidate.commands
      .split(/\r?\n/)
      .map((c) => c.trim())
      .filter((c) => c.length > 0 && !c.startsWith('#'));
  }

  if (rawCommands.length === 0 || rawCommands.length > MAX_MACRO_COMMANDS) return null;

  const rawCategory =
    typeof candidate.category === 'string' ? (candidate.category.trim().toLowerCase() as MacroScopeId) : 'all';
  const category: MacroScopeId = VALID_MACRO_SCOPES.has(rawCategory) ? rawCategory : 'all';

  const validation = validateMacroCommands(rawCommands.join('\n'), category);
  if (!validation.isValid) return null;

  const description =
    typeof candidate.description === 'string' ? candidate.description.trim().slice(0, 240) : '';

  const rawId =
    typeof candidate.id === 'string' && candidate.id.trim().length > 0
      ? candidate.id.trim().slice(0, 80)
      : `macro-import-${Date.now()}-${index}-${Math.random().toString(36).slice(2, 6)}`;

  const createdAt =
    typeof candidate.createdAt === 'string' && !Number.isNaN(Date.parse(candidate.createdAt))
      ? candidate.createdAt
      : new Date().toISOString();

  const lastRunAt =
    typeof candidate.lastRunAt === 'string' && !Number.isNaN(Date.parse(candidate.lastRunAt))
      ? candidate.lastRunAt
      : undefined;

  const autoRun = candidate.autoRun === true;

  return {
    id: rawId,
    name,
    category,
    description,
    commands: validation.commands,
    createdAt,
    ...(lastRunAt ? { lastRunAt } : {}),
    ...(autoRun ? { autoRun: true } : {}),
  };
}

function parseImportedMacrosJson(rawText: string): ParsedMacroImportResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      macros: [],
      skippedCount: 0,
      error: 'Invalid JSON file. Please select a valid exported Metasploit macros JSON file.',
    };
  }

  let candidateList: unknown[] = [];
  if (Array.isArray(parsed)) {
    candidateList = parsed;
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.macros)) {
      candidateList = obj.macros;
    } else if (typeof obj.name === 'string' && obj.commands) {
      candidateList = [obj];
    } else {
      return {
        macros: [],
        skippedCount: 0,
        error: 'Unrecognized macro file format. Expected an exported macros JSON file or array of macros.',
      };
    }
  } else {
    return {
      macros: [],
      skippedCount: 0,
      error: 'Unrecognized macro file format. Expected JSON object or array.',
    };
  }

  if (candidateList.length === 0) {
    return {
      macros: [],
      skippedCount: 0,
      error: 'The selected file does not contain any macros.',
    };
  }

  const bounded = candidateList.slice(0, MAX_IMPORT_MACROS);
  const macros: SavedMacro[] = [];
  let skippedCount = Math.max(0, candidateList.length - bounded.length);

  bounded.forEach((item, idx) => {
    const normalized = normalizeImportedMacro(item, idx);
    if (normalized) {
      macros.push(normalized);
    } else {
      skippedCount += 1;
    }
  });

  if (macros.length === 0) {
    return {
      macros: [],
      skippedCount,
      error: 'No valid macros found in the selected file. Each macro requires a name and at least one command.',
    };
  }

  return { macros, skippedCount };
}

function getMacroSignature(macro: Pick<SavedMacro, 'name' | 'category' | 'commands'>): string {
  return `${macro.name.trim().toLowerCase()}|${macro.category}|${macro.commands.join('\n').toLowerCase()}`;
}

const MACRO_SCOPE_LABELS: Record<MacroScopeId, string> = {
  all: 'All Categories',
  exploit: 'Exploit',
  payload: 'Payload',
  auxiliary: 'Auxiliary',
  msfconsole: 'msfconsole',
};

export default function MetasploitWorkspace() {
  const [activeCategory, setActiveCategory] = useState<MsfCategoryId>('exploit');
  const [searchQuery, setSearchQuery] = useState('');
  const [commandInput, setCommandInput] = useState('');
  const [historyCursor, setHistoryCursor] = useState<number>(-1);

  // Saved Macros state
  const [savedMacros, setSavedMacros] = useState<SavedMacro[]>(loadSavedMacros);
  const [macroScopeFilter, setMacroScopeFilter] = useState<'current' | 'all'>('all');
  const [isMacroFormOpen, setIsMacroFormOpen] = useState(false);
  const [editingMacroId, setEditingMacroId] = useState<string | null>(null);
  const [macroNameInput, setMacroNameInput] = useState('');
  const [macroCategoryInput, setMacroCategoryInput] = useState<MacroScopeId>('exploit');
  const [macroDescInput, setMacroDescInput] = useState('');
  const [macroCommandsInput, setMacroCommandsInput] = useState('');
  const [macroAutoRunInput, setMacroAutoRunInput] = useState(false);
  const [macroFormError, setMacroFormError] = useState<string | null>(null);
  const [lastTriggeredMacroId, setLastTriggeredMacroId] = useState<string | null>(null);
  const [selectedMacroIds, setSelectedMacroIds] = useState<string[]>([]);

  // Saved Macros Import / Export state
  const [pendingImport, setPendingImport] = useState<{
    fileName: string;
    macros: SavedMacro[];
    skippedCount: number;
  } | null>(null);
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [macroNotice, setMacroNotice] = useState<{
    kind: 'success' | 'error';
    message: string;
  } | null>(null);

  // Template Library state
  const [templateCategoryFilter, setTemplateCategoryFilter] = useState<MacroScopeId>('all');
  const [templateSearchQuery, setTemplateSearchQuery] = useState('');

  const [terminals, setTerminals] = useState<Record<MsfCategoryId, CategoryTerminalState>>(() => ({
    exploit: buildInitialTerminalState('exploit'),
    payload: buildInitialTerminalState('payload'),
    auxiliary: buildInitialTerminalState('auxiliary'),
    msfconsole: buildInitialTerminalState('msfconsole'),
  }));

  const outputRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const importFileInputRef = useRef<HTMLInputElement | null>(null);
  const savedMacrosRef = useRef<SavedMacro[]>(savedMacros);
  const autoRunExecutedKeysRef = useRef<Set<string>>(new Set());

  const currentTabMeta = useMemo(
    () => CATEGORY_TABS.find((t) => t.id === activeCategory) || CATEGORY_TABS[0],
    [activeCategory]
  );

  const currentTerminal = terminals[activeCategory];

  const categoryModules = useMemo(() => {
    const base =
      activeCategory === 'msfconsole'
        ? SIMULATED_MODULES
        : SIMULATED_MODULES.filter((m) => m.category === activeCategory);
    const q = searchQuery.trim().toLowerCase();
    if (!q) return base;
    return base.filter(
      (m) =>
        m.path.toLowerCase().includes(q) ||
        m.title.toLowerCase().includes(q) ||
        m.platform.toLowerCase().includes(q) ||
        m.summary.toLowerCase().includes(q)
    );
  }, [activeCategory, searchQuery]);

  const activeModule = useMemo(
    () => SIMULATED_MODULES.find((m) => m.id === currentTerminal.activeModuleId) || null,
    [currentTerminal.activeModuleId]
  );

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [currentTerminal.lines, activeCategory]);

  useEffect(() => {
    savedMacrosRef.current = savedMacros;
    try {
      localStorage.setItem(SAVED_MACROS_STORAGE_KEY, JSON.stringify(savedMacros));
    } catch {
      // ignore storage quota errors
    }
  }, [savedMacros]);

  // Execute a batch of auto-run macros into their target simulated terminals
  const triggerAutoRunEntries = (
    entries: Array<{ macro: SavedMacro; targetCat: MsfCategoryId }>
  ) => {
    if (entries.length === 0) return;

    setTerminals((prev) => {
      const updated: Record<MsfCategoryId, CategoryTerminalState> = { ...prev };
      for (const { macro, targetCat } of entries) {
        let nextState: CategoryTerminalState = {
          ...updated[targetCat],
          lines: [
            ...updated[targetCat].lines,
            createLine(
              'info',
              `[Auto-run] Running "${macro.name}" (${macro.commands.length} command${
                macro.commands.length === 1 ? '' : 's'
              })...`
            ),
          ],
        };
        for (const cmd of macro.commands) {
          nextState = applySimulatedCommand(nextState, cmd, targetCat);
        }
        updated[targetCat] = {
          ...nextState,
          lines: [
            ...nextState.lines,
            createLine('success', `[Auto-run] Finished "${macro.name}".`),
          ].slice(-140),
        };
      }
      return updated;
    });

    const executedIds = new Set(entries.map((e) => e.macro.id));
    const nowIso = new Date().toISOString();
    setSavedMacros((prev) =>
      prev.map((m) => (executedIds.has(m.id) ? { ...m, lastRunAt: nowIso } : m))
    );
    setLastTriggeredMacroId(entries[entries.length - 1].macro.id);
  };

  // Auto-run all flagged macros when the Metasploit tab is opened
  useEffect(() => {
    const entries: Array<{ macro: SavedMacro; targetCat: MsfCategoryId }> = [];
    for (const macro of savedMacrosRef.current) {
      if (!macro.autoRun) continue;
      const targetCat: MsfCategoryId = macro.category === 'all' ? 'exploit' : macro.category;
      const runKey = `${macro.id}:${targetCat}`;
      if (autoRunExecutedKeysRef.current.has(runKey)) continue;
      autoRunExecutedKeysRef.current.add(runKey);
      entries.push({ macro, targetCat });
    }
    triggerAutoRunEntries(entries);
    // Run once when the Metasploit tab mounts
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Auto-run newly flagged or cross-category macros when switching to a category sub-tab
  useEffect(() => {
    const entries: Array<{ macro: SavedMacro; targetCat: MsfCategoryId }> = [];
    for (const macro of savedMacrosRef.current) {
      if (!macro.autoRun) continue;
      if (macro.category !== activeCategory && macro.category !== 'all') continue;
      const runKey = `${macro.id}:${activeCategory}`;
      if (autoRunExecutedKeysRef.current.has(runKey)) continue;
      autoRunExecutedKeysRef.current.add(runKey);
      entries.push({ macro, targetCat: activeCategory });
    }
    triggerAutoRunEntries(entries);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeCategory]);

  const autoRunCount = useMemo(
    () => savedMacros.filter((m) => m.autoRun).length,
    [savedMacros]
  );

  const visibleMacros = useMemo(() => {
    if (macroScopeFilter === 'all') return savedMacros;
    return savedMacros.filter((m) => m.category === 'all' || m.category === activeCategory);
  }, [savedMacros, macroScopeFilter, activeCategory]);

  const executeSimulatedCommand = (rawCmd: string, targetCategory: MsfCategoryId = activeCategory) => {
    const trimmed = rawCmd.trim();
    if (!trimmed) return;
    setTerminals((prev) => ({
      ...prev,
      [targetCategory]: applySimulatedCommand(prev[targetCategory], trimmed, targetCategory),
    }));
  };

  const handleRunMacro = (macro: SavedMacro) => {
    const targetCat: MsfCategoryId = macro.category === 'all' ? activeCategory : macro.category;
    if (targetCat !== activeCategory) {
      setActiveCategory(targetCat);
      setHistoryCursor(-1);
    }

    setTerminals((prev) => {
      let nextState: CategoryTerminalState = {
        ...prev[targetCat],
        lines: [
          ...prev[targetCat].lines,
          createLine(
            'info',
            `[Macro] Running "${macro.name}" (${macro.commands.length} command${
              macro.commands.length === 1 ? '' : 's'
            })...`
          ),
        ],
      };

      for (const cmd of macro.commands) {
        nextState = applySimulatedCommand(nextState, cmd, targetCat);
      }

      nextState = {
        ...nextState,
        lines: [
          ...nextState.lines,
          createLine('success', `[Macro] Finished "${macro.name}".`),
        ].slice(-140),
      };

      return {
        ...prev,
        [targetCat]: nextState,
      };
    });

    const nowIso = new Date().toISOString();
    setSavedMacros((prev) =>
      prev.map((m) => (m.id === macro.id ? { ...m, lastRunAt: nowIso } : m))
    );
    setLastTriggeredMacroId(macro.id);
    inputRef.current?.focus();
  };

  // Prune stale selections if saved macros are deleted or replaced
  useEffect(() => {
    const validIds = new Set(savedMacros.map((m) => m.id));
    setSelectedMacroIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [savedMacros]);

  const selectedMacros = useMemo(() => {
    const byId = new Map(savedMacros.map((m) => [m.id, m]));
    return selectedMacroIds
      .map((id) => byId.get(id))
      .filter((m): m is SavedMacro => Boolean(m));
  }, [savedMacros, selectedMacroIds]);

  const selectedCommandTotal = useMemo(
    () => selectedMacros.reduce((sum, m) => sum + m.commands.length, 0),
    [selectedMacros]
  );

  const allVisibleSelected = useMemo(() => {
    if (visibleMacros.length === 0) return false;
    const selectedSet = new Set(selectedMacroIds);
    return visibleMacros.every((m) => selectedSet.has(m.id));
  }, [visibleMacros, selectedMacroIds]);

  const handleToggleMacroSelection = (macroId: string) => {
    setSelectedMacroIds((prev) =>
      prev.includes(macroId) ? prev.filter((id) => id !== macroId) : [...prev, macroId]
    );
  };

  const handleToggleSelectAllVisible = () => {
    const visibleIds = visibleMacros.map((m) => m.id);
    if (allVisibleSelected) {
      const visibleSet = new Set(visibleIds);
      setSelectedMacroIds((prev) => prev.filter((id) => !visibleSet.has(id)));
    } else {
      setSelectedMacroIds((prev) => {
        const existing = new Set(prev);
        const toAdd = visibleIds.filter((id) => !existing.has(id));
        return [...prev, ...toAdd];
      });
    }
  };

  const handleClearMacroSelection = () => {
    setSelectedMacroIds([]);
  };

  const handleRunSelectedMacros = () => {
    if (selectedMacros.length === 0) return;

    const totalCount = selectedMacros.length;
    const batchEntries = selectedMacros.map((macro) => ({
      macro,
      targetCat: (macro.category === 'all' ? activeCategory : macro.category) as MsfCategoryId,
    }));

    const finalTargetCat = batchEntries[batchEntries.length - 1].targetCat;
    if (finalTargetCat !== activeCategory) {
      setActiveCategory(finalTargetCat);
      setHistoryCursor(-1);
    }

    setTerminals((prev) => {
      const updated: Record<MsfCategoryId, CategoryTerminalState> = { ...prev };

      batchEntries.forEach(({ macro, targetCat }, idx) => {
        const stepLabel = `Batch ${idx + 1}/${totalCount}`;
        let nextState: CategoryTerminalState = {
          ...updated[targetCat],
          lines: [
            ...updated[targetCat].lines,
            createLine(
              'info',
              `[${stepLabel}] Running "${macro.name}" (${macro.commands.length} command${
                macro.commands.length === 1 ? '' : 's'
              })...`
            ),
          ],
        };

        for (const cmd of macro.commands) {
          nextState = applySimulatedCommand(nextState, cmd, targetCat);
        }

        updated[targetCat] = {
          ...nextState,
          lines: [
            ...nextState.lines,
            createLine('success', `[${stepLabel}] Finished "${macro.name}".`),
          ].slice(-140),
        };
      });

      return updated;
    });

    const executedIds = new Set(selectedMacros.map((m) => m.id));
    const nowIso = new Date().toISOString();
    setSavedMacros((prev) =>
      prev.map((m) => (executedIds.has(m.id) ? { ...m, lastRunAt: nowIso } : m))
    );
    setLastTriggeredMacroId(selectedMacros[selectedMacros.length - 1].id);
    setMacroNotice({
      kind: 'success',
      message: `Executed ${totalCount} selected macro${totalCount === 1 ? '' : 's'} sequentially (${selectedCommandTotal} simulated command${
        selectedCommandTotal === 1 ? '' : 's'
      }).`,
    });
    inputRef.current?.focus();
  };

  const openNewMacroForm = (prefillCommands?: string[]) => {
    setEditingMacroId(null);
    setMacroNameInput('');
    setMacroCategoryInput(activeCategory);
    setMacroDescInput('');
    setMacroCommandsInput(
      prefillCommands && prefillCommands.length > 0
        ? prefillCommands.join('\n')
        : 'use 1\noptions\ncheck'
    );
    setMacroAutoRunInput(false);
    setMacroFormError(null);
    setIsMacroFormOpen(true);
  };

  const openEditMacroForm = (macro: SavedMacro) => {
    setEditingMacroId(macro.id);
    setMacroNameInput(macro.name);
    setMacroCategoryInput(macro.category);
    setMacroDescInput(macro.description);
    setMacroCommandsInput(macro.commands.join('\n'));
    setMacroAutoRunInput(Boolean(macro.autoRun));
    setMacroFormError(null);
    setIsMacroFormOpen(true);
  };

  const macroCommandValidation = useMemo(
    () => validateMacroCommands(macroCommandsInput, macroCategoryInput),
    [macroCommandsInput, macroCategoryInput]
  );

  const handleSaveMacro = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedName = macroNameInput.trim();
    const validation = validateMacroCommands(macroCommandsInput, macroCategoryInput);

    if (!cleanedName) {
      setMacroFormError('Enter a name for this macro.');
      return;
    }
    if (validation.commands.length === 0) {
      setMacroFormError('Add at least one CLI command (one command per line).');
      return;
    }
    if (validation.issues.length > 0) {
      const firstIssue = validation.issues[0];
      setMacroFormError(
        `Fix ${validation.issues.length} command syntax error${
          validation.issues.length === 1 ? '' : 's'
        } before saving (Line ${firstIssue.lineNumber}: ${firstIssue.message})`
      );
      return;
    }

    if (editingMacroId) {
      setSavedMacros((prev) =>
        prev.map((m) =>
          m.id === editingMacroId
            ? {
                ...m,
                name: cleanedName,
                category: macroCategoryInput,
                description: macroDescInput.trim(),
                commands: validation.commands,
                autoRun: macroAutoRunInput,
              }
            : m
        )
      );
    } else {
      const newMacro: SavedMacro = {
        id: `macro-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name: cleanedName,
        category: macroCategoryInput,
        description: macroDescInput.trim(),
        commands: validation.commands,
        createdAt: new Date().toISOString(),
        ...(macroAutoRunInput ? { autoRun: true } : {}),
      };
      setSavedMacros((prev) => [newMacro, ...prev]);
    }

    setIsMacroFormOpen(false);
    setEditingMacroId(null);
    setMacroFormError(null);
  };

  const handleToggleAutoRun = (macroId: string) => {
    setSavedMacros((prev) =>
      prev.map((m) => {
        if (m.id !== macroId) return m;
        const nextAutoRun = !m.autoRun;
        if (!nextAutoRun) {
          const keysToDelete: string[] = [];
          autoRunExecutedKeysRef.current.forEach((key) => {
            if (key.startsWith(`${macroId}:`)) {
              keysToDelete.push(key);
            }
          });
          keysToDelete.forEach((k) => autoRunExecutedKeysRef.current.delete(k));
        }
        return { ...m, autoRun: nextAutoRun };
      })
    );
  };

  const handleDeleteMacro = (macroId: string) => {
    setSavedMacros((prev) => prev.filter((m) => m.id !== macroId));
    if (editingMacroId === macroId) {
      setIsMacroFormOpen(false);
      setEditingMacroId(null);
    }
  };

  const handleCaptureHistoryAsMacro = () => {
    const recentChronological = [...currentTerminal.history].slice(0, 8).reverse();
    openNewMacroForm(recentChronological);
  };

  const savedMacroSignatures = useMemo(
    () => new Set(savedMacros.map((m) => getMacroSignature(m))),
    [savedMacros]
  );

  const filteredTemplates = useMemo(() => {
    const q = templateSearchQuery.trim().toLowerCase();
    return MACRO_TEMPLATE_LIBRARY.filter((tpl) => {
      if (templateCategoryFilter !== 'all' && tpl.category !== templateCategoryFilter) {
        return false;
      }
      if (!q) return true;
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.taskArea.toLowerCase().includes(q) ||
        tpl.description.toLowerCase().includes(q) ||
        tpl.commands.some((cmd) => cmd.toLowerCase().includes(q))
      );
    });
  }, [templateCategoryFilter, templateSearchQuery]);

  const unsavedFilteredTemplates = useMemo(
    () => filteredTemplates.filter((tpl) => !savedMacroSignatures.has(getMacroSignature(tpl))),
    [filteredTemplates, savedMacroSignatures]
  );

  const handleAddTemplateToSaved = (template: MacroTemplate) => {
    const sig = getMacroSignature(template);
    if (savedMacroSignatures.has(sig)) {
      setMacroNotice({
        kind: 'success',
        message: `"${template.name}" is already in Saved Macros.`,
      });
      return;
    }

    const newMacro: SavedMacro = {
      id: `macro-tpl-${template.id}-${Date.now().toString(36)}`,
      name: template.name,
      category: template.category,
      description: template.description,
      commands: [...template.commands],
      createdAt: new Date().toISOString(),
    };

    setSavedMacros((prev) => [newMacro, ...prev]);
    setMacroNotice({
      kind: 'success',
      message: `Added "${template.name}" to Saved Macros.`,
    });
  };

  const handleAddAllFilteredTemplates = () => {
    if (unsavedFilteredTemplates.length === 0) return;
    const nowIso = new Date().toISOString();
    const batchStamp = Date.now().toString(36);
    const additions: SavedMacro[] = unsavedFilteredTemplates.map((tpl, idx) => ({
      id: `macro-tpl-${tpl.id}-${batchStamp}-${idx}`,
      name: tpl.name,
      category: tpl.category,
      description: tpl.description,
      commands: [...tpl.commands],
      createdAt: nowIso,
    }));

    setSavedMacros((prev) => [...additions, ...prev]);
    setMacroNotice({
      kind: 'success',
      message: `Added ${additions.length} template macro${additions.length === 1 ? '' : 's'} to Saved Macros.`,
    });
  };

  const handleCustomizeTemplate = (template: MacroTemplate) => {
    setEditingMacroId(null);
    setMacroNameInput(template.name);
    setMacroCategoryInput(template.category);
    setMacroDescInput(template.description);
    setMacroCommandsInput(template.commands.join('\n'));
    setMacroAutoRunInput(false);
    setMacroFormError(null);
    setIsMacroFormOpen(true);
  };

  const downloadMacrosAsJson = (macrosToExport: SavedMacro[], filePrefix: string, label: string) => {
    try {
      const payload = {
        schema: 'netsec-msf-macros',
        version: 1,
        exportedAt: new Date().toISOString(),
        macros: macrosToExport,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const dateStamp = new Date().toISOString().slice(0, 10);
      const fileName = `${filePrefix}-${dateStamp}.json`;
      const link = document.createElement('a');
      link.href = url;
      link.download = fileName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      setMacroNotice({
        kind: 'success',
        message: `Exported ${label} to ${fileName}.`,
      });
    } catch {
      setMacroNotice({
        kind: 'error',
        message: 'Unable to export macros file in this browser context.',
      });
    }
  };

  const handleExportMacros = () => {
    const targetList = macroScopeFilter === 'current' ? visibleMacros : savedMacros;
    if (targetList.length === 0) {
      setMacroNotice({
        kind: 'error',
        message: 'There are no saved macros to export.',
      });
      return;
    }

    const prefix =
      macroScopeFilter === 'current'
        ? `metasploit-macros-${activeCategory}`
        : 'metasploit-macros';
    const label = `${targetList.length} saved macro${targetList.length === 1 ? '' : 's'}`;
    downloadMacrosAsJson(targetList, prefix, label);
  };

  const handleExportSingleMacro = (macro: SavedMacro) => {
    const slug =
      macro.name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40) || 'macro';
    downloadMacrosAsJson([macro], `metasploit-macro-${slug}`, `"${macro.name}"`);
  };

  const handleTriggerImportFile = () => {
    setMacroNotice(null);
    importFileInputRef.current?.click();
  };

  const handleImportFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    // Reset input value so selecting the same file again still fires onChange
    e.target.value = '';
    if (!file) return;

    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setPendingImport(null);
      setMacroNotice({
        kind: 'error',
        message: 'File is too large. Exported macro files must be under 512 KB.',
      });
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      const result = parseImportedMacrosJson(text);
      if (result.error) {
        setPendingImport(null);
        setMacroNotice({
          kind: 'error',
          message: result.error,
        });
        return;
      }

      setMacroNotice(null);
      setImportMode('merge');
      setPendingImport({
        fileName: file.name,
        macros: result.macros,
        skippedCount: result.skippedCount,
      });
    };
    reader.onerror = () => {
      setPendingImport(null);
      setMacroNotice({
        kind: 'error',
        message: `Failed to read "${file.name}". Please try again.`,
      });
    };
    reader.readAsText(file);
  };

  const handleConfirmImport = () => {
    if (!pendingImport) return;

    const { fileName, macros: incoming, skippedCount } = pendingImport;

    if (importMode === 'replace') {
      const seenIds = new Set<string>();
      const deduped = incoming.map((m, idx) => {
        let nextId = m.id;
        if (seenIds.has(nextId)) {
          nextId = `macro-import-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`;
        }
        seenIds.add(nextId);
        return { ...m, id: nextId };
      });
      setSavedMacros(deduped);
      setPendingImport(null);
      setIsMacroFormOpen(false);
      setEditingMacroId(null);
      setMacroNotice({
        kind: 'success',
        message: `Restored ${deduped.length} macro${deduped.length === 1 ? '' : 's'} from ${fileName} (replaced existing list${
          skippedCount > 0 ? `, ${skippedCount} invalid skipped` : ''
        }).`,
      });
      return;
    }

    // Merge mode: preserve existing macros, skip exact duplicates, and avoid ID collisions
    const existingIds = new Set(savedMacros.map((m) => m.id));
    const existingSigs = new Set(savedMacros.map((m) => getMacroSignature(m)));

    const toAdd: SavedMacro[] = [];
    let duplicateCount = 0;

    incoming.forEach((m, idx) => {
      const sig = getMacroSignature(m);
      if (existingSigs.has(sig)) {
        duplicateCount += 1;
        return;
      }
      existingSigs.add(sig);

      let nextId = m.id;
      if (existingIds.has(nextId)) {
        nextId = `macro-import-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`;
      }
      existingIds.add(nextId);
      toAdd.push({ ...m, id: nextId });
    });

    if (toAdd.length > 0) {
      setSavedMacros((prev) => [...toAdd, ...prev]);
    }

    setPendingImport(null);

    const details: string[] = [];
    if (duplicateCount > 0) {
      details.push(`${duplicateCount} duplicate${duplicateCount === 1 ? '' : 's'} skipped`);
    }
    if (skippedCount > 0) {
      details.push(`${skippedCount} invalid skipped`);
    }

    setMacroNotice({
      kind: 'success',
      message:
        toAdd.length > 0
          ? `Imported ${toAdd.length} macro${toAdd.length === 1 ? '' : 's'} from ${fileName}${
              details.length > 0 ? ` (${details.join(', ')})` : ''
            }.`
          : `All macros in ${fileName} are already saved (${details.join(', ') || 'no new entries'}).`,
    });
  };

  const handleLoadModuleInCli = (mod: SimulatedModuleItem) => {
    executeSimulatedCommand(`use ${mod.path}`, activeCategory);
    inputRef.current?.focus();
  };

  const handleSubmitCommand = (e: React.FormEvent) => {
    e.preventDefault();
    if (!commandInput.trim()) return;
    executeSimulatedCommand(commandInput, activeCategory);
    setCommandInput('');
    setHistoryCursor(-1);
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (currentTerminal.history.length === 0) return;
      const nextIdx = Math.min(historyCursor + 1, currentTerminal.history.length - 1);
      setHistoryCursor(nextIdx);
      setCommandInput(currentTerminal.history[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyCursor <= 0) {
        setHistoryCursor(-1);
        setCommandInput('');
      } else {
        const nextIdx = historyCursor - 1;
        setHistoryCursor(nextIdx);
        setCommandInput(currentTerminal.history[nextIdx]);
      }
    }
  };

  const handleResetWorkspace = () => {
    setTerminals((prev) => ({
      ...prev,
      [activeCategory]: buildInitialTerminalState(activeCategory),
    }));
    setCommandInput('');
    setHistoryCursor(-1);
  };

  const promptText = getCategoryPromptLabel(activeCategory, activeModule);

  return (
    <div data-testid="metasploit-workspace" className="space-y-6">
      {/* Header */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 shrink-0">
              <Terminal size={20} />
            </div>
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">
                  Metasploit CLI Simulation Lab
                </h2>
                <span className="text-xs text-zinc-500 dark:text-zinc-400">
                  · Offline Training Sandbox
                </span>
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl">
                Interactive client-side simulation across Exploit, Payload, Auxiliary, and msfconsole workflows. All commands run locally with mock lab data and defensive remediation notes.
              </p>
            </div>
          </div>

          <button
            type="button"
            data-testid="msf-reset-cli-btn"
            onClick={handleResetWorkspace}
            className="px-3.5 py-2 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors self-start lg:self-auto whitespace-nowrap shrink-0"
          >
            <RotateCcw size={13} />
            Reset Console
          </button>
        </div>

        {/* 4 Category Switcher Tabs */}
        <div
          role="tablist"
          aria-label="Metasploit feature categories"
          className="grid grid-cols-2 lg:grid-cols-4 gap-2.5"
        >
          {CATEGORY_TABS.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeCategory === tab.id;
            const modCount =
              tab.id === 'msfconsole'
                ? SIMULATED_MODULES.length
                : SIMULATED_MODULES.filter((m) => m.category === tab.id).length;

            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                data-testid={`msf-tab-${tab.id}`}
                onClick={() => {
                  setActiveCategory(tab.id);
                  setSearchQuery('');
                  setHistoryCursor(-1);
                }}
                className={clsx(
                  'p-3.5 rounded-xl border text-left transition-colors flex flex-col gap-1.5',
                  isActive
                    ? 'bg-emerald-500/10 border-emerald-500/40 text-zinc-900 dark:text-zinc-100'
                    : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-zinc-300 dark:hover:border-zinc-700'
                )}
              >
                <div className="flex items-center justify-between gap-2 w-full">
                  <span className="inline-flex items-center gap-2 font-semibold text-sm whitespace-nowrap">
                    <Icon
                      size={15}
                      className={isActive ? 'text-emerald-600 dark:text-emerald-400' : 'text-zinc-400'}
                    />
                    {tab.label}
                  </span>
                  <span className="font-mono tabular-nums text-[11px] text-zinc-500">
                    {modCount}
                  </span>
                </div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 line-clamp-2 leading-relaxed">
                  {tab.shortDesc}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Split Workspace: Left Module Catalog + Right Interactive CLI Simulation */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Module Reference & Defensive Guidance Panel */}
        <div className="xl:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 inline-flex items-center gap-2">
              <BookOpen size={15} className="text-emerald-500" />
              {currentTabMeta.label} Modules
            </h3>
            <span className="text-xs font-mono tabular-nums text-zinc-500">
              {categoryModules.length} available
            </span>
          </div>

          <div className="relative">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={`Filter ${currentTabMeta.label.toLowerCase()} modules...`}
              data-testid="msf-module-search"
              className="w-full pl-9 pr-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {categoryModules.length === 0 ? (
              <div className="p-6 text-center text-xs text-zinc-500 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl">
                No simulated modules match &ldquo;{searchQuery}&rdquo;.
              </div>
            ) : (
              categoryModules.map((mod) => {
                const isSelected = currentTerminal.activeModuleId === mod.id;
                return (
                  <div
                    key={mod.id}
                    data-testid={`msf-module-card-${mod.id}`}
                    className={clsx(
                      'p-3.5 rounded-xl border transition-colors space-y-2',
                      isSelected
                        ? 'bg-emerald-500/8 border-emerald-500/40'
                        : 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                          {mod.title}
                        </div>
                        <div className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 truncate mt-0.5">
                          {mod.path}
                        </div>
                      </div>
                      <button
                        type="button"
                        data-testid={`msf-load-module-${mod.id}`}
                        onClick={() => handleLoadModuleInCli(mod)}
                        className="px-2.5 py-1 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-[11px] font-medium hover:opacity-90 transition-opacity inline-flex items-center gap-1 shrink-0 whitespace-nowrap"
                      >
                        <Play size={10} /> Load
                      </button>
                    </div>

                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      <span>{mod.stage}</span>
                      <span className="mx-1.5" aria-hidden="true">·</span>
                      <span>{mod.platform}</span>
                    </div>

                    <p className="text-[11px] leading-relaxed text-zinc-600 dark:text-zinc-400">
                      {mod.summary}
                    </p>

                    <div className="pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80 flex items-start gap-1.5 text-[11px] text-zinc-600 dark:text-zinc-400">
                      <Shield size={12} className="text-emerald-500 shrink-0 mt-0.5" />
                      <span>{mod.defensiveNote}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Interactive Simulated CLI Terminal */}
        <div className="xl:col-span-7 bg-zinc-950 border border-zinc-800 rounded-2xl overflow-hidden flex flex-col">
          {/* Terminal Top Bar */}
          <div className="px-4 py-3 bg-zinc-900 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Terminal size={14} className="text-emerald-400 shrink-0" />
              <span className="font-mono text-xs font-semibold text-zinc-100 truncate">
                {currentTabMeta.promptPrefix} — Interactive CLI Simulation
              </span>
            </div>
            <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-400">
              <span>{activeModule ? activeModule.path : 'base context'}</span>
            </div>
          </div>

          {/* Quick Command Chips */}
          <div className="px-4 py-2.5 bg-zinc-900/50 border-b border-zinc-800/80 flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-zinc-500 mr-1">Quick run:</span>
            {currentTabMeta.quickCommands.map((cmd) => (
              <button
                key={cmd}
                type="button"
                data-testid={`msf-quick-${cmd.replace(/\s+/g, '-')}`}
                onClick={() => executeSimulatedCommand(cmd, activeCategory)}
                className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-mono text-zinc-300 hover:text-emerald-300 transition-colors whitespace-nowrap"
              >
                {cmd}
              </button>
            ))}
          </div>

          {/* Terminal Output Stream */}
          <div
            ref={outputRef}
            data-testid="msf-cli-output"
            onClick={() => inputRef.current?.focus()}
            className="p-4 font-mono text-xs leading-relaxed h-[390px] overflow-y-auto space-y-1 cursor-text select-text"
          >
            {currentTerminal.lines.map((line) => (
              <div
                key={line.id}
                className={clsx(
                  'whitespace-pre-wrap break-words',
                  line.kind === 'input' && 'text-emerald-400 font-semibold pt-1',
                  line.kind === 'info' && 'text-sky-300',
                  line.kind === 'success' && 'text-emerald-300',
                  line.kind === 'warn' && 'text-amber-300',
                  line.kind === 'output' && 'text-zinc-300'
                )}
              >
                {line.text}
              </div>
            ))}
          </div>

          {/* Command Input Bar */}
          <form
            onSubmit={handleSubmitCommand}
            className="px-4 py-3 bg-zinc-900 border-t border-zinc-800 flex items-center gap-2"
          >
            <span className="font-mono text-xs text-emerald-400 shrink-0 select-none inline-flex items-center gap-1">
              <ChevronRight size={13} />
              {promptText}
            </span>
            <input
              ref={inputRef}
              type="text"
              value={commandInput}
              onChange={(e) => setCommandInput(e.target.value)}
              onKeyDown={handleInputKeyDown}
              placeholder='Type command (e.g. "help", "list", "use 1", "set PORT 8443", "check")'
              data-testid="msf-cli-input"
              aria-label="Simulated Metasploit CLI command input"
              className="flex-1 bg-transparent font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none min-w-0"
              autoComplete="off"
              spellCheck={false}
            />
            <button
              type="submit"
              data-testid="msf-cli-submit"
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0"
            >
              Execute
            </button>
          </form>

          {/* Footer Note */}
          <div className="px-4 py-2 bg-zinc-950 border-t border-zinc-800/80 flex items-center justify-between gap-2 text-[11px] text-zinc-500">
            <span className="inline-flex items-center gap-1.5">
              <Info size={12} className="shrink-0" />
              Use Up/Down arrows for command history · Simulated dry-run outputs only
            </span>
            <span className="font-mono tabular-nums">
              {Object.keys(currentTerminal.options).length} option(s)
            </span>
          </div>
        </div>
      </div>

      {/* Saved Macros Panel */}
      <div
        data-testid="msf-saved-macros-panel"
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5"
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 inline-flex items-center gap-2">
                <Bookmark size={15} className="text-emerald-500" />
                Saved Macros
              </h3>
              <span className="text-xs font-mono tabular-nums text-zinc-500">
                · {savedMacros.length} saved
                {autoRunCount > 0 ? ` · ${autoRunCount} auto-run` : ''}
              </span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Create and replay multi-step simulated command sequences with a single click. Flag any macro with Auto-run to trigger it automatically when the tab opens.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="inline-flex items-center p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs">
              <button
                type="button"
                data-testid="msf-macro-filter-all"
                onClick={() => setMacroScopeFilter('all')}
                className={clsx(
                  'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap',
                  macroScopeFilter === 'all'
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                )}
              >
                All Macros
              </button>
              <button
                type="button"
                data-testid="msf-macro-filter-current"
                onClick={() => setMacroScopeFilter('current')}
                className={clsx(
                  'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap',
                  macroScopeFilter === 'current'
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                )}
              >
                {currentTabMeta.label} Tab
              </button>
            </div>

            {currentTerminal.history.length > 0 && (
              <button
                type="button"
                data-testid="msf-capture-history-btn"
                onClick={handleCaptureHistoryAsMacro}
                className="px-3 py-1.5 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
              >
                <History size={13} />
                Save History
              </button>
            )}

            <input
              ref={importFileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleImportFileChange}
              data-testid="msf-import-file-input"
              className="hidden"
              aria-label="Import saved macros JSON file"
            />

            <button
              type="button"
              data-testid="msf-import-macros-btn"
              onClick={handleTriggerImportFile}
              className="px-3 py-1.5 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Upload size={13} />
              Import
            </button>

            <button
              type="button"
              data-testid="msf-export-macros-btn"
              onClick={handleExportMacros}
              disabled={(macroScopeFilter === 'current' ? visibleMacros : savedMacros).length === 0}
              title={
                macroScopeFilter === 'current'
                  ? `Download ${currentTabMeta.label} tab macros as JSON`
                  : 'Download all saved macros as JSON'
              }
              className="px-3 py-1.5 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-45 disabled:pointer-events-none text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Download size={13} />
              Export
            </button>

            <button
              type="button"
              data-testid="msf-new-macro-btn"
              onClick={() => openNewMacroForm()}
              className="px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Plus size={14} />
              New Macro
            </button>
          </div>
        </div>

        {/* Import / Export Status Banner */}
        {macroNotice && (
          <div
            role="status"
            data-testid="msf-macro-notice"
            className={clsx(
              'px-3.5 py-2.5 rounded-xl border text-xs flex items-center justify-between gap-3',
              macroNotice.kind === 'success'
                ? 'bg-emerald-500/8 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                : 'bg-red-500/8 border-red-500/30 text-red-700 dark:text-red-300'
            )}
          >
            <span className="inline-flex items-center gap-2 min-w-0">
              {macroNotice.kind === 'success' ? (
                <CheckCircle2 size={14} className="shrink-0" />
              ) : (
                <AlertCircle size={14} className="shrink-0" />
              )}
              <span className="truncate">{macroNotice.message}</span>
            </span>
            <button
              type="button"
              onClick={() => setMacroNotice(null)}
              aria-label="Dismiss notification"
              className="p-1 rounded-md hover:bg-black/5 dark:hover:bg-white/10 shrink-0"
            >
              <X size={13} />
            </button>
          </div>
        )}

        {/* Inline Import Preview & Confirmation Panel */}
        {pendingImport && (
          <div
            data-testid="msf-import-preview"
            className="bg-zinc-50 dark:bg-zinc-950 border border-emerald-500/35 rounded-xl p-4 space-y-3.5"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-0.5 min-w-0">
                <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 inline-flex items-center gap-1.5">
                  <Upload size={13} className="text-emerald-500 shrink-0" />
                  Ready to Import from <span className="font-mono">{pendingImport.fileName}</span>
                </h4>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono tabular-nums">
                  {pendingImport.macros.length} valid macro{pendingImport.macros.length === 1 ? '' : 's'} detected
                  {pendingImport.skippedCount > 0
                    ? ` · ${pendingImport.skippedCount} invalid entry skipped`
                    : ''}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPendingImport(null)}
                aria-label="Cancel macro import"
                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded-lg"
              >
                <X size={14} />
              </button>
            </div>

            <div className="max-h-36 overflow-y-auto space-y-1.5 pr-1">
              {pendingImport.macros.map((m, idx) => (
                <div
                  key={`${m.id}-${idx}`}
                  className="px-3 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <span className="font-medium text-zinc-900 dark:text-zinc-100 truncate block">
                      {m.name}
                    </span>
                    {m.description && (
                      <span className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate block">
                        {m.description}
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] font-mono tabular-nums text-zinc-500 shrink-0 whitespace-nowrap">
                    {MACRO_SCOPE_LABELS[m.category]} · {m.commands.length} step{m.commands.length === 1 ? '' : 's'}
                    {m.autoRun ? ' · Auto-run' : ''}
                  </span>
                </div>
              ))}
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-zinc-200 dark:border-zinc-800">
              <div className="inline-flex items-center p-1 rounded-lg bg-zinc-200/70 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-[11px] self-start">
                <button
                  type="button"
                  data-testid="msf-import-mode-merge"
                  onClick={() => setImportMode('merge')}
                  className={clsx(
                    'px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                    importMode === 'merge'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  )}
                >
                  Merge with Existing
                </button>
                <button
                  type="button"
                  data-testid="msf-import-mode-replace"
                  onClick={() => setImportMode('replace')}
                  className={clsx(
                    'px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                    importMode === 'replace'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  )}
                >
                  Replace All
                </button>
              </div>

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  data-testid="msf-import-cancel-btn"
                  onClick={() => setPendingImport(null)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-800 transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  data-testid="msf-import-confirm-btn"
                  onClick={handleConfirmImport}
                  className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <Upload size={13} />
                  {importMode === 'replace'
                    ? `Replace with ${pendingImport.macros.length} Macro${pendingImport.macros.length === 1 ? '' : 's'}`
                    : `Import ${pendingImport.macros.length} Macro${pendingImport.macros.length === 1 ? '' : 's'}`}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Inline Create / Edit Macro Form */}
        {isMacroFormOpen && (
          <form
            onSubmit={handleSaveMacro}
            data-testid="msf-macro-form"
            className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-4"
          >
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                {editingMacroId ? 'Edit Saved Macro' : 'Create New Command Macro'}
              </h4>
              <button
                type="button"
                onClick={() => {
                  setIsMacroFormOpen(false);
                  setEditingMacroId(null);
                  setMacroFormError(null);
                }}
                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded-lg"
                aria-label="Close macro form"
              >
                <X size={14} />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Macro Name
                </label>
                <input
                  type="text"
                  value={macroNameInput}
                  onChange={(e) => {
                    setMacroNameInput(e.target.value);
                    if (macroFormError) setMacroFormError(null);
                  }}
                  placeholder="e.g. Custom Audit Drill"
                  data-testid="msf-macro-name-input"
                  className="w-full px-3 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Target Category
                </label>
                <select
                  value={macroCategoryInput}
                  onChange={(e) => setMacroCategoryInput(e.target.value as MacroScopeId)}
                  data-testid="msf-macro-category-select"
                  className="w-full px-3 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">All Categories (Active Tab)</option>
                  <option value="exploit">Exploit</option>
                  <option value="payload">Payload</option>
                  <option value="auxiliary">Auxiliary</option>
                  <option value="msfconsole">msfconsole</option>
                </select>
              </div>

              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Description (Optional)
                </label>
                <input
                  type="text"
                  value={macroDescInput}
                  onChange={(e) => setMacroDescInput(e.target.value)}
                  placeholder="Brief summary of this sequence"
                  data-testid="msf-macro-desc-input"
                  className="w-full px-3 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px]">
                <label className="font-medium text-zinc-600 dark:text-zinc-400">
                  Command Sequence (one simulated command per line, max {MAX_MACRO_COMMANDS})
                </label>
                <span className="font-mono tabular-nums text-zinc-500">
                  {macroCommandValidation.commands.length} step(s)
                </span>
              </div>
              <textarea
                rows={4}
                value={macroCommandsInput}
                onChange={(e) => {
                  setMacroCommandsInput(e.target.value);
                  if (macroFormError) setMacroFormError(null);
                }}
                placeholder={'use 1\nset PORT 8443\noptions\ncheck'}
                data-testid="msf-macro-commands-input"
                aria-invalid={macroCommandValidation.issues.length > 0}
                className={clsx(
                  'w-full px-3 py-2 rounded-lg bg-zinc-950 border font-mono text-xs text-emerald-300 placeholder:text-zinc-600 focus:outline-none',
                  macroCommandValidation.issues.length > 0
                    ? 'border-red-500/70 focus:border-red-500'
                    : 'border-zinc-800 focus:border-emerald-500'
                )}
                spellCheck={false}
              />

              {/* Live Command Syntax Validation */}
              {macroCommandValidation.issues.length > 0 ? (
                <div
                  role="alert"
                  data-testid="msf-macro-validation-errors"
                  className="rounded-lg border border-red-500/30 bg-red-500/8 px-3 py-2 space-y-1 text-[11px] text-red-700 dark:text-red-300"
                >
                  <div className="font-semibold inline-flex items-center gap-1.5">
                    <AlertCircle size={12} className="shrink-0" />
                    {macroCommandValidation.issues.length} syntax issue
                    {macroCommandValidation.issues.length === 1 ? '' : 's'} detected — fix before saving:
                  </div>
                  <ul className="space-y-0.5 pl-4 list-disc">
                    {macroCommandValidation.issues.map((issue) => (
                      <li key={`issue-${issue.lineNumber}-${issue.command}`}>
                        <span className="font-mono font-semibold">Line {issue.lineNumber}</span>
                        {' '}
                        <span className="font-mono opacity-80">(&ldquo;{issue.command}&rdquo;)</span>
                        {': '}
                        {issue.message}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : macroCommandValidation.commands.length > 0 ? (
                <div
                  data-testid="msf-macro-validation-valid"
                  className="inline-flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-emerald-400 font-medium"
                >
                  <CheckCircle2 size={12} className="shrink-0" />
                  <span>
                    Syntax valid · {macroCommandValidation.commands.length} command
                    {macroCommandValidation.commands.length === 1 ? '' : 's'} ready
                  </span>
                </div>
              ) : null}
            </div>

            {macroFormError && (
              <p data-testid="msf-macro-form-error" className="text-xs text-red-500">
                {macroFormError}
              </p>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={macroAutoRunInput}
                  onChange={(e) => setMacroAutoRunInput(e.target.checked)}
                  data-testid="msf-macro-autorun-input"
                  className="w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-700 accent-emerald-600 cursor-pointer"
                />
                <span>Auto-run when tab is opened</span>
              </label>

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setIsMacroFormOpen(false);
                    setEditingMacroId(null);
                    setMacroFormError(null);
                  }}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-800 transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  data-testid="msf-macro-save-btn"
                  className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 transition-colors"
                >
                  <Save size={13} />
                  {editingMacroId ? 'Update Macro' : 'Save Macro'}
                </button>
              </div>
            </div>
          </form>
        )}

        {/* Bulk Selection Toolbar */}
        {visibleMacros.length > 0 && (
          <div
            data-testid="msf-bulk-macros-bar"
            className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
          >
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="inline-flex items-center gap-2 font-medium text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={allVisibleSelected}
                  onChange={handleToggleSelectAllVisible}
                  data-testid="msf-select-all-macros-btn"
                  className="w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-700 accent-emerald-600 cursor-pointer"
                />
                <span>
                  {allVisibleSelected ? 'Deselect All' : `Select All (${visibleMacros.length})`}
                </span>
              </label>

              {selectedMacros.length > 0 ? (
                <span
                  data-testid="msf-bulk-selection-summary"
                  className="text-[11px] font-mono tabular-nums text-emerald-700 dark:text-emerald-400"
                >
                  {selectedMacros.length} selected · {selectedCommandTotal} command
                  {selectedCommandTotal === 1 ? '' : 's'} queued
                </span>
              ) : (
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Select macros to run them sequentially in selection order
                </span>
              )}
            </div>

            {selectedMacros.length > 0 && (
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="msf-bulk-clear-btn"
                  onClick={handleClearMacroSelection}
                  className="px-2.5 py-1 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-800 transition-colors"
                >
                  Clear
                </button>
                <button
                  type="button"
                  data-testid="msf-bulk-run-btn"
                  onClick={handleRunSelectedMacros}
                  className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <Zap size={12} />
                  Run Selected ({selectedMacros.length})
                </button>
              </div>
            )}
          </div>
        )}

        {/* Saved Macros Grid */}
        {visibleMacros.length === 0 ? (
          <div className="p-8 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              No saved macros for this filter yet. Create a macro to replay your favorite command sequences in one click.
            </p>
            <button
              type="button"
              onClick={() => openNewMacroForm()}
              className="px-3.5 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium hover:opacity-90 transition-opacity inline-flex items-center gap-1.5"
            >
              <Plus size={13} /> Create First Macro
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {visibleMacros.map((macro) => {
              const wasJustRun = lastTriggeredMacroId === macro.id;
              const selectionIndex = selectedMacroIds.indexOf(macro.id);
              const isSelected = selectionIndex !== -1;
              return (
                <div
                  key={macro.id}
                  data-testid={`msf-macro-card-${macro.id}`}
                  className={clsx(
                    'p-4 rounded-xl border flex flex-col justify-between gap-3 transition-colors',
                    isSelected
                      ? 'bg-emerald-500/8 border-emerald-500/50'
                      : wasJustRun
                      ? 'bg-emerald-500/5 border-emerald-500/35'
                      : 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800'
                  )}
                >
                  <div className="space-y-2 min-w-0">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => handleToggleMacroSelection(macro.id)}
                          data-testid={`msf-select-macro-${macro.id}`}
                          aria-label={`Select ${macro.name} for sequential run`}
                          className="mt-0.5 w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-700 accent-emerald-600 cursor-pointer shrink-0"
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                            {macro.name}
                          </div>
                          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 font-mono tabular-nums">
                            {isSelected && (
                              <>
                                <span
                                  data-testid={`msf-select-order-${macro.id}`}
                                  className="text-emerald-600 dark:text-emerald-400 font-semibold"
                                >
                                  #{selectionIndex + 1}
                                </span>
                                <span className="mx-1.5" aria-hidden="true">·</span>
                              </>
                            )}
                            <span>{MACRO_SCOPE_LABELS[macro.category]}</span>
                            <span className="mx-1.5" aria-hidden="true">·</span>
                            <span>
                              {macro.commands.length} step{macro.commands.length === 1 ? '' : 's'}
                            </span>
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          data-testid={`msf-export-macro-${macro.id}`}
                          onClick={() => handleExportSingleMacro(macro)}
                          title="Export macro as JSON"
                          aria-label={`Export ${macro.name} as JSON`}
                          className="p-1.5 rounded-lg text-zinc-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-emerald-500/10 transition-colors"
                        >
                          <Download size={12} />
                        </button>
                        <button
                          type="button"
                          data-testid={`msf-edit-macro-${macro.id}`}
                          onClick={() => openEditMacroForm(macro)}
                          title="Edit macro"
                          className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors"
                        >
                          <Edit3 size={12} />
                        </button>
                        <button
                          type="button"
                          data-testid={`msf-delete-macro-${macro.id}`}
                          onClick={() => handleDeleteMacro(macro.id)}
                          title="Delete macro"
                          className="p-1.5 rounded-lg text-zinc-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>

                    {macro.description && (
                      <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
                        {macro.description}
                      </p>
                    )}

                    <div className="px-2.5 py-2 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-300 space-y-0.5 max-h-24 overflow-y-auto">
                      {macro.commands.map((cmd, idx) => (
                        <div key={`${macro.id}-cmd-${idx}`} className="truncate">
                          <span className="text-zinc-600 select-none mr-1.5">{idx + 1}.</span>
                          <span className="text-emerald-300">{cmd}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
                    <div className="flex flex-col gap-0.5 min-w-0">
                      <label
                        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-zinc-700 dark:text-zinc-300 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer select-none"
                        title="Automatically trigger this macro when the tab is opened"
                      >
                        <input
                          type="checkbox"
                          checked={Boolean(macro.autoRun)}
                          onChange={() => handleToggleAutoRun(macro.id)}
                          data-testid={`msf-autorun-checkbox-${macro.id}`}
                          className="w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-700 accent-emerald-600 cursor-pointer shrink-0"
                        />
                        <span className="truncate">Auto-run</span>
                      </label>
                      <span className="text-[10px] font-mono tabular-nums text-zinc-500 truncate">
                        {macro.lastRunAt
                          ? `Last run ${new Date(macro.lastRunAt).toLocaleTimeString([], { hour12: false })}`
                          : 'Ready'}
                      </span>
                    </div>
                    <button
                      type="button"
                      data-testid={`msf-run-macro-${macro.id}`}
                      onClick={() => handleRunMacro(macro)}
                      className="px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 hover:opacity-90 text-white dark:text-zinc-900 text-[11px] font-semibold inline-flex items-center gap-1.5 transition-opacity whitespace-nowrap shrink-0"
                    >
                      <Zap size={11} />
                      Run Macro
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Template Library Section */}
      <div
        data-testid="msf-template-library-panel"
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5"
      >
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
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Browse ready-to-run security assessment macros and add them to your Saved Macros list with a single click.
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
                  const isActive = templateCategoryFilter === scope;
                  return (
                    <button
                      key={scope}
                      type="button"
                      data-testid={`msf-template-filter-${scope}`}
                      onClick={() => setTemplateCategoryFilter(scope)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap',
                        isActive
                          ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                          : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                      )}
                    >
                      {scope === 'all' ? 'All' : MACRO_SCOPE_LABELS[scope]}
                    </button>
                  );
                }
              )}
            </div>

            {unsavedFilteredTemplates.length > 0 && (
              <button
                type="button"
                data-testid="msf-add-all-templates-btn"
                onClick={handleAddAllFilteredTemplates}
                className="px-3 py-1.5 rounded-xl text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
              >
                <Plus size={13} />
                Add All ({unsavedFilteredTemplates.length})
              </button>
            )}
          </div>
        </div>

        {/* Search Input */}
        <div className="relative max-w-md">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
          <input
            type="text"
            value={templateSearchQuery}
            onChange={(e) => setTemplateSearchQuery(e.target.value)}
            placeholder="Search templates by task, command, or topic..."
            data-testid="msf-template-search-input"
            aria-label="Search macro template library"
            className="w-full pl-9 pr-8 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
          {templateSearchQuery && (
            <button
              type="button"
              onClick={() => setTemplateSearchQuery('')}
              aria-label="Clear template search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            >
              <X size={13} />
            </button>
          )}
        </div>

        {/* Template Grid */}
        {filteredTemplates.length === 0 ? (
          <div className="p-8 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              No security task templates match your current filter.
            </p>
            <button
              type="button"
              onClick={() => {
                setTemplateCategoryFilter('all');
                setTemplateSearchQuery('');
              }}
              className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {filteredTemplates.map((template) => {
              const isAlreadySaved = savedMacroSignatures.has(getMacroSignature(template));
              return (
                <div
                  key={template.id}
                  data-testid={`msf-template-card-${template.id}`}
                  className={clsx(
                    'p-4 rounded-xl border flex flex-col justify-between gap-3 transition-colors',
                    isAlreadySaved
                      ? 'bg-emerald-500/5 border-emerald-500/30'
                      : 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                  )}
                >
                  <div className="space-y-2 min-w-0">
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {template.name}
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 font-mono tabular-nums">
                        <span>{template.taskArea}</span>
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        <span>{MACRO_SCOPE_LABELS[template.category]}</span>
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        <span>
                          {template.commands.length} step{template.commands.length === 1 ? '' : 's'}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
                      {template.description}
                    </p>

                    <div className="px-2.5 py-2 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-300 space-y-0.5 max-h-24 overflow-y-auto">
                      {template.commands.map((cmd, idx) => (
                        <div key={`${template.id}-cmd-${idx}`} className="truncate">
                          <span className="text-zinc-600 select-none mr-1.5">{idx + 1}.</span>
                          <span className="text-emerald-300">{cmd}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
                    <button
                      type="button"
                      data-testid={`msf-customize-template-${template.id}`}
                      onClick={() => handleCustomizeTemplate(template)}
                      className="text-[11px] font-medium text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 transition-colors whitespace-nowrap"
                    >
                      Customize
                    </button>

                    <button
                      type="button"
                      data-testid={`msf-add-template-${template.id}`}
                      onClick={() => handleAddTemplateToSaved(template)}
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
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
