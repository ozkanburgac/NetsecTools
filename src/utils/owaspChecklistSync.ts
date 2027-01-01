export const OWASP_CHECKLIST_STORAGE_KEY = 'netsec_owasp_checklist_matrix_v1';
export const OWASP_CHECKLIST_SYNCED_RUNS_KEY = 'netsec_owasp_checklist_synced_runs_v1';
export const OWASP_CHECKLIST_UPDATED_EVENT = 'netsec:owasp-checklist-updated';

export interface ScheduledRunSyncPayload {
  id: string;
  jobName: string;
  targetUrl: string;
  finishedAt: string;
  owaspComplianceScore: number | null;
  headerGrade: string | null;
  wafBlockRate: number | null;
  wafProbes: {
    probeId: string;
    probeName: string;
    owaspCode: string;
    wafBlocked: boolean;
    executionDetected: boolean;
    verdict: string;
  }[];
  owaspChecks: {
    id: string;
    categoryCode: string;
    testName: string;
    status: 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL_REVIEW';
    severity: string;
    evidence: string;
  }[];
  headerAudit?: {
    score: number;
    grade: string;
    corsIssue: string | null;
    bannerLeaks: string[];
    cookieIssues?: string[];
  } | null;
}

interface StoredChecklistRecord {
  status: 'NOT_TESTED' | 'IN_PROGRESS' | 'PASS' | 'FAIL' | 'NA';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  notes: string;
  updatedAt?: string;
}

function readSyncedRunIds(): Set<string> {
  try {
    const raw = localStorage.getItem(OWASP_CHECKLIST_SYNCED_RUNS_KEY);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set();
  } catch {
    return new Set();
  }
}

function writeSyncedRunIds(ids: Set<string>) {
  try {
    const trimmed = Array.from(ids).slice(-120);
    localStorage.setItem(OWASP_CHECKLIST_SYNCED_RUNS_KEY, JSON.stringify(trimmed));
  } catch {
    // ignore storage quota errors
  }
}

export function isRunSyncedToOwaspMatrix(runId: string): boolean {
  return readSyncedRunIds().has(runId);
}

export function syncScheduledRunToOwaspChecklist(run: ScheduledRunSyncPayload): {
  updatedCount: number;
  updatedControls: string[];
} {
  let existing: Record<string, StoredChecklistRecord> = {};
  try {
    const raw = localStorage.getItem(OWASP_CHECKLIST_STORAGE_KEY);
    if (raw) existing = JSON.parse(raw);
  } catch {
    existing = {};
  }

  const next: Record<string, StoredChecklistRecord> = { ...existing };
  const updatedControls: string[] = [];
  const now = new Date().toISOString();
  const stamp = new Date(run.finishedAt || now).toLocaleString();
  const prefix = `Scheduled run (${run.jobName} · ${stamp})`;

  const applyUpdate = (
    controlId: string,
    status: StoredChecklistRecord['status'],
    notes: string,
    severity?: StoredChecklistRecord['severity']
  ) => {
    const prev = next[controlId] || {
      status: 'NOT_TESTED',
      severity: severity || 'Medium',
      notes: '',
    };
    next[controlId] = {
      ...prev,
      status,
      severity: severity || prev.severity,
      notes,
      updatedAt: now,
    };
    if (!updatedControls.includes(controlId)) {
      updatedControls.push(controlId);
    }
  };

  const checkMap: Record<string, { controlId: string; failSeverity?: StoredChecklistRecord['severity'] }> = {
    'live-a01-cors': { controlId: 'A01-01', failSeverity: 'High' },
    'live-a02-transport': { controlId: 'A02-01', failSeverity: 'High' },
    'live-a03-csp': { controlId: 'A03-03', failSeverity: 'High' },
    'live-a05-headers': { controlId: 'A05-01', failSeverity: 'Medium' },
    'live-a05-trace': { controlId: 'A05-02', failSeverity: 'Medium' },
    'live-a06-banners': { controlId: 'A06-01', failSeverity: 'Low' },
    'live-a07-cookies': { controlId: 'A02-03', failSeverity: 'Medium' },
    'live-a08-sri': { controlId: 'A08-01', failSeverity: 'Medium' },
    'live-a10-egress-policy': { controlId: 'A10-01' },
  };

  for (const check of run.owaspChecks || []) {
    const mapping = checkMap[check.id];
    if (!mapping || check.status === 'MANUAL_REVIEW') continue;
    if (check.status === 'PASS') {
      applyUpdate(mapping.controlId, 'PASS', `${prefix}: PASS — ${check.testName}`);
    } else if (check.status === 'FAIL') {
      applyUpdate(mapping.controlId, 'FAIL', `${prefix}: FAIL — ${check.testName}`, mapping.failSeverity);
    } else if (check.status === 'WARNING') {
      applyUpdate(mapping.controlId, 'IN_PROGRESS', `${prefix}: WARNING — ${check.testName}`);
    }
  }

  for (const probe of run.wafProbes || []) {
    if (probe.verdict === 'CONNECTION_ERROR') continue;
    if (probe.probeId === 'waf-sqli-canary') {
      applyUpdate(
        'A03-01',
        probe.executionDetected ? 'FAIL' : probe.wafBlocked ? 'PASS' : 'IN_PROGRESS',
        `${prefix}: SQLi canary -> ${probe.verdict}`,
        probe.executionDetected ? 'Critical' : undefined
      );
    } else if (probe.probeId === 'waf-rce-canary') {
      applyUpdate(
        'A03-02',
        probe.executionDetected ? 'FAIL' : probe.wafBlocked ? 'PASS' : 'IN_PROGRESS',
        `${prefix}: RCE/Eval canary -> ${probe.verdict}`,
        probe.executionDetected ? 'Critical' : undefined
      );
    } else if (probe.probeId === 'waf-xss-canary') {
      applyUpdate(
        'A03-03',
        probe.executionDetected ? 'FAIL' : probe.wafBlocked ? 'PASS' : 'IN_PROGRESS',
        `${prefix}: XSS canary -> ${probe.verdict}`,
        probe.executionDetected ? 'High' : undefined
      );
    } else if (probe.probeId === 'waf-lfi-canary' || probe.probeId === 'waf-double-enc') {
      applyUpdate(
        'A01-03',
        probe.executionDetected ? 'FAIL' : probe.wafBlocked ? 'PASS' : 'IN_PROGRESS',
        `${prefix}: Traversal probe (${probe.probeName}) -> ${probe.verdict}`,
        probe.executionDetected ? 'Critical' : undefined
      );
    }
  }

  if (run.headerAudit && (!run.owaspChecks || run.owaspChecks.length === 0)) {
    const passed = run.headerAudit.score >= 70;
    applyUpdate(
      'A05-01',
      passed ? 'PASS' : 'FAIL',
      `${prefix}: Security Headers Grade ${run.headerAudit.grade} (${run.headerAudit.score}/100)`
    );
    if (run.headerAudit.corsIssue) {
      applyUpdate('A01-01', 'FAIL', `${prefix}: ${run.headerAudit.corsIssue}`, 'High');
    }
  }

  if (updatedControls.length > 0) {
    try {
      localStorage.setItem(OWASP_CHECKLIST_STORAGE_KEY, JSON.stringify(next));
      const synced = readSyncedRunIds();
      synced.add(run.id);
      writeSyncedRunIds(synced);
      window.dispatchEvent(
        new CustomEvent(OWASP_CHECKLIST_UPDATED_EVENT, {
          detail: { runId: run.id, updatedControls },
        })
      );
    } catch {
      // ignore storage errors
    }
  }

  return {
    updatedCount: updatedControls.length,
    updatedControls,
  };
}
