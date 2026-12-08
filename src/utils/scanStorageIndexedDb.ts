// IndexedDB Helper for Storing Scheduled Scan Jobs, Historical Scan Execution Records, Threat Logs, and Managed Address/URL Entities

export interface ScheduledScanJob {
  id: string;
  target: string;
  scanType: 'wordpress' | 'owasp' | 'waf' | 'port_scan';
  frequency: 'daily' | 'weekly' | 'monthly' | 'custom';
  executionTime: string; // e.g. "02:00"
  status: 'active' | 'paused';
  createdAt: string;
  lastRunAt?: string;
  nextRunAt: string;
}

export interface ScanHistoryRecord {
  id: string;
  jobId?: string;
  target: string;
  scanType: string;
  timestamp: string;
  healthScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  passCount: number;
  findingsSummary: string;
  detailedResultsJson: string; // Stored JSON string
}

export interface ThreatNoteItem {
  id: string;
  text: string;
  createdAt: string;
}

export interface ThreatLogEntry {
  id: string;
  timestamp: string;
  createdAtMs?: number;
  port: number;
  service: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  sourceIp: string;
  signature: string;
  details: string;
  actionTaken: string;
  category?: string;
  priorityScore?: number;
  mitigationSteps?: string[];
  acknowledged?: boolean;
  acknowledgedAt?: string;
  notes?: ThreatNoteItem[];
}

export interface EntityAnalysisRecord {
  id: string;
  timestamp: string;
  riskScore: number;
  threatSeverity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Clean';
  sourcesChecked: string[]; // e.g. ["AbuseIPDB", "VirusTotal", "Shodan", "Whois Reputation", "DNSBL"]
  findings: string[];
  summary: string;
  detailsJson?: string;
}

export interface ManagedEntity {
  id: string;
  target: string; // e.g. "185.220.101.5", "http://suspicious-login.xyz/verify", "malware-drop.com", "e3b0c44298fc1c149afbf4c..."
  type: 'IP' | 'Domain' | 'URL' | 'Hash' | 'Subnet';
  category: 'Blacklisted' | 'Whitelisted' | 'Monitored' | 'Suspicious' | 'Investigating';
  tags: string[];
  riskScore: number; // 0-100
  threatSeverity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Clean';
  notes?: string;
  createdAt: string;
  lastAnalyzedAt?: string;
  analysisHistory: EntityAnalysisRecord[];
}

const DB_NAME = 'NetSec_ScanHistory_DB';
const DB_VERSION = 3; // Incremented for address_entities store
const JOBS_STORE = 'scheduled_jobs';
const HISTORY_STORE = 'scan_history';
const THREAT_STORE = 'threat_logs';
const ENTITIES_STORE = 'address_entities';

export function openScanDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onerror = (event) => {
      console.error('IndexedDB error:', event);
      reject('Failed to open IndexedDB');
    };

    request.onsuccess = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      resolve(db);
    };

    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;

      if (!db.objectStoreNames.contains(JOBS_STORE)) {
        const jobStore = db.createObjectStore(JOBS_STORE, { keyPath: 'id' });
        jobStore.createIndex('target', 'target', { unique: false });
        jobStore.createIndex('status', 'status', { unique: false });
      }

      if (!db.objectStoreNames.contains(HISTORY_STORE)) {
        const historyStore = db.createObjectStore(HISTORY_STORE, { keyPath: 'id' });
        historyStore.createIndex('timestamp', 'timestamp', { unique: false });
        historyStore.createIndex('target', 'target', { unique: false });
        historyStore.createIndex('scanType', 'scanType', { unique: false });
      }

      if (!db.objectStoreNames.contains(THREAT_STORE)) {
        const threatStore = db.createObjectStore(THREAT_STORE, { keyPath: 'id' });
        threatStore.createIndex('timestamp', 'timestamp', { unique: false });
        threatStore.createIndex('severity', 'severity', { unique: false });
        threatStore.createIndex('port', 'port', { unique: false });
      }

      if (!db.objectStoreNames.contains(ENTITIES_STORE)) {
        const entityStore = db.createObjectStore(ENTITIES_STORE, { keyPath: 'id' });
        entityStore.createIndex('target', 'target', { unique: false });
        entityStore.createIndex('type', 'type', { unique: false });
        entityStore.createIndex('category', 'category', { unique: false });
        entityStore.createIndex('riskScore', 'riskScore', { unique: false });
      }
    };
  });
}

// Scheduled Jobs API
export async function getAllScheduledJobs(): Promise<ScheduledScanJob[]> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(JOBS_STORE, 'readonly');
    const store = tx.objectStore(JOBS_STORE);
    const request = store.getAll();

    request.onsuccess = () => resolve(request.result || []);
    request.onerror = () => reject('Error fetching scheduled jobs');
  });
}

export async function saveScheduledJob(job: ScheduledScanJob): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(JOBS_STORE, 'readwrite');
    const store = tx.objectStore(JOBS_STORE);
    const request = store.put(job);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error saving scheduled job');
  });
}

export async function deleteScheduledJob(jobId: string): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(JOBS_STORE, 'readwrite');
    const store = tx.objectStore(JOBS_STORE);
    const request = store.delete(jobId);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error deleting scheduled job');
  });
}

// History Records API
export async function getAllHistoryRecords(): Promise<ScanHistoryRecord[]> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(HISTORY_STORE, 'readonly');
    const store = tx.objectStore(HISTORY_STORE);
    const request = store.getAll();

    request.onsuccess = () => {
      const records: ScanHistoryRecord[] = request.result || [];
      records.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      resolve(records);
    };
    request.onerror = () => reject('Error fetching history records');
  });
}

export async function saveHistoryRecord(record: ScanHistoryRecord): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(HISTORY_STORE, 'readwrite');
    const store = tx.objectStore(HISTORY_STORE);
    const request = store.put(record);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error saving history record');
  });
}

export async function deleteHistoryRecord(recordId: string): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(HISTORY_STORE, 'readwrite');
    const store = tx.objectStore(HISTORY_STORE);
    const request = store.delete(recordId);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error deleting history record');
  });
}

export async function clearAllHistoryRecords(): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(HISTORY_STORE, 'readwrite');
    const store = tx.objectStore(HISTORY_STORE);
    const request = store.clear();

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error clearing history records');
  });
}

function resolveThreatEntryTimeMs(entry: ThreatLogEntry): number {
  if (typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)) {
    return entry.createdAtMs;
  }
  const parsed = Date.parse(entry.timestamp);
  if (!Number.isNaN(parsed)) return parsed;
  const epochMatch = entry.id.match(/(\d{13})/);
  if (epochMatch) return Number(epochMatch[1]);
  return 0;
}

// Threat Logs API (Maintains last 50 threats)
export async function getAllThreatLogs(): Promise<ThreatLogEntry[]> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readonly');
    const store = tx.objectStore(THREAT_STORE);
    const request = store.getAll();

    request.onsuccess = () => {
      const logs: ThreatLogEntry[] = request.result || [];
      logs.sort((a, b) => resolveThreatEntryTimeMs(b) - resolveThreatEntryTimeMs(a));
      resolve(logs);
    };
    request.onerror = () => reject('Error fetching threat logs');
  });
}

export async function saveThreatLog(entry: ThreatLogEntry): Promise<void> {
  const db = await openScanDb();
  const logs = await getAllThreatLogs();

  // Enforce max 50 entries in IndexedDB
  if (logs.length >= 50) {
    const oldestToPrune = logs.slice(49);
    const deleteTx = db.transaction(THREAT_STORE, 'readwrite');
    const deleteStore = deleteTx.objectStore(THREAT_STORE);
    oldestToPrune.forEach(old => deleteStore.delete(old.id));
  }

  const enrichedEntry: ThreatLogEntry = {
    ...entry,
    createdAtMs:
      typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
        ? entry.createdAtMs
        : resolveThreatEntryTimeMs(entry) || Date.now(),
  };

  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    const request = store.put(enrichedEntry);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error saving threat log');
  });
}

export async function clearAllThreatLogs(): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    const request = store.clear();

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error clearing threat logs');
  });
}

export async function bulkDeleteThreatLogs(ids: string[]): Promise<void> {
  if (ids.length === 0) return;
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    ids.forEach((id) => {
      store.delete(id);
    });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject('Error deleting selected threat logs');
  });
}

export async function bulkAcknowledgeThreatLogs(entries: ThreatLogEntry[]): Promise<ThreatLogEntry[]> {
  if (entries.length === 0) return [];
  const db = await openScanDb();
  const acknowledgedAt = new Date().toISOString();
  const updatedEntries: ThreatLogEntry[] = entries.map((entry) => ({
    ...entry,
    createdAtMs:
      typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
        ? entry.createdAtMs
        : resolveThreatEntryTimeMs(entry) || Date.now(),
    acknowledged: true,
    acknowledgedAt: entry.acknowledgedAt || acknowledgedAt,
  }));

  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    updatedEntries.forEach((item) => {
      store.put(item);
    });
    tx.oncomplete = () => resolve(updatedEntries);
    tx.onerror = () => reject('Error acknowledging selected threat logs');
  });
}

export async function appendThreatLogNote(
  entry: ThreatLogEntry,
  noteText: string
): Promise<ThreatLogEntry> {
  const trimmed = noteText.trim();
  if (!trimmed) return entry;

  const db = await openScanDb();
  const newNote: ThreatNoteItem = {
    id: `note_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    text: trimmed,
    createdAt: new Date().toISOString(),
  };

  const updatedEntry: ThreatLogEntry = {
    ...entry,
    createdAtMs:
      typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
        ? entry.createdAtMs
        : resolveThreatEntryTimeMs(entry) || Date.now(),
    notes: [...(entry.notes || []), newNote],
  };

  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    const request = store.put(updatedEntry);
    request.onsuccess = () => resolve(updatedEntry);
    request.onerror = () => reject('Error saving threat investigation note');
  });
}

export async function deleteThreatLogNote(
  entry: ThreatLogEntry,
  noteId: string
): Promise<ThreatLogEntry> {
  const db = await openScanDb();
  const updatedEntry: ThreatLogEntry = {
    ...entry,
    createdAtMs:
      typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
        ? entry.createdAtMs
        : resolveThreatEntryTimeMs(entry) || Date.now(),
    notes: (entry.notes || []).filter((n) => n.id !== noteId),
  };

  return new Promise((resolve, reject) => {
    const tx = db.transaction(THREAT_STORE, 'readwrite');
    const store = tx.objectStore(THREAT_STORE);
    const request = store.put(updatedEntry);
    request.onsuccess = () => resolve(updatedEntry);
    request.onerror = () => reject('Error deleting threat investigation note');
  });
}

// Managed Address & URL Entities API
export async function getAllManagedEntities(): Promise<ManagedEntity[]> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ENTITIES_STORE, 'readonly');
    const store = tx.objectStore(ENTITIES_STORE);
    const request = store.getAll();

    request.onsuccess = () => {
      const entities: ManagedEntity[] = request.result || [];
      entities.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      resolve(entities);
    };
    request.onerror = () => reject('Error fetching address entities');
  });
}

export async function saveManagedEntity(entity: ManagedEntity): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ENTITIES_STORE, 'readwrite');
    const store = tx.objectStore(ENTITIES_STORE);
    const request = store.put(entity);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error saving address entity');
  });
}

export async function deleteManagedEntity(id: string): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ENTITIES_STORE, 'readwrite');
    const store = tx.objectStore(ENTITIES_STORE);
    const request = store.delete(id);

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error deleting address entity');
  });
}

export async function bulkDeleteManagedEntities(ids: string[]): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ENTITIES_STORE, 'readwrite');
    const store = tx.objectStore(ENTITIES_STORE);
    let completed = 0;
    if (ids.length === 0) resolve();

    ids.forEach(id => {
      const req = store.delete(id);
      req.onsuccess = () => {
        completed++;
        if (completed === ids.length) resolve();
      };
      req.onerror = () => reject('Error during bulk deletion');
    });
  });
}

export async function clearAllManagedEntities(): Promise<void> {
  const db = await openScanDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ENTITIES_STORE, 'readwrite');
    const store = tx.objectStore(ENTITIES_STORE);
    const request = store.clear();

    request.onsuccess = () => resolve();
    request.onerror = () => reject('Error clearing address entities');
  });
}

