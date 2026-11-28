import { parseNmapOutput, NmapHostResult, NmapPort } from './nmapParser';

export interface SavedNmapSnapshot {
  id: string;
  label: string;
  target: string;
  date: string;
  output: string;
  command?: string;
}

export type PortDiffChange = 'added' | 'removed' | 'changed' | 'unchanged';

export interface PortDiffEntry {
  hostKey: string;
  hostLabel: string;
  port: number;
  protocol: string;
  change: PortDiffChange;
  baselineService?: string;
  baselineVersion?: string;
  currentService?: string;
  currentVersion?: string;
}

export interface HostDiffSummary {
  hostKey: string;
  hostLabel: string;
  hostChange: 'added' | 'removed' | 'present';
  addedPorts: PortDiffEntry[];
  removedPorts: PortDiffEntry[];
  changedPorts: PortDiffEntry[];
  unchangedPorts: PortDiffEntry[];
}

export interface NmapDiffReport {
  baselineId: string;
  baselineLabel: string;
  baselineDate: string;
  currentTarget: string;
  currentDate: string;
  totalAdded: number;
  totalRemoved: number;
  totalChanged: number;
  totalUnchanged: number;
  hosts: HostDiffSummary[];
  allEntries: PortDiffEntry[];
}

export const NMAP_SNAPSHOTS_STORAGE_KEY = 'nmap_saved_snapshots_v1';
const MAX_SAVED_SNAPSHOTS = 25;

export function loadSavedNmapSnapshots(): SavedNmapSnapshot[] {
  try {
    const raw = localStorage.getItem(NMAP_SNAPSHOTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is SavedNmapSnapshot =>
        item &&
        typeof item.id === 'string' &&
        typeof item.label === 'string' &&
        typeof item.target === 'string' &&
        typeof item.date === 'string' &&
        typeof item.output === 'string'
    );
  } catch {
    return [];
  }
}

export function persistSavedNmapSnapshots(snapshots: SavedNmapSnapshot[]): void {
  try {
    localStorage.setItem(
      NMAP_SNAPSHOTS_STORAGE_KEY,
      JSON.stringify(snapshots.slice(0, MAX_SAVED_SNAPSHOTS))
    );
  } catch (e) {
    console.error('Failed to persist Nmap snapshots', e);
  }
}

export function getHostComparisonKey(host: NmapHostResult): string {
  if (host.ip && host.ip.trim()) return host.ip.trim().toLowerCase();
  if (host.hostname && host.hostname.trim()) return host.hostname.trim().toLowerCase();
  return host.host.trim().toLowerCase();
}

function getOpenPortsMap(host?: NmapHostResult): Map<string, NmapPort> {
  const map = new Map<string, NmapPort>();
  if (!host) return map;
  for (const p of host.ports) {
    if (p.state === 'open') {
      map.set(`${p.port}/${p.protocol.toLowerCase()}`, p);
    }
  }
  return map;
}

export function compareNmapScans(
  baseline: SavedNmapSnapshot,
  current: { target: string; date: string; output: string }
): NmapDiffReport {
  const baseParsed = parseNmapOutput(baseline.output);
  const currParsed = parseNmapOutput(current.output);

  const baseHostMap = new Map<string, NmapHostResult>();
  for (const h of baseParsed.hosts) {
    baseHostMap.set(getHostComparisonKey(h), h);
  }

  const currHostMap = new Map<string, NmapHostResult>();
  for (const h of currParsed.hosts) {
    currHostMap.set(getHostComparisonKey(h), h);
  }

  const allHostKeys = Array.from(new Set([...currHostMap.keys(), ...baseHostMap.keys()])).sort();

  const hosts: HostDiffSummary[] = [];
  const allEntries: PortDiffEntry[] = [];
  let totalAdded = 0;
  let totalRemoved = 0;
  let totalChanged = 0;
  let totalUnchanged = 0;

  for (const hostKey of allHostKeys) {
    const baseHost = baseHostMap.get(hostKey);
    const currHost = currHostMap.get(hostKey);
    const hostLabel = currHost?.host || baseHost?.host || hostKey;
    const hostChange: HostDiffSummary['hostChange'] =
      currHost && baseHost ? 'present' : currHost ? 'added' : 'removed';

    const baseOpen = getOpenPortsMap(baseHost);
    const currOpen = getOpenPortsMap(currHost);

    const allPortKeys = Array.from(new Set([...currOpen.keys(), ...baseOpen.keys()])).sort((a, b) => {
      const [pa] = a.split('/');
      const [pb] = b.split('/');
      return parseInt(pa, 10) - parseInt(pb, 10);
    });

    const addedPorts: PortDiffEntry[] = [];
    const removedPorts: PortDiffEntry[] = [];
    const changedPorts: PortDiffEntry[] = [];
    const unchangedPorts: PortDiffEntry[] = [];

    for (const pk of allPortKeys) {
      const bp = baseOpen.get(pk);
      const cp = currOpen.get(pk);

      if (cp && !bp) {
        const entry: PortDiffEntry = {
          hostKey,
          hostLabel,
          port: cp.port,
          protocol: cp.protocol,
          change: 'added',
          currentService: cp.service,
          currentVersion: cp.version,
        };
        addedPorts.push(entry);
        allEntries.push(entry);
        totalAdded += 1;
      } else if (bp && !cp) {
        const entry: PortDiffEntry = {
          hostKey,
          hostLabel,
          port: bp.port,
          protocol: bp.protocol,
          change: 'removed',
          baselineService: bp.service,
          baselineVersion: bp.version,
        };
        removedPorts.push(entry);
        allEntries.push(entry);
        totalRemoved += 1;
      } else if (bp && cp) {
        const svcChanged = (bp.service || '').trim() !== (cp.service || '').trim();
        const verChanged = (bp.version || '').trim() !== (cp.version || '').trim();
        const change: PortDiffChange = svcChanged || verChanged ? 'changed' : 'unchanged';
        const entry: PortDiffEntry = {
          hostKey,
          hostLabel,
          port: cp.port,
          protocol: cp.protocol,
          change,
          baselineService: bp.service,
          baselineVersion: bp.version,
          currentService: cp.service,
          currentVersion: cp.version,
        };
        if (change === 'changed') {
          changedPorts.push(entry);
          totalChanged += 1;
        } else {
          unchangedPorts.push(entry);
          totalUnchanged += 1;
        }
        allEntries.push(entry);
      }
    }

    hosts.push({
      hostKey,
      hostLabel,
      hostChange,
      addedPorts,
      removedPorts,
      changedPorts,
      unchangedPorts,
    });
  }

  return {
    baselineId: baseline.id,
    baselineLabel: baseline.label,
    baselineDate: baseline.date,
    currentTarget: current.target,
    currentDate: current.date,
    totalAdded,
    totalRemoved,
    totalChanged,
    totalUnchanged,
    hosts,
    allEntries,
  };
}
