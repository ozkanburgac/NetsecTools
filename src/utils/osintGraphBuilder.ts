import type {
  GraphEntityType,
  MultiSourceResearchResponse,
  OsintGraphEdge,
  OsintGraphEntity,
  OsintType,
} from '../types/osint';

export interface DossierResultLike {
  query: string;
  detectedType: OsintType;
  timestamp: string;
  riskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  summary: string;
  data: Record<string, any>;
}

function makeEntityId(type: GraphEntityType, value: string): string {
  const slug = value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._@-]/g, '')
    .slice(0, 48);
  return `${type}:${slug}`;
}

function mapOsintTypeToGraphType(t: OsintType): GraphEntityType {
  switch (t) {
    case 'ip':
      return 'ip';
    case 'domain':
      return 'domain';
    case 'url':
      return 'url';
    case 'email':
      return 'email';
    case 'username':
      return 'username';
    case 'hash':
      return 'hash';
    case 'asn':
      return 'asn';
    default:
      return 'domain';
  }
}

function normalizeHostname(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^\*\./, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/\.$/, '');
}

/**
 * Infers implicit cross-entity associations across any collection of OSINT entities
 * (e.g. email -> domain, url -> domain, subdomain -> parent domain).
 */
export function inferCrossEntityEdges(
  entities: OsintGraphEntity[],
  existingEdges: OsintGraphEdge[]
): OsintGraphEdge[] {
  const edgeMap = new Map<string, OsintGraphEdge>();
  existingEdges.forEach((e) => edgeMap.set(`${e.source}->${e.target}:${e.label}`, e));

  const addEdge = (source: string, target: string, label: string, transform = 'auto_correlate') => {
    if (!source || !target || source === target) return;
    const key = `${source}->${target}:${label}`;
    if (edgeMap.has(key)) return;
    edgeMap.set(key, {
      id: `edge-${source}-${target}-${label.toLowerCase().replace(/[^a-z0-9]/g, '_')}`,
      source,
      target,
      label,
      transform,
    });
  };

  const domainByHost = new Map<string, OsintGraphEntity>();
  entities.forEach((e) => {
    if (e.type === 'domain') {
      domainByHost.set(normalizeHostname(e.value), e);
    }
  });

  entities.forEach((ent) => {
    if (ent.type === 'email' && ent.value.includes('@')) {
      const domainPart = normalizeHostname(ent.value.split('@')[1] || '');
      const domNode = domainByHost.get(domainPart);
      if (domNode) {
        addEdge(ent.id, domNode.id, 'EMAIL_DOMAIN');
      }
    } else if (ent.type === 'url') {
      const host = normalizeHostname(ent.value);
      const domNode = domainByHost.get(host);
      if (domNode) {
        addEdge(ent.id, domNode.id, 'HOSTED_ON');
      }
    } else if (ent.type === 'domain') {
      const host = normalizeHostname(ent.value);
      const parts = host.split('.');
      if (parts.length > 2) {
        const apex = parts.slice(-2).join('.');
        const parentNode = domainByHost.get(apex);
        if (parentNode && parentNode.id !== ent.id) {
          addEdge(ent.id, parentNode.id, 'SUBDOMAIN_OF');
        }
      }
    }
  });

  return Array.from(edgeMap.values());
}

/**
 * Extracts a connected set of entities and typed relationships from single-entity
 * dossier data and multi-source OSINT findings.
 */
export function buildDossierGraph(
  result: DossierResultLike | null,
  multiResult: MultiSourceResearchResponse | null
): { entities: OsintGraphEntity[]; edges: OsintGraphEdge[] } {
  const entityMap = new Map<string, OsintGraphEntity>();
  const edgeMap = new Map<string, OsintGraphEdge>();
  const now = result?.timestamp || multiResult?.timestamp || new Date().toISOString();

  const upsertEntity = (
    type: GraphEntityType,
    rawValue: string,
    source: string,
    opts?: {
      id?: string;
      label?: string;
      riskLevel?: OsintGraphEntity['riskLevel'];
      properties?: OsintGraphEntity['properties'];
    }
  ): OsintGraphEntity | null => {
    const value = String(rawValue || '').trim();
    if (!value) return null;
    const id = opts?.id || makeEntityId(type, value);
    const existing = entityMap.get(id);
    if (existing) {
      const merged: OsintGraphEntity = {
        ...existing,
        riskLevel:
          opts?.riskLevel && opts.riskLevel !== 'Clean' ? opts.riskLevel : existing.riskLevel,
        properties: { ...(existing.properties || {}), ...(opts?.properties || {}) },
      };
      entityMap.set(id, merged);
      return merged;
    }
    const created: OsintGraphEntity = {
      id,
      type,
      label: opts?.label || value,
      value,
      source,
      riskLevel: opts?.riskLevel || 'Clean',
      properties: opts?.properties,
      discoveredAt: now,
    };
    entityMap.set(id, created);
    return created;
  };

  const addEdge = (source: string, target: string, label: string, transform = 'osint_dossier') => {
    if (!source || !target || source === target) return;
    if (!entityMap.has(source) || !entityMap.has(target)) return;
    const key = `${source}->${target}:${label}`;
    if (edgeMap.has(key)) return;
    edgeMap.set(key, {
      id: `edge-${source}-${target}-${label.toLowerCase().replace(/[^a-z0-9]/g, '_')}`,
      source,
      target,
      label,
      transform,
    });
  };

  let rootEntity: OsintGraphEntity | null = null;
  if (result) {
    const rootType = mapOsintTypeToGraphType(result.detectedType);
    rootEntity = upsertEntity(rootType, result.query, 'Primary Target', {
      riskLevel: result.threatLevel,
      properties: {
        riskScore: result.riskScore,
        detectedType: result.detectedType,
      },
    });

    const data = result.data || {};

    if (rootEntity && (result.detectedType === 'domain' || result.detectedType === 'url')) {
      const ipv4s: string[] = Array.isArray(data.ipResolutions?.ipv4) ? data.ipResolutions.ipv4 : [];
      ipv4s.slice(0, 6).forEach((ip) => {
        const node = upsertEntity('ip', ip, 'DNS A Record');
        if (node) addEdge(rootEntity!.id, node.id, 'RESOLVES_TO');
      });

      const ipv6s: string[] = Array.isArray(data.ipResolutions?.ipv6) ? data.ipResolutions.ipv6 : [];
      ipv6s.slice(0, 2).forEach((ip) => {
        const node = upsertEntity('ip', ip, 'DNS AAAA Record');
        if (node) addEdge(rootEntity!.id, node.id, 'RESOLVES_TO');
      });

      const mxList: any[] = Array.isArray(data.dns?.mx) ? data.dns.mx : [];
      mxList.slice(0, 4).forEach((mx) => {
        const host = typeof mx === 'string' ? mx : mx?.exchange;
        if (!host) return;
        const node = upsertEntity('domain', host, 'MX Mail Server', {
          properties: typeof mx === 'object' && mx?.priority != null ? { priority: mx.priority } : undefined,
        });
        if (node) addEdge(rootEntity!.id, node.id, 'MX_RECORD');
      });

      const nsList: string[] = Array.isArray(data.dns?.ns) ? data.dns.ns : [];
      nsList.slice(0, 4).forEach((ns) => {
        const node = upsertEntity('domain', ns, 'Authoritative NS');
        if (node) addEdge(rootEntity!.id, node.id, 'NS_RECORD');
      });

      if (data.tls?.issuer?.O) {
        const certNode = upsertEntity('ssl_cert', `${data.tls.issuer.O} (${result.query})`, 'TLS Inspector', {
          label: `TLS: ${data.tls.issuer.O}`,
          properties: {
            validTo: String(data.tls.validTo || '').slice(0, 10),
          },
        });
        if (certNode) addEdge(rootEntity.id, certNode.id, 'TLS_CERT');
      }

      const sans: string[] = Array.isArray(data.tls?.subjectAltNames) ? data.tls.subjectAltNames : [];
      sans.slice(0, 5).forEach((san) => {
        const cleanSan = normalizeHostname(san);
        if (!cleanSan || cleanSan === normalizeHostname(result.query)) return;
        const node = upsertEntity('domain', cleanSan, 'TLS SAN');
        if (node) addEdge(rootEntity!.id, node.id, 'TLS_SAN');
      });

      const whoisEmails: string[] = Array.isArray(data.emails) ? data.emails : [];
      whoisEmails.slice(0, 4).forEach((eml) => {
        const node = upsertEntity('email', eml, 'Domain Contact');
        if (node) addEdge(rootEntity!.id, node.id, 'CONTACT_EMAIL');
      });
    }

    if (rootEntity && result.detectedType === 'ip') {
      const ptrs: string[] = Array.isArray(data.reverseDns) ? data.reverseDns : [];
      ptrs.slice(0, 5).forEach((ptr) => {
        const node = upsertEntity('domain', ptr, 'Reverse DNS');
        if (node) addEdge(rootEntity!.id, node.id, 'PTR_RECORD');
      });

      if (data.network?.asn) {
        const asnNode = upsertEntity('asn', String(data.network.asn), 'BGP Routing', {
          properties: data.network?.org ? { organization: String(data.network.org) } : undefined,
        });
        if (asnNode) addEdge(rootEntity.id, asnNode.id, 'BELONGS_TO_ASN');
      }

      if (data.network?.org) {
        const orgNode = upsertEntity('organization', String(data.network.org), 'Network Owner');
        if (orgNode) addEdge(rootEntity.id, orgNode.id, 'OWNED_BY');
      }

      const ports: any[] = Array.isArray(data.network?.openPorts) ? data.network.openPorts : [];
      ports.slice(0, 6).forEach((p) => {
        const svcNode = upsertEntity('service', `${result.query}:${p}`, 'Port Probe', {
          label: `Port ${p}`,
        });
        if (svcNode) addEdge(rootEntity!.id, svcNode.id, 'OPEN_PORT');
      });
    }

    if (rootEntity && result.detectedType === 'email') {
      if (data.domain) {
        const domNode = upsertEntity('domain', String(data.domain), 'Mailbox Domain');
        if (domNode) addEdge(rootEntity.id, domNode.id, 'EMAIL_DOMAIN');
      }
      const mxList: any[] = Array.isArray(data.mxRecords) ? data.mxRecords : [];
      mxList.slice(0, 3).forEach((mx) => {
        const host = typeof mx === 'string' ? mx : mx?.exchange;
        if (!host) return;
        const node = upsertEntity('domain', host, 'Mail Exchanger');
        if (node) addEdge(rootEntity!.id, node.id, 'MX_HOST');
      });
      if (data.gravatar?.displayName) {
        const usrNode = upsertEntity('username', String(data.gravatar.displayName), 'Gravatar');
        if (usrNode) addEdge(rootEntity.id, usrNode.id, 'IDENTITY_MATCH');
      }
    }

    if (rootEntity && result.detectedType === 'username') {
      const profiles: any[] = Array.isArray(data.profiles) ? data.profiles : [];
      profiles
        .filter((p) => p?.exists)
        .slice(0, 8)
        .forEach((p) => {
          const urlNode = upsertEntity('url', p.profileUrl || `${p.platform}/${result.query}`, p.platform || 'Platform', {
            label: `${p.platform}: ${result.query}`,
          });
          if (urlNode) addEdge(rootEntity!.id, urlNode.id, 'PROFILE_ON');
        });
    }

    if (rootEntity && result.detectedType === 'asn' && data.organization) {
      const orgNode = upsertEntity('organization', String(data.organization), 'BGP Registry');
      if (orgNode) addEdge(rootEntity.id, orgNode.id, 'OWNED_BY');
    }
  }

  // Merge multi-source suggested entities & edges
  if (multiResult) {
    const idRemap = new Map<string, string>();
    (multiResult.suggestedEntities || []).forEach((ent) => {
      // Match existing entity by (type, lowercased value) so dossier & multi-source unify cleanly
      const canonicalId = makeEntityId(ent.type, ent.value);
      const existingByCanonical = entityMap.get(canonicalId);
      const targetId = existingByCanonical ? existingByCanonical.id : ent.id;
      idRemap.set(ent.id, targetId);

      upsertEntity(ent.type, ent.value, ent.source, {
        id: targetId,
        label: ent.label,
        riskLevel: ent.riskLevel,
        properties: ent.properties,
      });
    });

    (multiResult.suggestedEdges || []).forEach((ed) => {
      const src = idRemap.get(ed.source) || ed.source;
      const tgt = idRemap.get(ed.target) || ed.target;
      addEdge(src, tgt, ed.label, ed.transform);
    });

    // Ensure every discovered entity connects to rootEntity if not yet linked
    if (rootEntity) {
      const linkedNodeIds = new Set<string>([rootEntity.id]);
      edgeMap.forEach((e) => {
        linkedNodeIds.add(e.source);
        linkedNodeIds.add(e.target);
      });

      entityMap.forEach((ent) => {
        if (!linkedNodeIds.has(ent.id)) {
          addEdge(rootEntity!.id, ent.id, ent.source.toUpperCase().replace(/[^A-Z0-9]+/g, '_').slice(0, 20) || 'LINKED');
        }
      });
    }
  }

  const finalEntities = Array.from(entityMap.values());
  const finalEdges = inferCrossEntityEdges(finalEntities, Array.from(edgeMap.values()));

  return {
    entities: finalEntities,
    edges: finalEdges,
  };
}
