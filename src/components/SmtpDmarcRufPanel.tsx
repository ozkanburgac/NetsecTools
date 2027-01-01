import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import {
  Globe,
  Upload,
  RefreshCw,
  Loader2,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Rss,
  Plus,
  Trash2,
  Play,
  Pause,
  Copy,
  Check,
  Download,
  Search,
  MapPin,
  FileCode2,
  Sparkles,
  ExternalLink,
  Layers,
  Clock,
  Activity,
  Shield,
  Filter,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

// ============================================================================
// TYPES (MATCHING SERVER CONTRACT)
// ============================================================================

type RufSourceType = 'manual_xml' | 'file_upload' | 'webhook_push' | 'auto_feed';
type RufReportType = 'ruf_forensic' | 'dmarc_feedback';
type RufDisposition = 'reject' | 'quarantine' | 'none';

interface RufFeedRecord {
  id: string;
  name: string;
  url: string;
  hasAuthHeader: boolean;
  authHeaderPreview: string | null;
  pollIntervalMinutes: number;
  enabled: boolean;
  lastSyncedAt: number | null;
  lastStatus: 'idle' | 'ok' | 'error';
  lastError: string | null;
  lastIngestedCount: number;
  totalIngestedCount: number;
  createdAt: number;
  updatedAt: number;
}

interface RufBatchRecord {
  id: string;
  feedId: string | null;
  feedName: string;
  sourceType: RufSourceType;
  orgName: string;
  reportId: string;
  policyDomain: string;
  recordCount: number;
  newRecordCount: number;
  duplicateCount: number;
  failureMessageCount: number;
  xmlBytes: number;
  createdAt: number;
}

interface RufFailureRecord {
  id: string;
  batchId: string;
  fingerprint: string;
  reportType: RufReportType;
  reportId: string;
  orgName: string;
  policyDomain: string;
  policyP: string;
  sourceIp: string;
  msgCount: number;
  disposition: RufDisposition;
  dkimResult: string;
  spfResult: string;
  dmarcAligned: boolean;
  spfAligned: boolean;
  dkimAligned: boolean;
  headerFrom: string;
  envelopeFrom: string;
  dkimDomain: string;
  spfDomain: string;
  subject: string;
  messageId: string;
  failureReason: string;
  country: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  geoSource: 'geoip-lite' | 'unmapped';
  eventTimestamp: number;
  createdAt: number;
}

interface OffendingIpCluster {
  ip: string;
  country: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  geoSource: 'geoip-lite' | 'unmapped';
  totalMessages: number;
  failureRecords: number;
  rejectCount: number;
  quarantineCount: number;
  noneCount: number;
  spfFailMessages: number;
  dkimFailMessages: number;
  dualFailMessages: number;
  dominantDisposition: RufDisposition;
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  targetedDomains: string[];
  reportingOrgs: string[];
  sampleReasons: string[];
  sampleSubjects: string[];
  firstSeenAt: number;
  lastSeenAt: number;
}

interface CountryOffenderSummary {
  country: string;
  uniqueIps: number;
  totalMessages: number;
  rejectMessages: number;
  quarantineMessages: number;
  sharePct: number;
}

interface DmarcRufOverview {
  stats: {
    totalFailureMessages: number;
    totalFailureRecords: number;
    uniqueOffendingIps: number;
    geolocatedIps: number;
    unmappedIps: number;
    uniqueCountries: number;
    uniqueTargetedDomains: number;
    rejectMessages: number;
    quarantineMessages: number;
    noneMessages: number;
    enforcementRatePct: number;
    dualAuthFailureRatePct: number;
    activeFeeds: number;
    totalFeeds: number;
    totalBatches: number;
  };
  availableDomains: string[];
  clusters: OffendingIpCluster[];
  countries: CountryOffenderSummary[];
  recentRecords: RufFailureRecord[];
  feeds: RufFeedRecord[];
  recentBatches: RufBatchRecord[];
  generatedAt: number;
}

export interface SmtpDmarcRufPanelProps {
  defaultDomain?: string;
  onNavigateTab?: (tabId: string) => void;
}

// ============================================================================
// CONSTANTS & HELPERS
// ============================================================================

const WORLD_ATLAS_URL = 'https://unpkg.com/world-atlas@2.0.2/countries-110m.json';
let cachedRufWorldTopology: any | null = null;

function buildSampleRufXml(domain: string): string {
  const cleanDomain = (domain || 'corp.example.com').replace(/[^a-zA-Z0-9.-]/g, '') || 'corp.example.com';
  const nowSec = Math.floor(Date.now() / 1000);
  const beginSec = nowSec - 3600;
  const isoNow = new Date().toISOString();

  return `<?xml version="1.0" encoding="UTF-8"?>
<ruf_feed>
  <feedback>
    <report_metadata>
      <org_name>Google Mail Security</org_name>
      <email>noreply-dmarc-support@google.com</email>
      <report_id>ruf-demo-${nowSec}-a</report_id>
      <date_range>
        <begin>${beginSec}</begin>
        <end>${nowSec}</end>
      </date_range>
    </report_metadata>
    <policy_published>
      <domain>${cleanDomain}</domain>
      <adkim>r</adkim>
      <aspf>r</aspf>
      <p>reject</p>
      <sp>reject</sp>
      <pct>100</pct>
    </policy_published>
    <record>
      <row>
        <source_ip>185.220.101.1</source_ip>
        <count>42</count>
        <policy_evaluated>
          <disposition>reject</disposition>
          <dkim>fail</dkim>
          <spf>fail</spf>
          <reason>
            <type>spoofed_header_from</type>
            <comment>Unauthorized Tor/proxy relay spoofing executive payroll sender</comment>
          </reason>
        </policy_evaluated>
      </row>
      <identifiers>
        <header_from>${cleanDomain}</header_from>
        <envelope_from>bounce@mail-relay-untrusted.xyz</envelope_from>
      </identifiers>
      <auth_results>
        <dkim>
          <domain>mail-relay-untrusted.xyz</domain>
          <result>fail</result>
        </dkim>
        <spf>
          <domain>mail-relay-untrusted.xyz</domain>
          <result>fail</result>
        </spf>
      </auth_results>
      <subject>URGENT: Wire Transfer Approval Required Today</subject>
      <message_id>&lt;bec-9914@mail-relay-untrusted.xyz&gt;</message_id>
    </record>
    <record>
      <row>
        <source_ip>103.21.244.8</source_ip>
        <count>27</count>
        <policy_evaluated>
          <disposition>quarantine</disposition>
          <dkim>fail</dkim>
          <spf>fail</spf>
          <reason>
            <type>spf_alignment_mismatch</type>
            <comment>Envelope-From domain misaligned with Header-From</comment>
          </reason>
        </policy_evaluated>
      </row>
      <identifiers>
        <header_from>billing.${cleanDomain}</header_from>
        <envelope_from>mailer@invoice-notice-portal.net</envelope_from>
      </identifiers>
      <auth_results>
        <dkim>
          <domain>invoice-notice-portal.net</domain>
          <result>none</result>
        </dkim>
        <spf>
          <domain>invoice-notice-portal.net</domain>
          <result>softfail</result>
        </spf>
      </auth_results>
      <subject>Overdue Invoice #INV-88412 Attached</subject>
      <message_id>&lt;inv-88412@invoice-notice-portal.net&gt;</message_id>
    </record>
    <record>
      <row>
        <source_ip>198.51.100.24</source_ip>
        <count>11</count>
        <policy_evaluated>
          <disposition>none</disposition>
          <dkim>fail</dkim>
          <spf>pass</spf>
          <reason>
            <type>dkim_signature_broken</type>
            <comment>DKIM body hash mismatch after legacy forwarding gateway</comment>
          </reason>
        </policy_evaluated>
      </row>
      <identifiers>
        <header_from>${cleanDomain}</header_from>
        <envelope_from>${cleanDomain}</envelope_from>
      </identifiers>
      <auth_results>
        <dkim>
          <domain>${cleanDomain}</domain>
          <result>fail</result>
        </dkim>
        <spf>
          <domain>${cleanDomain}</domain>
          <result>pass</result>
        </spf>
      </auth_results>
      <subject>Quarterly Partner Newsletter</subject>
    </record>
  </feedback>

  <forensic_report>
    <org_name>Microsoft EOP Forensic Feed</org_name>
    <report_id>ruf-forensic-${nowSec}-b</report_id>
    <arrival_date>${isoNow}</arrival_date>
    <source_ip>91.198.174.192</source_ip>
    <count>19</count>
    <policy_domain>${cleanDomain}</policy_domain>
    <header_from>security@${cleanDomain}</header_from>
    <envelope_from>alerts@sso-verify-login.org</envelope_from>
    <spf_result>fail</spf_result>
    <dkim_result>fail</dkim_result>
    <dmarc_result>fail</dmarc_result>
    <disposition>reject</disposition>
    <subject>Password Expiration Notice — Immediate Action Required</subject>
    <message_id>&lt;phish-4021@sso-verify-login.org&gt;</message_id>
    <failure_reason>Credential harvesting spoofing attempt failing both SPF and DKIM</failure_reason>
  </forensic_report>

  <forensic_report>
    <org_name>Proofpoint RUF Collector</org_name>
    <report_id>ruf-forensic-${nowSec}-c</report_id>
    <arrival_date>${isoNow}</arrival_date>
    <source_ip>45.33.32.156</source_ip>
    <count>14</count>
    <policy_domain>${cleanDomain}</policy_domain>
    <header_from>hr@${cleanDomain}</header_from>
    <envelope_from>docs@benefits-update-cloud.info</envelope_from>
    <spf_result>fail</spf_result>
    <dkim_result>none</dkim_result>
    <dmarc_result>fail</dmarc_result>
    <disposition>quarantine</disposition>
    <subject>Updated 2026 Benefits Enrollment PDF</subject>
    <message_id>&lt;hr-904@benefits-update-cloud.info&gt;</message_id>
    <failure_reason>Unauthenticated external VPS impersonating HR sender address</failure_reason>
  </forensic_report>

  <forensic_report>
    <org_name>Mimecast Forensic Relay</org_name>
    <report_id>ruf-forensic-${nowSec}-d</report_id>
    <arrival_date>${isoNow}</arrival_date>
    <source_ip>177.71.207.110</source_ip>
    <count>31</count>
    <policy_domain>${cleanDomain}</policy_domain>
    <header_from>finance@${cleanDomain}</header_from>
    <envelope_from>remittance@fast-wire-confirm.biz</envelope_from>
    <spf_result>fail</spf_result>
    <dkim_result>fail</dkim_result>
    <dmarc_result>fail</dmarc_result>
    <disposition>reject</disposition>
    <subject>ACH Remittance Bank Account Change Request</subject>
    <message_id>&lt;ach-7741@fast-wire-confirm.biz&gt;</message_id>
    <failure_reason>High-volume BEC impersonation burst rejected by DMARC p=reject</failure_reason>
  </forensic_report>
</ruf_feed>`;
}

function getClusterColor(cluster: OffendingIpCluster): string {
  if (cluster.dominantDisposition === 'reject' || cluster.riskLevel === 'critical') return '#f43f5e';
  if (cluster.dominantDisposition === 'quarantine' || cluster.riskLevel === 'high') return '#f59e0b';
  return '#0ea5e9';
}

function formatRelTime(ts: number | null): string {
  if (!ts) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpDmarcRufPanel({ defaultDomain, onNavigateTab }: SmtpDmarcRufPanelProps) {
  const { showToast } = useToast();

  const [overview, setOverview] = useState<DmarcRufOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Filters
  const [domainFilter, setDomainFilter] = useState<string>('all');
  const [dispositionFilter, setDispositionFilter] = useState<string>('all');
  const [authFailureFilter, setAuthFailureFilter] = useState<string>('all');
  const [hoursFilter, setHoursFilter] = useState<number>(0);
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Sub-section navigation
  const [subView, setSubView] = useState<'records' | 'ingest' | 'feeds'>('records');
  const [recordsMode, setRecordsMode] = useState<'leaderboard' | 'events'>('leaderboard');

  // Map & selection state
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [hoveredCluster, setHoveredCluster] = useState<{
    cluster: OffendingIpCluster;
    x: number;
    y: number;
  } | null>(null);
  const [worldGeo, setWorldGeo] = useState<any | null>(null);
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const [mapSize, setMapSize] = useState<{ width: number; height: number }>({ width: 780, height: 370 });

  // XML Ingestor state
  const [xmlInput, setXmlInput] = useState<string>('');
  const [xmlFeedLabel, setXmlFeedLabel] = useState<string>('Manual Forensic Report');
  const [ingesting, setIngesting] = useState(false);
  const [lastIngestSummary, setLastIngestSummary] = useState<{
    parsedRecords: number;
    newFailureRecordsStored: number;
    duplicatesSkipped: number;
    failureMessageVolume: number;
    geolocatedIps: number;
    unmappedIps: number;
    triggeredSpikeAlerts: number;
    warnings: string[];
  } | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Automated RUF Feed form state
  const [feedName, setFeedName] = useState('');
  const [feedUrl, setFeedUrl] = useState('');
  const [feedAuthHeader, setFeedAuthHeader] = useState('');
  const [feedInterval, setFeedInterval] = useState<number>(60);
  const [creatingFeed, setCreatingFeed] = useState(false);
  const [syncingFeedId, setSyncingFeedId] = useState<string | null>(null);
  const [syncingAll, setSyncingAll] = useState(false);

  // Actions
  const [escalatingIp, setEscalatingIp] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);

  // Load overview from API
  const fetchOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      else setRefreshing(true);
      try {
        const params = new URLSearchParams();
        if (domainFilter !== 'all') params.set('domain', domainFilter);
        if (dispositionFilter !== 'all') params.set('disposition', dispositionFilter);
        if (authFailureFilter !== 'all') params.set('authFailure', authFailureFilter);
        if (hoursFilter > 0) params.set('hours', String(hoursFilter));
        if (searchQuery.trim()) params.set('search', searchQuery.trim());

        const res = await fetch(`/api/smtp/ruf/overview?${params.toString()}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to load DMARC RUF overview.');
        setOverview(data);
      } catch (err: any) {
        showToast(err?.message || 'Failed to load DMARC RUF overview.', 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [domainFilter, dispositionFilter, authFailureFilter, hoursFilter, searchQuery, showToast]
  );

  useEffect(() => {
    const t = setTimeout(() => {
      fetchOverview(overview !== null);
    }, 150);
    return () => clearTimeout(t);
  }, [fetchOverview]);

  // Load World Atlas TopoJSON once
  useEffect(() => {
    let cancelled = false;
    const loadMap = async () => {
      try {
        if (cachedRufWorldTopology) {
          if (!cancelled) setWorldGeo(feature(cachedRufWorldTopology, cachedRufWorldTopology.objects.countries));
          return;
        }
        const res = await fetch(WORLD_ATLAS_URL);
        if (!res.ok) return;
        const topo = await res.json();
        cachedRufWorldTopology = topo;
        if (!cancelled) {
          setWorldGeo(feature(topo, topo.objects.countries));
        }
      } catch {
        // Graticule fallback renders cleanly if offline
      }
    };
    loadMap();
    return () => {
      cancelled = true;
    };
  }, []);

  // Track responsive map container size
  useEffect(() => {
    const el = mapContainerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(320, Math.floor(entry.contentRect.width));
        const h = Math.max(300, Math.min(430, Math.floor(w * 0.46)));
        setMapSize({ width: w, height: h });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const clusters = overview?.clusters || [];
  const geolocatedClusters = useMemo(
    () => clusters.filter((c) => c.geoSource === 'geoip-lite' && c.lat != null && c.lon != null),
    [clusters]
  );

  const selectedCluster = useMemo(
    () => clusters.find((c) => c.ip === selectedIp) || null,
    [clusters, selectedIp]
  );

  // D3 projection & geoPath
  const { projection, pathGen, graticulePath, countryPaths, projectedPoints } = useMemo(() => {
    const proj = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [14, 14],
          [mapSize.width - 14, mapSize.height - 14],
        ],
        { type: 'Sphere' }
      );
    const pg = d3.geoPath(proj);
    const grat = pg(d3.geoGraticule10()) || '';
    const land: string[] = [];
    if (worldGeo && Array.isArray(worldGeo.features)) {
      for (const f of worldGeo.features) {
        const dStr = pg(f);
        if (dStr) land.push(dStr);
      }
    }

    const maxMsgs = Math.max(1, ...geolocatedClusters.map((c) => c.totalMessages));
    const pts = geolocatedClusters
      .map((cluster) => {
        const xy = proj([cluster.lon as number, cluster.lat as number]);
        if (!xy || !Number.isFinite(xy[0]) || !Number.isFinite(xy[1])) return null;
        const norm = Math.sqrt(cluster.totalMessages) / Math.sqrt(maxMsgs);
        const radius = Math.max(5.5, Math.min(20, 5.5 + norm * 14.5));
        return { cluster, x: xy[0], y: xy[1], radius };
      })
      .filter((p): p is { cluster: OffendingIpCluster; x: number; y: number; radius: number } => Boolean(p));

    return { projection: proj, pathGen: pg, graticulePath: grat, countryPaths: land, projectedPoints: pts };
  }, [mapSize.width, mapSize.height, worldGeo, geolocatedClusters]);

  // Suppress unused vars check cleanly
  void projection;
  void pathGen;

  const copyText = (key: string, text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    showToast(`Copied ${label} to clipboard.`, 'info');
    setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1800);
  };

  // Ingest raw XML string
  const handleIngestXml = async () => {
    if (!xmlInput.trim()) {
      showToast('Paste DMARC RUF/feedback XML or upload a file first.', 'warning');
      return;
    }
    setIngesting(true);
    try {
      const res = await fetch('/api/smtp/ruf/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          xml: xmlInput,
          feedName: xmlFeedLabel.trim() || 'Manual XML Upload',
          sourceType: 'manual_xml',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to parse XML report.');

      setLastIngestSummary({
        parsedRecords: data.parsedRecords,
        newFailureRecordsStored: data.newFailureRecordsStored,
        duplicatesSkipped: data.duplicatesSkipped,
        failureMessageVolume: data.failureMessageVolume,
        geolocatedIps: data.geolocatedIps,
        unmappedIps: data.unmappedIps,
        triggeredSpikeAlerts: Array.isArray(data.triggeredSpikeAlerts) ? data.triggeredSpikeAlerts.length : 0,
        warnings: Array.isArray(data.warnings) ? data.warnings : [],
      });

      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);

      const spikeNote =
        data.triggeredSpikeAlerts?.length > 0
          ? ` Triggered ${data.triggeredSpikeAlerts.length} alignment spike webhook alert(s)!`
          : '';
      showToast(
        `Parsed ${data.parsedRecords} record(s): ${data.newFailureRecordsStored} new forensic failure(s) mapped (${data.geolocatedIps} geolocated IP(s)).${spikeNote}`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'XML parse failed.', 'error');
    } finally {
      setIngesting(false);
    }
  };

  // Handle .xml or .xml.gz file upload
  const handleFileUpload = async (file: File) => {
    if (file.size > 2 * 1024 * 1024) {
      showToast('File exceeds 2 MB safety limit.', 'error');
      return;
    }
    setIngesting(true);
    try {
      const isGzip = file.name.toLowerCase().endsWith('.gz');
      let payload: Record<string, any>;
      if (isGzip) {
        const b64 = await new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ''));
          reader.onerror = () => reject(new Error('Failed to read gzip file.'));
          reader.readAsDataURL(file);
        });
        payload = {
          base64Payload: b64,
          filename: file.name,
          feedName: file.name,
          sourceType: 'file_upload',
        };
      } else {
        const text = await file.text();
        setXmlInput(text);
        setXmlFeedLabel(file.name);
        payload = {
          xml: text,
          filename: file.name,
          feedName: file.name,
          sourceType: 'file_upload',
        };
      }

      const res = await fetch('/api/smtp/ruf/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to ingest uploaded XML file.');

      setLastIngestSummary({
        parsedRecords: data.parsedRecords,
        newFailureRecordsStored: data.newFailureRecordsStored,
        duplicatesSkipped: data.duplicatesSkipped,
        failureMessageVolume: data.failureMessageVolume,
        geolocatedIps: data.geolocatedIps,
        unmappedIps: data.unmappedIps,
        triggeredSpikeAlerts: Array.isArray(data.triggeredSpikeAlerts) ? data.triggeredSpikeAlerts.length : 0,
        warnings: Array.isArray(data.warnings) ? data.warnings : [],
      });

      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(
        `Ingested ${file.name}: ${data.newFailureRecordsStored} new forensic failure(s) stored.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'File upload failed.', 'error');
    } finally {
      setIngesting(false);
    }
  };

  // Feed CRUD & Sync
  const handleCreateFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!feedName.trim() || !feedUrl.trim()) {
      showToast('Feed name and HTTPS URL are required.', 'warning');
      return;
    }
    setCreatingFeed(true);
    try {
      const res = await fetch('/api/smtp/ruf/feeds', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: feedName.trim(),
          url: feedUrl.trim(),
          authHeader: feedAuthHeader.trim() || undefined,
          pollIntervalMinutes: feedInterval,
          enabled: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to register automated RUF feed.');
      setFeedName('');
      setFeedUrl('');
      setFeedAuthHeader('');
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(`Automated RUF feed "${data.feed.name}" added.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create feed.', 'error');
    } finally {
      setCreatingFeed(false);
    }
  };

  const handleToggleFeed = async (feed: RufFeedRecord) => {
    try {
      const res = await fetch(`/api/smtp/ruf/feeds/${encodeURIComponent(feed.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !feed.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to toggle feed.');
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(`Feed "${feed.name}" ${!feed.enabled ? 'enabled' : 'paused'}.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update feed.', 'error');
    }
  };

  const handleDeleteFeed = async (feed: RufFeedRecord) => {
    try {
      const res = await fetch(`/api/smtp/ruf/feeds/${encodeURIComponent(feed.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to delete feed.');
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(`Removed RUF feed "${feed.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete feed.', 'error');
    }
  };

  const handleSyncFeed = async (feed: RufFeedRecord) => {
    setSyncingFeedId(feed.id);
    try {
      const res = await fetch(`/api/smtp/ruf/feeds/${encodeURIComponent(feed.id)}/sync`, {
        method: 'POST',
      });
      const data = await res.json();
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);

      if (!res.ok || data.error) {
        showToast(data.error || 'Feed sync failed.', 'error');
      } else {
        showToast(
          `Synced "${feed.name}": ${data.ingestResult?.newFailureRecordsStored || 0} new forensic record(s).`,
          'success'
        );
      }
    } catch (err: any) {
      showToast(err?.message || 'Feed sync error.', 'error');
    } finally {
      setSyncingFeedId(null);
    }
  };

  const handleSyncAllFeeds = async () => {
    setSyncingAll(true);
    try {
      const res = await fetch('/api/smtp/ruf/feeds/sync-all', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to sync enabled feeds.');
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(
        `Synced ${data.synced} feed(s) (${data.failed} failed) — ${data.newRecords} new forensic record(s).`,
        data.failed > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to sync feeds.', 'error');
    } finally {
      setSyncingAll(false);
    }
  };

  const handleEscalateToSoc = async (ip: string) => {
    setEscalatingIp(ip);
    try {
      const res = await fetch(`/api/smtp/ruf/offenders/${encodeURIComponent(ip)}/escalate-soc`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to escalate offending IP.');
      showToast(
        `SOC Case ${data.caseNumber || data.caseId} created for ${ip}${data.syslogEmitted ? ' & SIEM alert emitted' : ''}.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to escalate offending IP.', 'error');
    } finally {
      setEscalatingIp(null);
    }
  };

  const handleClearReports = async () => {
    if (!overview || overview.stats.totalFailureRecords === 0) return;
    setClearing(true);
    try {
      const res = await fetch('/api/smtp/ruf/reports', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to clear RUF records.');
      setSelectedIp(null);
      setLastIngestSummary(null);
      if (data.overview) setOverview(data.overview);
      else await fetchOverview(true);
      showToast(`Cleared ${data.deletedRecords} forensic failure record(s).`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to clear reports.', 'error');
    } finally {
      setClearing(false);
    }
  };

  const handleExport = (format: 'json' | 'csv') => {
    if (!overview) return;
    if (format === 'json') {
      const blob = new Blob([JSON.stringify(overview, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `dmarc-ruf-forensics-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Exported DMARC RUF intelligence as JSON.', 'info');
      return;
    }

    const headers = [
      'Source IP',
      'Country',
      'City',
      'Lat',
      'Lon',
      'Policy Domain',
      'Header-From',
      'Envelope-From',
      'Disposition',
      'SPF',
      'DKIM',
      'DMARC Aligned',
      'Messages',
      'Org',
      'Subject',
      'Failure Reason',
      'Timestamp',
    ];
    const escapeCsv = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = overview.recentRecords.map((r) =>
      [
        r.sourceIp,
        r.country,
        r.city,
        r.lat ?? '',
        r.lon ?? '',
        r.policyDomain,
        r.headerFrom,
        r.envelopeFrom,
        r.disposition,
        r.spfResult,
        r.dkimResult,
        r.dmarcAligned ? 'pass' : 'fail',
        r.msgCount,
        r.orgName,
        r.subject,
        r.failureReason,
        new Date(r.eventTimestamp).toISOString(),
      ]
        .map(escapeCsv)
        .join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dmarc-ruf-forensics-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported DMARC RUF records as CSV.', 'info');
  };

  const webhookPushUrl =
    typeof window !== 'undefined' ? `${window.location.origin}/api/smtp/ruf/ingest` : '/api/smtp/ruf/ingest';
  const curlSnippet = `curl -X POST "${webhookPushUrl}?feedName=External%20RUF%20Gateway" \\\n  -H "Content-Type: application/xml" \\\n  --data-binary @dmarc-forensic-report.xml`;

  const stats = overview?.stats;

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="inline-flex items-center justify-center w-8 h-8 ui-radius-md bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20">
                <Globe size={17} />
              </span>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Automated DMARC Forensic Report (RUF) Aggregator & Offender Geo-Map
              </h3>
              <span className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ui-radius-sm bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25">
                RFC 7489 + AFRF XML
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Ingests incoming XML DMARC failure reports via automated HTTPS feeds, live HTTP webhook push, or file upload; geolocates offending sender IPs in real time with GeoIP, forwards spikes to alignment webhooks, and supports one-click SOC escalation.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              data-testid="ruf-open-ingest-btn"
              onClick={() => setSubView('ingest')}
              className="px-3 py-1.5 ui-radius-sm text-xs font-semibold ui-accent-solid inline-flex items-center gap-1.5"
            >
              <Upload size={13} />
              Ingest XML Report
            </button>
            <button
              type="button"
              data-testid="ruf-sync-all-btn"
              onClick={handleSyncAllFeeds}
              disabled={syncingAll || (stats?.activeFeeds || 0) === 0}
              className="px-3 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800/70 disabled:opacity-50 inline-flex items-center gap-1.5"
            >
              {syncingAll ? <Loader2 size={13} className="animate-spin" /> : <Rss size={13} />}
              Sync Feeds ({stats?.activeFeeds || 0})
            </button>
            <button
              type="button"
              onClick={() => handleExport('csv')}
              disabled={!overview || overview.recentRecords.length === 0}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70 disabled:opacity-40 inline-flex items-center gap-1.5"
            >
              <Download size={13} />
              CSV
            </button>
            <button
              type="button"
              onClick={() => handleExport('json')}
              disabled={!overview || overview.recentRecords.length === 0}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70 disabled:opacity-40 inline-flex items-center gap-1.5"
            >
              <FileCode2 size={13} />
              JSON
            </button>
            <button
              type="button"
              onClick={() => fetchOverview(true)}
              disabled={refreshing}
              className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70"
              title="Refresh RUF overview"
            >
              <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
            </button>
          </div>
        </div>

        {/* KPI Strip */}
        <div className="mt-4 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Failed Messages</span>
              <ShieldAlert size={13} className="text-rose-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {(stats?.totalFailureMessages || 0).toLocaleString()}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {stats?.totalFailureRecords || 0} forensic records parsed
            </div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Offending Source IPs</span>
              <MapPin size={13} className="text-amber-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.uniqueOffendingIps || 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {stats?.geolocatedIps || 0} mapped · {stats?.unmappedIps || 0} unmapped
            </div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Origin Countries</span>
              <Globe size={13} className="text-sky-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.uniqueCountries || 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {stats?.uniqueTargetedDomains || 0} targeted domain(s)
            </div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>DMARC Enforced</span>
              <Shield size={13} className="text-emerald-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.enforcementRatePct ?? 0}%
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {stats?.rejectMessages || 0} reject · {stats?.quarantineMessages || 0} quar.
            </div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50 col-span-2 sm:col-span-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Automated Feeds</span>
              <Rss size={13} className="text-violet-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.activeFeeds || 0}
              <span className="text-xs font-normal text-slate-400"> / {stats?.totalFeeds || 0}</span>
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {stats?.totalBatches || 0} ingested XML batch(es)
            </div>
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 px-4 py-3 flex flex-wrap items-center gap-2.5 text-xs">
        <div className="flex items-center gap-1.5 text-slate-500 font-medium">
          <Filter size={13} />
          <span>Filters:</span>
        </div>

        <select
          value={domainFilter}
          onChange={(e) => setDomainFilter(e.target.value)}
          className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 font-mono text-xs"
        >
          <option value="all">All Domains ({overview?.availableDomains.length || 0})</option>
          {(overview?.availableDomains || []).map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </select>

        <select
          value={dispositionFilter}
          onChange={(e) => setDispositionFilter(e.target.value)}
          className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 text-xs"
        >
          <option value="all">All Dispositions</option>
          <option value="reject">Reject Only</option>
          <option value="quarantine">Quarantine Only</option>
          <option value="none">None (Monitor) Only</option>
        </select>

        <select
          value={authFailureFilter}
          onChange={(e) => setAuthFailureFilter(e.target.value)}
          className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 text-xs"
        >
          <option value="all">All Auth Failures</option>
          <option value="dual_fail">Dual SPF + DKIM Fail</option>
          <option value="dmarc_fail">DMARC Unaligned</option>
          <option value="spf_fail">SPF Unaligned</option>
          <option value="dkim_fail">DKIM Unaligned</option>
        </select>

        <select
          value={hoursFilter}
          onChange={(e) => setHoursFilter(Number(e.target.value))}
          className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 text-xs"
        >
          <option value={0}>All Time</option>
          <option value={24}>Last 24h</option>
          <option value={168}>Last 7 Days</option>
          <option value={720}>Last 30 Days</option>
        </select>

        <div className="relative flex-1 min-w-[200px]">
          <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter IP, country, domain, subject, reason..."
            className="w-full pl-8 pr-3 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 text-xs focus:outline-none focus:border-blue-500"
          />
        </div>

        {(stats?.totalFailureRecords || 0) > 0 && (
          <button
            type="button"
            onClick={handleClearReports}
            disabled={clearing}
            className="px-2.5 py-1.5 ui-radius-sm border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 text-xs inline-flex items-center gap-1"
          >
            {clearing ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />}
            Clear
          </button>
        )}
      </div>

      {/* Interactive Offending IP Geo-Map + Forensic Dossier */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* World Geo-Map Card */}
        <div className="xl:col-span-8 ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity size={15} className="text-rose-500" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Global Offending Sender IP Geo-Map
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                ({geolocatedClusters.length} plotted IP cluster{geolocatedClusters.length === 1 ? '' : 's'})
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-slate-500">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Reject / Critical
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Quarantine / High
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-500" /> None / Monitor
              </span>
            </div>
          </div>

          <div
            ref={mapContainerRef}
            className="relative w-full bg-slate-950/95 dark:bg-slate-950 select-none overflow-hidden"
            style={{ minHeight: `${mapSize.height}px` }}
          >
            {loading && !overview ? (
              <div className="absolute inset-0 flex items-center justify-center text-slate-400 text-xs gap-2">
                <Loader2 size={16} className="animate-spin" />
                Loading DMARC RUF Geo-Map...
              </div>
            ) : (
              <svg
                width={mapSize.width}
                height={mapSize.height}
                viewBox={`0 0 ${mapSize.width} ${mapSize.height}`}
                className="block w-full h-auto"
              >
                <defs>
                  <radialGradient id="ruf-ocean-grad" cx="50%" cy="45%" r="65%">
                    <stop offset="0%" stopColor="#0f172a" />
                    <stop offset="100%" stopColor="#020617" />
                  </radialGradient>
                </defs>

                <rect x={0} y={0} width={mapSize.width} height={mapSize.height} fill="url(#ruf-ocean-grad)" />

                {/* Graticule */}
                <path d={graticulePath} fill="none" stroke="rgba(148,163,184,0.12)" strokeWidth={0.6} />

                {/* Countries */}
                <g>
                  {countryPaths.map((d, idx) => (
                    <path
                      key={idx}
                      d={d}
                      fill="#1e293b"
                      stroke="rgba(148,163,184,0.22)"
                      strokeWidth={0.55}
                    />
                  ))}
                </g>

                {/* Offending IP Bubbles */}
                <g>
                  {projectedPoints.map(({ cluster, x, y, radius }) => {
                    const color = getClusterColor(cluster);
                    const isSelected = selectedIp === cluster.ip;
                    const isHighRisk = cluster.riskLevel === 'critical' || cluster.riskLevel === 'high';
                    return (
                      <g
                        key={cluster.ip}
                        transform={`translate(${x}, ${y})`}
                        className="cursor-pointer"
                        onClick={() => setSelectedIp(cluster.ip)}
                        onMouseEnter={() => setHoveredCluster({ cluster, x, y })}
                        onMouseLeave={() => setHoveredCluster((cur) => (cur?.cluster.ip === cluster.ip ? null : cur))}
                      >
                        {(isHighRisk || isSelected) && (
                          <circle
                            r={radius + (isSelected ? 8 : 5)}
                            fill="none"
                            stroke={color}
                            strokeWidth={isSelected ? 2 : 1.2}
                            strokeOpacity={isSelected ? 0.9 : 0.45}
                            strokeDasharray={isSelected ? '3 2' : undefined}
                          />
                        )}
                        <circle
                          r={radius}
                          fill={color}
                          fillOpacity={isSelected ? 0.92 : 0.72}
                          stroke="#ffffff"
                          strokeWidth={isSelected ? 1.8 : 0.9}
                          strokeOpacity={isSelected ? 1 : 0.7}
                        />
                        {radius >= 10 && (
                          <text
                            textAnchor="middle"
                            dy="0.33em"
                            fill="#ffffff"
                            fontSize={9}
                            fontWeight={700}
                            className="pointer-events-none font-mono"
                          >
                            {cluster.totalMessages > 999
                              ? `${(cluster.totalMessages / 1000).toFixed(1)}k`
                              : cluster.totalMessages}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </g>
              </svg>
            )}

            {/* Empty State Overlay */}
            {!loading && geolocatedClusters.length === 0 && (
              <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/65 backdrop-blur-[1px] p-6 text-center">
                <Globe size={30} className="text-slate-400 mb-2" />
                <p className="text-sm font-semibold text-slate-100">
                  No Offending IPs Plotted Yet
                </p>
                <p className="text-xs text-slate-400 max-w-md mt-1">
                  Ingest an incoming RFC 7489 DMARC XML or forensic RUF report, push XML to{' '}
                  <span className="font-mono text-sky-300">/api/smtp/ruf/ingest</span>, or subscribe an automated HTTPS RUF feed to visualize spoofing sources on this map.
                </p>
                <div className="mt-3 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setXmlInput(buildSampleRufXml(defaultDomain || 'corp.example.com'));
                      setXmlFeedLabel('RFC 7489 + Forensic RUF Test Feed');
                      setSubView('ingest');
                    }}
                    className="px-3 py-1.5 ui-radius-sm text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white inline-flex items-center gap-1.5"
                  >
                    <Sparkles size={13} />
                    Load Sample RUF XML to Test Parser
                  </button>
                  <button
                    type="button"
                    onClick={() => setSubView('feeds')}
                    className="px-3 py-1.5 ui-radius-sm text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 inline-flex items-center gap-1.5"
                  >
                    <Rss size={13} />
                    Configure Auto Feed
                  </button>
                </div>
              </div>
            )}

            {/* Hover Tooltip */}
            {hoveredCluster && (
              <div
                className="pointer-events-none absolute z-20 px-3 py-2 ui-radius-md bg-slate-900/95 border border-slate-700 shadow-xl text-[11px] text-slate-100 max-w-[250px]"
                style={{
                  left: Math.min(Math.max(10, hoveredCluster.x + 14), Math.max(10, mapSize.width - 260)),
                  top: Math.min(Math.max(10, hoveredCluster.y - 16), Math.max(10, mapSize.height - 125)),
                }}
              >
                <div className="flex items-center justify-between gap-2 font-mono font-bold text-white">
                  <span>{hoveredCluster.cluster.ip}</span>
                  <span
                    className={clsx(
                      'px-1.5 py-0.5 rounded text-[9px] uppercase',
                      hoveredCluster.cluster.riskLevel === 'critical'
                        ? 'bg-rose-500/30 text-rose-200'
                        : hoveredCluster.cluster.riskLevel === 'high'
                        ? 'bg-amber-500/30 text-amber-200'
                        : 'bg-sky-500/30 text-sky-200'
                    )}
                  >
                    Risk {hoveredCluster.cluster.riskScore}
                  </span>
                </div>
                <div className="text-slate-300 mt-0.5">
                  {[hoveredCluster.cluster.city, hoveredCluster.cluster.region, hoveredCluster.cluster.country]
                    .filter(Boolean)
                    .join(', ') || hoveredCluster.cluster.country}
                </div>
                <div className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] text-slate-400">
                  <span>Failed Msgs: <strong className="text-white">{hoveredCluster.cluster.totalMessages}</strong></span>
                  <span>Reject: <strong className="text-rose-300">{hoveredCluster.cluster.rejectCount}</strong></span>
                  <span>Quarantine: <strong className="text-amber-300">{hoveredCluster.cluster.quarantineCount}</strong></span>
                  <span>Dual Fail: <strong className="text-rose-300">{hoveredCluster.cluster.dualFailMessages}</strong></span>
                </div>
                <div className="mt-1 text-[10px] text-slate-400 truncate">
                  Targets: {hoveredCluster.cluster.targetedDomains.join(', ')}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right Side: Selected Offending IP Dossier OR Country Breakdown */}
        <div className="xl:col-span-4 ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 flex flex-col justify-between gap-3">
          {selectedCluster ? (
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100">
                      {selectedCluster.ip}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText(`ip-${selectedCluster.ip}`, selectedCluster.ip, 'IP address')}
                      className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                      title="Copy IP"
                    >
                      {copiedKey === `ip-${selectedCluster.ip}` ? <Check size={12} /> : <Copy size={12} />}
                    </button>
                  </div>
                  <div className="text-xs text-slate-500 flex items-center gap-1 mt-0.5">
                    <MapPin size={11} />
                    {[selectedCluster.city, selectedCluster.region, selectedCluster.country]
                      .filter(Boolean)
                      .join(', ') || selectedCluster.country}
                    {selectedCluster.lat != null && selectedCluster.lon != null && (
                      <span className="font-mono text-[10px] text-slate-400 ml-1">
                        ({selectedCluster.lat.toFixed(2)}, {selectedCluster.lon.toFixed(2)})
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <span
                    className={clsx(
                      'px-2 py-0.5 ui-radius-sm text-[10px] font-bold uppercase border',
                      selectedCluster.riskLevel === 'critical'
                        ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30'
                        : selectedCluster.riskLevel === 'high'
                        ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30'
                        : 'bg-sky-500/15 text-sky-600 dark:text-sky-300 border-sky-500/30'
                    )}
                  >
                    Risk {selectedCluster.riskScore}/100
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedIp(null)}
                    className="text-[11px] text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 px-1"
                  >
                    ✕
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="p-2 ui-radius-sm bg-rose-500/10 border border-rose-500/20">
                  <div className="text-[10px] text-rose-600 dark:text-rose-300">Reject</div>
                  <div className="text-sm font-bold font-mono text-rose-700 dark:text-rose-200">
                    {selectedCluster.rejectCount}
                  </div>
                </div>
                <div className="p-2 ui-radius-sm bg-amber-500/10 border border-amber-500/20">
                  <div className="text-[10px] text-amber-600 dark:text-amber-300">Quarantine</div>
                  <div className="text-sm font-bold font-mono text-amber-700 dark:text-amber-200">
                    {selectedCluster.quarantineCount}
                  </div>
                </div>
                <div className="p-2 ui-radius-sm bg-sky-500/10 border border-sky-500/20">
                  <div className="text-[10px] text-sky-600 dark:text-sky-300">None</div>
                  <div className="text-sm font-bold font-mono text-sky-700 dark:text-sky-200">
                    {selectedCluster.noneCount}
                  </div>
                </div>
              </div>

              <div className="space-y-1.5 text-xs">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-500">Auth Failure Profile</span>
                  <span className="font-mono text-slate-700 dark:text-slate-200">
                    SPF Fail: {selectedCluster.spfFailMessages} · DKIM Fail: {selectedCluster.dkimFailMessages}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-500">Dual SPF+DKIM Fail</span>
                  <span className="font-mono font-semibold text-rose-600 dark:text-rose-400">
                    {selectedCluster.dualFailMessages} / {selectedCluster.totalMessages} msgs
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-500">Last Observed</span>
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {formatRelTime(selectedCluster.lastSeenAt)}
                  </span>
                </div>
              </div>

              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                  Impersonated Domains
                </div>
                <div className="flex flex-wrap gap-1">
                  {selectedCluster.targetedDomains.map((dom) => (
                    <span
                      key={dom}
                      className="px-2 py-0.5 ui-radius-sm font-mono text-[11px] bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700"
                    >
                      {dom}
                    </span>
                  ))}
                </div>
              </div>

              {selectedCluster.sampleSubjects.length > 0 && (
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                    Forensic Subjects Observed
                  </div>
                  <ul className="space-y-1 text-[11px] text-slate-700 dark:text-slate-300">
                    {selectedCluster.sampleSubjects.map((subj, idx) => (
                      <li key={idx} className="truncate bg-slate-50 dark:bg-slate-900/70 px-2 py-1 ui-radius-sm border border-slate-200/70 dark:border-slate-800">
                        {subj}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedCluster.sampleReasons.length > 0 && (
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                    Failure Diagnostics
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                    {selectedCluster.sampleReasons.join(' • ')}
                  </p>
                </div>
              )}

              <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800 flex items-center gap-2">
                <button
                  type="button"
                  data-testid="ruf-escalate-soc-btn"
                  onClick={() => handleEscalateToSoc(selectedCluster.ip)}
                  disabled={escalatingIp === selectedCluster.ip}
                  className="flex-1 px-3 py-2 ui-radius-sm text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white disabled:opacity-50 inline-flex items-center justify-center gap-1.5"
                >
                  {escalatingIp === selectedCluster.ip ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <ShieldAlert size={13} />
                  )}
                  Escalate IP to SOC + SIEM
                </button>
                {onNavigateTab && (
                  <button
                    type="button"
                    onClick={() => onNavigateTab('osint')}
                    className="px-2.5 py-2 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                    title="Open Threat OSINT Hub"
                  >
                    <ExternalLink size={12} />
                    OSINT
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Layers size={14} className="text-sky-500" />
                  Top Origin Countries & Offenders
                </h4>
                <span className="text-[10px] text-slate-400">Click map dot to inspect</span>
              </div>

              {overview && overview.countries.length > 0 ? (
                <div className="space-y-2.5">
                  {overview.countries.slice(0, 6).map((c) => (
                    <div key={c.country} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-slate-800 dark:text-slate-200 font-mono">
                          {c.country}
                          <span className="ml-1.5 text-[10px] font-sans font-normal text-slate-500">
                            ({c.uniqueIps} IP{c.uniqueIps === 1 ? '' : 's'})
                          </span>
                        </span>
                        <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          {c.totalMessages.toLocaleString()} msgs ({c.sharePct}%)
                        </span>
                      </div>
                      <div className="h-1.5 w-full bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-rose-500 to-amber-500 rounded-full"
                          style={{ width: `${Math.min(100, Math.max(4, c.sharePct))}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="py-8 text-center text-xs text-slate-400">
                  Origin country distribution will populate automatically once DMARC XML reports are ingested.
                </div>
              )}

              {clusters.length > 0 && (
                <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800 space-y-1.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Highest-Volume Offending IPs
                  </div>
                  {clusters.slice(0, 4).map((c) => (
                    <button
                      key={c.ip}
                      type="button"
                      onClick={() => setSelectedIp(c.ip)}
                      className="w-full px-2.5 py-1.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 hover:border-rose-500/40 hover:bg-rose-500/5 flex items-center justify-between text-xs text-left transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {c.ip}
                        </div>
                        <div className="text-[10px] text-slate-500 truncate">
                          {[c.city, c.country].filter(Boolean).join(', ')} · {c.targetedDomains[0]}
                        </div>
                      </div>
                      <span className="font-mono text-[11px] font-bold text-rose-600 dark:text-rose-400 ml-2">
                        {c.totalMessages}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Sub-view Switcher */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1">
            {[
              {
                id: 'records' as const,
                label: `Offenders & Forensic Failures (${overview?.stats.totalFailureRecords || 0})`,
                icon: ShieldAlert,
              },
              { id: 'ingest' as const, label: 'XML Report Ingestor & Webhook Push', icon: Upload },
              {
                id: 'feeds' as const,
                label: `Automated RUF Feeds (${overview?.feeds.length || 0})`,
                icon: Rss,
              },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = subView === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`ruf-subview-${tab.id}`}
                  onClick={() => setSubView(tab.id)}
                  className={clsx(
                    'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors',
                    active
                      ? 'ui-accent-solid font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  )}
                >
                  <Icon size={13} />
                  {tab.label}
                </button>
              );
            })}
          </div>

          {subView === 'records' && (
            <div className="flex items-center gap-1 text-xs">
              <button
                type="button"
                onClick={() => setRecordsMode('leaderboard')}
                className={clsx(
                  'px-2.5 py-1 ui-radius-sm border text-[11px] font-medium',
                  recordsMode === 'leaderboard'
                    ? 'border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-500'
                )}
              >
                Offending IP Leaderboard ({clusters.length})
              </button>
              <button
                type="button"
                onClick={() => setRecordsMode('events')}
                className={clsx(
                  'px-2.5 py-1 ui-radius-sm border text-[11px] font-medium',
                  recordsMode === 'events'
                    ? 'border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-500'
                )}
              >
                Parsed XML Records ({overview?.recentRecords.length || 0})
              </button>
            </div>
          )}
        </div>

        {/* SUB-VIEW 1: OFFENDERS & FORENSIC RECORDS */}
        {subView === 'records' && (
          <div className="overflow-x-auto">
            {recordsMode === 'leaderboard' ? (
              clusters.length > 0 ? (
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50/80 dark:bg-slate-900/70 text-[11px] text-slate-500 uppercase tracking-wider border-b border-slate-200/80 dark:border-slate-800">
                    <tr>
                      <th className="px-4 py-2.5">Offending IP</th>
                      <th className="px-3 py-2.5">Geo Location</th>
                      <th className="px-3 py-2.5">Targeted Domains</th>
                      <th className="px-3 py-2.5 text-right">Failed Msgs</th>
                      <th className="px-3 py-2.5">Disposition Split</th>
                      <th className="px-3 py-2.5">Risk</th>
                      <th className="px-3 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                    {clusters.map((c) => (
                      <tr
                        key={c.ip}
                        onClick={() => setSelectedIp(c.ip)}
                        className={clsx(
                          'cursor-pointer transition-colors hover:bg-slate-50/90 dark:hover:bg-slate-900/50',
                          selectedIp === c.ip && 'bg-rose-500/5'
                        )}
                      >
                        <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {c.ip}
                        </td>
                        <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          <span className="font-mono font-semibold">{c.country}</span>
                          {c.city ? <span className="text-slate-500"> · {c.city}</span> : null}
                          {c.geoSource === 'unmapped' && (
                            <span className="ml-1 text-[10px] text-slate-400">(non-routable)</span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 max-w-[200px] truncate">
                          {c.targetedDomains.join(', ')}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono font-bold text-slate-900 dark:text-slate-100">
                          {c.totalMessages.toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <div className="flex items-center gap-1.5 text-[10px] font-mono">
                            {c.rejectCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-300">
                                rej:{c.rejectCount}
                              </span>
                            )}
                            {c.quarantineCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-600 dark:text-amber-300">
                                quar:{c.quarantineCount}
                              </span>
                            )}
                            {c.noneCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-300">
                                none:{c.noneCount}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <span
                            className={clsx(
                              'px-2 py-0.5 ui-radius-sm text-[10px] font-semibold uppercase border',
                              c.riskLevel === 'critical'
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30'
                                : c.riskLevel === 'high'
                                ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30'
                                : 'bg-sky-500/15 text-sky-600 dark:text-sky-300 border-sky-500/30'
                            )}
                          >
                            {c.riskLevel} · {c.riskScore}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleEscalateToSoc(c.ip);
                            }}
                            disabled={escalatingIp === c.ip}
                            className="px-2 py-1 ui-radius-sm text-[11px] font-medium border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 inline-flex items-center gap-1"
                          >
                            {escalatingIp === c.ip ? (
                              <Loader2 size={11} className="animate-spin" />
                            ) : (
                              <ShieldAlert size={11} />
                            )}
                            Escalate SOC
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="p-8 text-center text-xs text-slate-400">
                  No offending IP clusters match the current filters.
                </div>
              )
            ) : overview && overview.recentRecords.length > 0 ? (
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50/80 dark:bg-slate-900/70 text-[11px] text-slate-500 uppercase tracking-wider border-b border-slate-200/80 dark:border-slate-800">
                  <tr>
                    <th className="px-4 py-2.5">Source IP / Geo</th>
                    <th className="px-3 py-2.5">Header-From / Env</th>
                    <th className="px-3 py-2.5">Auth (SPF / DKIM)</th>
                    <th className="px-3 py-2.5">Disposition</th>
                    <th className="px-3 py-2.5 text-right">Msgs</th>
                    <th className="px-3 py-2.5">Forensic Context</th>
                    <th className="px-3 py-2.5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {overview.recentRecords.map((r) => (
                    <tr
                      key={r.id}
                      onClick={() => setSelectedIp(r.sourceIp)}
                      className="cursor-pointer hover:bg-slate-50/80 dark:hover:bg-slate-900/50"
                    >
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{r.sourceIp}</div>
                        <div className="text-[10px] text-slate-500">
                          {r.country}
                          {r.city ? ` · ${r.city}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px]">
                        <div className="text-slate-900 dark:text-slate-100">{r.headerFrom}</div>
                        <div className="text-[10px] text-slate-500 truncate max-w-[190px]">env: {r.envelopeFrom}</div>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <div className="flex items-center gap-1 text-[10px] font-mono">
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded',
                              r.spfAligned
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                                : 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                            )}
                          >
                            SPF:{r.spfResult}
                          </span>
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded',
                              r.dkimAligned
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                                : 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                            )}
                          >
                            DKIM:{r.dkimResult}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <span
                          className={clsx(
                            'px-2 py-0.5 ui-radius-sm text-[10px] font-semibold uppercase',
                            r.disposition === 'reject'
                              ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                              : r.disposition === 'quarantine'
                              ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                              : 'bg-sky-500/15 text-sky-600 dark:text-sky-300'
                          )}
                        >
                          {r.disposition}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono font-semibold text-slate-800 dark:text-slate-200">
                        {r.msgCount}
                      </td>
                      <td className="px-3 py-2.5 max-w-[280px]">
                        {r.subject && (
                          <div className="text-slate-900 dark:text-slate-100 font-medium truncate">{r.subject}</div>
                        )}
                        <div className="text-[10px] text-slate-500 truncate">{r.failureReason}</div>
                      </td>
                      <td className="px-3 py-2.5 text-right text-[11px] text-slate-500 whitespace-nowrap">
                        {formatRelTime(r.eventTimestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400">
                No parsed XML DMARC failure records found.
              </div>
            )}
          </div>
        )}

        {/* SUB-VIEW 2: XML REPORT INGESTOR & WEBHOOK PUSH */}
        {subView === 'ingest' && (
          <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 space-y-3">
              {/* Drag-and-drop file upload */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(true);
                }}
                onDragLeave={() => setIsDraggingFile(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(false);
                  const f = e.dataTransfer.files?.[0];
                  if (f) handleFileUpload(f);
                }}
                className={clsx(
                  'p-4 ui-radius-md border-2 border-dashed transition-colors flex flex-col sm:flex-row items-center justify-between gap-3',
                  isDraggingFile
                    ? 'border-blue-500 bg-blue-500/10'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-50/50 dark:bg-slate-900/40'
                )}
              >
                <div className="flex items-center gap-3">
                  <Upload size={18} className="text-blue-500 shrink-0" />
                  <div className="text-xs">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      Drop DMARC XML or Gzipped Report (.xml, .xml.gz)
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Supports RFC 7489 &lt;feedback&gt;, forensic &lt;forensic_report&gt;/&lt;failure&gt;, and multi-report XML feeds (max 2 MB, XXE-hardened).
                    </div>
                  </div>
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".xml,.gz,application/xml,text/xml,application/gzip"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleFileUpload(f);
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={ingesting}
                  className="px-3 py-1.5 ui-radius-sm text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 shrink-0"
                >
                  Choose File
                </button>
              </div>

              {/* Raw XML Editor */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <input
                    type="text"
                    value={xmlFeedLabel}
                    onChange={(e) => setXmlFeedLabel(e.target.value)}
                    placeholder="Batch / Feed Source Label"
                    className="px-2.5 py-1.5 ui-radius-sm text-xs bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 w-64"
                  />
                  <button
                    type="button"
                    data-testid="ruf-load-sample-xml-btn"
                    onClick={() => {
                      setXmlInput(buildSampleRufXml(defaultDomain || 'corp.example.com'));
                      setXmlFeedLabel('RFC 7489 + Forensic RUF Test Feed');
                    }}
                    className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 inline-flex items-center gap-1.5"
                  >
                    <Sparkles size={12} />
                    Load RFC 7489 / RUF Sample XML
                  </button>
                </div>

                <textarea
                  data-testid="ruf-xml-textarea"
                  value={xmlInput}
                  onChange={(e) => setXmlInput(e.target.value)}
                  rows={10}
                  placeholder="Paste incoming DMARC <feedback> or forensic <forensic_report> XML here..."
                  className="w-full p-3 ui-radius-md font-mono text-[11px] bg-slate-950 text-slate-100 border border-slate-700 focus:outline-none focus:border-blue-500"
                />

                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-slate-500">
                    Automatically deduplicates reports, resolves IPs via GeoIP, and triggers alignment spike webhooks.
                  </span>
                  <button
                    type="button"
                    data-testid="ruf-ingest-submit-btn"
                    onClick={handleIngestXml}
                    disabled={ingesting || !xmlInput.trim()}
                    className="px-4 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
                  >
                    {ingesting ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                    Parse & Map Forensic XML
                  </button>
                </div>
              </div>

              {lastIngestSummary && (
                <div className="p-3 ui-radius-md border border-emerald-500/30 bg-emerald-500/10 text-xs space-y-1">
                  <div className="font-semibold text-emerald-700 dark:text-emerald-300 flex items-center gap-1.5">
                    <CheckCircle2 size={14} />
                    Last XML Ingestion Summary
                  </div>
                  <div className="text-slate-700 dark:text-slate-200 font-mono text-[11px]">
                    Parsed: {lastIngestSummary.parsedRecords} · New Failures Stored: {lastIngestSummary.newFailureRecordsStored} · Duplicates Skipped: {lastIngestSummary.duplicatesSkipped} · Failed Msgs: {lastIngestSummary.failureMessageVolume} · Geolocated IPs: {lastIngestSummary.geolocatedIps}
                    {lastIngestSummary.triggeredSpikeAlerts > 0
                      ? ` · Spike Webhook Alerts Fired: ${lastIngestSummary.triggeredSpikeAlerts}`
                      : ''}
                  </div>
                  {lastIngestSummary.warnings.length > 0 && (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300">
                      Warnings: {lastIngestSummary.warnings.join(' | ')}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Right: Live HTTP Push Webhook & Recent Batches */}
            <div className="lg:col-span-5 space-y-4">
              <div className="p-4 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Live XML Push Ingestion Endpoint
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('push-curl', curlSnippet, 'curl push command')}
                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                  >
                    {copiedKey === 'push-curl' ? <Check size={12} /> : <Copy size={12} />}
                    Copy cURL
                  </button>
                </div>
                <p className="text-[11px] text-slate-500">
                  Configure your mail gateway, Postmark/Valimail/Proofpoint RUF forwarder, or MTA milter to POST raw XML directly:
                </p>
                <div className="p-2.5 ui-radius-sm bg-slate-950 text-sky-300 font-mono text-[10px] overflow-x-auto whitespace-pre">
                  {curlSnippet}
                </div>
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Clock size={13} className="text-slate-400" />
                  Recent Ingestion Batches
                </h4>
                {overview && overview.recentBatches.length > 0 ? (
                  <div className="space-y-1.5 max-h-[260px] overflow-y-auto pr-1">
                    {overview.recentBatches.slice(0, 8).map((b) => (
                      <div
                        key={b.id}
                        className="p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 text-[11px] flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                            {b.feedName}
                          </div>
                          <div className="text-[10px] text-slate-500 truncate">
                            {b.orgName} · <span className="font-mono">{b.policyDomain}</span> · {formatBytes(b.xmlBytes)}
                          </div>
                        </div>
                        <div className="text-right shrink-0 font-mono">
                          <div className="text-emerald-600 dark:text-emerald-400 font-semibold">
                            +{b.newRecordCount} rec
                          </div>
                          <div className="text-[10px] text-slate-400">{formatRelTime(b.createdAt)}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="p-4 ui-radius-sm border border-dashed border-slate-300 dark:border-slate-800 text-center text-[11px] text-slate-400">
                    No XML batches ingested yet.
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* SUB-VIEW 3: AUTOMATED RUF FEED SOURCES */}
        {subView === 'feeds' && (
          <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
            <form
              onSubmit={handleCreateFeed}
              className="lg:col-span-5 p-4 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50 space-y-3"
            >
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Plus size={14} className="text-blue-500" />
                Subscribe Automated HTTPS RUF XML Feed
              </div>
              <p className="text-[11px] text-slate-500">
                The background aggregator automatically polls enabled HTTPS XML / .xml.gz feeds on schedule (SSRF-hardened; private/internal networks blocked).
              </p>

              <div className="space-y-2 text-xs">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Feed Name</label>
                  <input
                    type="text"
                    value={feedName}
                    onChange={(e) => setFeedName(e.target.value)}
                    placeholder="e.g. Cloudflare DMARC RUF Collector"
                    className="w-full px-3 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">HTTPS XML Feed URL</label>
                  <input
                    type="url"
                    value={feedUrl}
                    onChange={(e) => setFeedUrl(e.target.value)}
                    placeholder="https://dmarc-collector.example.org/feeds/ruf-latest.xml"
                    className="w-full px-3 py-1.5 ui-radius-sm font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">Poll Interval</label>
                    <select
                      value={feedInterval}
                      onChange={(e) => setFeedInterval(Number(e.target.value))}
                      className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    >
                      <option value={15}>Every 15 min</option>
                      <option value={30}>Every 30 min</option>
                      <option value={60}>Every 1 hour</option>
                      <option value={180}>Every 3 hours</option>
                      <option value={360}>Every 6 hours</option>
                      <option value={1440}>Every 24 hours</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">Auth Header (Optional)</label>
                    <input
                      type="password"
                      value={feedAuthHeader}
                      onChange={(e) => setFeedAuthHeader(e.target.value)}
                      placeholder="Bearer token or X-Api-Key: ..."
                      className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={creatingFeed}
                className="w-full px-3 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center justify-center gap-1.5"
              >
                {creatingFeed ? <Loader2 size={13} className="animate-spin" /> : <Rss size={13} />}
                Add Automated Feed
              </button>
            </form>

            <div className="lg:col-span-7 space-y-2.5">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Configured Automated RUF Feeds
                </h4>
                <button
                  type="button"
                  onClick={handleSyncAllFeeds}
                  disabled={syncingAll || (overview?.feeds.filter((f) => f.enabled).length || 0) === 0}
                  className="px-2.5 py-1 ui-radius-sm text-[11px] font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1"
                >
                  {syncingAll ? <Loader2 size={11} className="animate-spin" /> : <RefreshCw size={11} />}
                  Sync All Enabled
                </button>
              </div>

              {overview && overview.feeds.length > 0 ? (
                <div className="space-y-2">
                  {overview.feeds.map((feed) => (
                    <div
                      key={feed.id}
                      className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {feed.name}
                          </span>
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase',
                              !feed.enabled
                                ? 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                                : feed.lastStatus === 'ok'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                                : feed.lastStatus === 'error'
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                                : 'bg-sky-500/15 text-sky-600 dark:text-sky-300'
                            )}
                          >
                            {!feed.enabled ? 'Paused' : feed.lastStatus}
                          </span>
                          <span className="text-[10px] text-slate-500 font-mono">
                            every {feed.pollIntervalMinutes}m
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 truncate">{feed.url}</div>
                        <div className="text-[10px] text-slate-400">
                          Last synced: {formatRelTime(feed.lastSyncedAt)} · Total ingested: {feed.totalIngestedCount} record(s)
                          {feed.hasAuthHeader ? ` · Auth: ${feed.authHeaderPreview}` : ''}
                        </div>
                        {feed.lastError && (
                          <div className="text-[11px] text-rose-600 dark:text-rose-400 flex items-center gap-1 mt-1">
                            <XCircle size={12} className="shrink-0" />
                            <span className="truncate">{feed.lastError}</span>
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleSyncFeed(feed)}
                          disabled={syncingFeedId === feed.id}
                          className="px-2.5 py-1 ui-radius-sm text-[11px] font-medium border border-blue-500/30 text-blue-600 dark:text-blue-400 hover:bg-blue-500/10 inline-flex items-center gap-1"
                        >
                          {syncingFeedId === feed.id ? (
                            <Loader2 size={11} className="animate-spin" />
                          ) : (
                            <RefreshCw size={11} />
                          )}
                          Sync
                        </button>
                        <button
                          type="button"
                          onClick={() => handleToggleFeed(feed)}
                          className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          title={feed.enabled ? 'Pause feed' : 'Enable feed'}
                        >
                          {feed.enabled ? <Pause size={12} /> : <Play size={12} />}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteFeed(feed)}
                          className="p-1.5 ui-radius-sm border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10"
                          title="Delete feed"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="p-8 ui-radius-md border border-dashed border-slate-300 dark:border-slate-800 text-center text-xs text-slate-400 space-y-1">
                  <AlertTriangle size={18} className="mx-auto text-slate-400" />
                  <p>No automated HTTPS RUF feeds subscribed yet.</p>
                  <p className="text-[11px]">
                    Add a feed URL on the left, or push XML reports directly to <span className="font-mono">/api/smtp/ruf/ingest</span>.
                  </p>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
