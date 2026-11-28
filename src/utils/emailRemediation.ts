export type RiskCategoryKey =
  | 'blacklisted_ip'
  | 'dmarc_fail'
  | 'spf_fail'
  | 'alignment_mismatch'
  | 'dmarc_missing'
  | 'spf_missing_permissive'
  | 'dkim_fail'
  | 'dmarc_none_policy'
  | 'dkim_missing'
  | 'no_mx';

export type AuthControlKey = 'spf' | 'dkim' | 'dmarc';
export type AuthOutcomeKey = 'pass' | 'softfail' | 'fail' | 'none';

export type BulkChartFilter =
  | { kind: 'risk'; riskKey: RiskCategoryKey; label: string }
  | { kind: 'outcome'; control: AuthControlKey; outcome: AuthOutcomeKey; label: string }
  | null;

export interface RiskAnalyzableItem {
  itemType?: 'address' | 'headers';
  domain?: string;
  dkimSelector?: string;
  checkedIp?: string | null;
  blacklistedOn?: string[];
  spfQualifier?: string | null;
  spfRecord?: string | null;
  dmarcRecord?: string | null;
  mxRecords?: Array<{ exchange: string; priority: number }>;
  rawSourceAvailable?: boolean;
  authResults: {
    spf: { status: string };
    dkim: { status: string };
    dmarc: { status: string };
  };
  alignment?: {
    headerFromDomain?: string;
    envelopeFromDomain?: string;
    dkimSigningDomain?: string;
    spfAligned?: boolean | null;
    dkimAligned?: boolean | null;
    dmarcPolicy?: string | null;
  };
}

export interface RiskDefinition {
  key: RiskCategoryKey;
  label: string;
  shortLabel: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  color: string;
  matches: (item: RiskAnalyzableItem) => boolean;
}

export const BULK_RISK_DEFINITIONS: RiskDefinition[] = [
  {
    key: 'blacklisted_ip',
    label: 'Blacklisted IP (DNSBL)',
    shortLabel: 'Blacklisted IP',
    severity: 'Critical',
    color: '#ef4444',
    matches: (item) => Array.isArray(item.blacklistedOn) && item.blacklistedOn.length > 0,
  },
  {
    key: 'dmarc_fail',
    label: 'DMARC Fail',
    shortLabel: 'DMARC Fail',
    severity: 'Critical',
    color: '#ef4444',
    matches: (item) => item.authResults?.dmarc?.status === 'fail',
  },
  {
    key: 'spf_fail',
    label: 'SPF Fail / +all',
    shortLabel: 'SPF Fail',
    severity: 'Critical',
    color: '#dc2626',
    matches: (item) =>
      item.authResults?.spf?.status === 'fail' || item.spfQualifier === '+all',
  },
  {
    key: 'alignment_mismatch',
    label: 'Alignment Mismatch',
    shortLabel: 'Align Mismatch',
    severity: 'High',
    color: '#f97316',
    matches: (item) =>
      item.alignment?.spfAligned === false || item.alignment?.dkimAligned === false,
  },
  {
    key: 'dmarc_missing',
    label: 'DMARC Missing',
    shortLabel: 'DMARC Missing',
    severity: 'High',
    color: '#f97316',
    matches: (item) =>
      !item.dmarcRecord &&
      item.authResults?.dmarc?.status !== 'pass' &&
      item.authResults?.dmarc?.status !== 'fail' &&
      item.rawSourceAvailable !== false,
  },
  {
    key: 'dkim_fail',
    label: 'DKIM Fail / Unverified',
    shortLabel: 'DKIM Fail',
    severity: 'High',
    color: '#fb923c',
    matches: (item) =>
      item.authResults?.dkim?.status === 'fail' ||
      (item.itemType === 'headers' && item.authResults?.dkim?.status === 'unknown'),
  },
  {
    key: 'spf_missing_permissive',
    label: 'SPF Missing / Permissive',
    shortLabel: 'SPF Weak/None',
    severity: 'Medium',
    color: '#f59e0b',
    matches: (item) =>
      item.authResults?.spf?.status === 'none' || item.authResults?.spf?.status === 'softfail',
  },
  {
    key: 'dmarc_none_policy',
    label: 'DMARC Monitor Only (p=none)',
    shortLabel: 'DMARC p=none',
    severity: 'Medium',
    color: '#eab308',
    matches: (item) =>
      item.alignment?.dmarcPolicy === 'none' ||
      (Boolean(item.dmarcRecord) && item.authResults?.dmarc?.status === 'softfail'),
  },
  {
    key: 'dkim_missing',
    label: 'DKIM Key Missing',
    shortLabel: 'DKIM Missing',
    severity: 'Low',
    color: '#6366f1',
    matches: (item) => item.authResults?.dkim?.status === 'none',
  },
  {
    key: 'no_mx',
    label: 'No MX Exchangers',
    shortLabel: 'No MX',
    severity: 'Low',
    color: '#8b5cf6',
    matches: (item) =>
      item.itemType === 'address' && (!item.mxRecords || item.mxRecords.length === 0),
  },
];

export interface RemediationTip {
  riskKey: RiskCategoryKey;
  riskLabel: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  title: string;
  summary: string;
  steps: string[];
  recommendedRecord?: {
    label: string;
    value: string;
  };
}

export function getRemediationTipForRisk(
  riskKey: RiskCategoryKey,
  context?: RiskAnalyzableItem
): RemediationTip {
  const domain =
    context?.domain ||
    context?.alignment?.headerFromDomain ||
    'yourdomain.com';
  const selector = context?.dkimSelector || 'selector1';
  const checkedIp = context?.checkedIp || '<sending-ip>';
  const blacklists =
    context?.blacklistedOn && context.blacklistedOn.length > 0
      ? context.blacklistedOn.join(', ')
      : 'DNSBL blocklists';

  switch (riskKey) {
    case 'blacklisted_ip':
      return {
        riskKey,
        riskLabel: 'Blacklisted IP (DNSBL)',
        severity: 'Critical',
        title: 'Delist Compromised or Flagged Mail IP',
        summary: `IP ${checkedIp} appeared on ${blacklists}. Receiving mail gateways frequently reject or spam-folder messages from blocklisted relays.`,
        steps: [
          `Audit outbound SMTP logs on ${checkedIp} to stop unauthorized relaying, compromised accounts, or bulk spam bursts.`,
          'Verify valid forward/reverse DNS (PTR) matches the mail server HELO banner.',
          'Request delisting from each DNSBL portal after the underlying abuse vector is mitigated.',
        ],
      };

    case 'dmarc_fail':
      return {
        riskKey,
        riskLabel: 'DMARC Fail',
        severity: 'Critical',
        title: 'Restore Aligned SPF or DKIM for DMARC Pass',
        summary: `DMARC evaluated as failed because neither a passing SPF Return-Path nor a passing DKIM signature aligned with Header From (${domain}).`,
        steps: [
          `Verify outbound mail is signed with a valid DKIM key whose d= tag matches ${domain}.`,
          `Align the SMTP envelope MailFrom / Return-Path domain with ${domain} (or an organizational subdomain).`,
          'Confirm DNS propagation for _dmarc TXT and active DKIM selector records.',
        ],
        recommendedRecord: {
          label: `TXT _dmarc.${domain}`,
          value: `v=DMARC1; p=quarantine; adkim=r; aspf=r; rua=mailto:dmarc@${domain}`,
        },
      };

    case 'spf_fail':
      return {
        riskKey,
        riskLabel: 'SPF Fail / +all',
        severity: 'Critical',
        title: 'Fix Failing SPF Authorization or Remove "+all"',
        summary: `SPF returned a hard failure or uses "+all" on ${domain}, which either blocks legitimate mail or permits any arbitrary IP to spoof your domain.`,
        steps: [
          'If using "+all", replace it immediately with "-all" (hardfail) or "~all" (softfail).',
          'Ensure every authorized outbound relay IP or ESP include: mechanism is listed in your single TXT SPF record.',
          'Keep total DNS-querying mechanisms (include, a, mx, ptr) at or below the 10-lookup RFC limit.',
        ],
        recommendedRecord: {
          label: `TXT ${domain}`,
          value: `v=spf1 include:_spf.yourmailprovider.com -all`,
        },
      };

    case 'alignment_mismatch': {
      const envDom = context?.alignment?.envelopeFromDomain;
      const dkimDom = context?.alignment?.dkimSigningDomain;
      const mismatchDetails = [
        context?.alignment?.spfAligned === false && envDom
          ? `SPF envelope (${envDom})`
          : null,
        context?.alignment?.dkimAligned === false && dkimDom
          ? `DKIM d=${dkimDom}`
          : null,
      ]
        .filter(Boolean)
        .join(' and ');

      return {
        riskKey,
        riskLabel: 'Alignment Mismatch',
        severity: 'High',
        title: 'Align Sender Domains with Header From',
        summary: `${
          mismatchDetails || 'Envelope/signing domain'
        } differs from Header From (${domain}), causing DMARC alignment to fail even when third-party auth passes.`,
        steps: [
          `Configure a custom Return-Path CNAME in your email service provider under ${domain} for SPF alignment.`,
          `Publish custom DKIM CNAME/TXT keys so DKIM signs with d=${domain} rather than the ESP shared domain.`,
          'Test a fresh message after propagation to confirm at least one control reports Aligned.',
        ],
      };
    }

    case 'dmarc_missing':
      return {
        riskKey,
        riskLabel: 'DMARC Missing',
        severity: 'High',
        title: 'Publish a _dmarc Policy Record',
        summary: `No DMARC TXT record was found at _dmarc.${domain}. Without DMARC, attackers can spoof your From address with no visibility or enforcement.`,
        steps: [
          `Publish an initial monitoring TXT record at _dmarc.${domain} with aggregate reporting (rua=).`,
          'Inspect weekly aggregate reports to verify all legitimate senders pass SPF/DKIM alignment.',
          'Promote enforcement to p=quarantine and then p=reject once legitimate mail reaches 100% pass.',
        ],
        recommendedRecord: {
          label: `TXT _dmarc.${domain}`,
          value: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}; fo=1`,
        },
      };

    case 'dkim_fail':
      return {
        riskKey,
        riskLabel: 'DKIM Fail / Unverified',
        severity: 'High',
        title: 'Repair Broken or Unverifiable DKIM Signature',
        summary: `DKIM verification failed or lacked a verifiable signature for selector '${selector}' on ${domain}.`,
        steps: [
          `Check that the public key published at ${selector}._domainkey.${domain} matches the active private key on the sending MTA.`,
          'Confirm no intermediate gateway modifies signed headers (From, Subject, Date) or re-encodes the MIME body.',
          'Ensure selector DNS records do not contain stale whitespace or truncated base64 p= tags.',
        ],
      };

    case 'spf_missing_permissive':
      return {
        riskKey,
        riskLabel: 'SPF Missing / Permissive',
        severity: 'Medium',
        title: 'Publish or Tighten Domain SPF Record',
        summary: `${domain} lacks a published v=spf1 record or uses a permissive qualifier (?all/softfail) that leaves sender IPs under-constrained.`,
        steps: [
          `Publish a single v=spf1 TXT record at ${domain} listing only authorized sending infrastructure.`,
          'Avoid publishing multiple v=spf1 TXT records on the same host (which triggers an SPF PermError).',
          'Transition from "~all" to "-all" once all outbound services are verified.',
        ],
        recommendedRecord: {
          label: `TXT ${domain}`,
          value: `v=spf1 include:_spf.yourmailprovider.com -all`,
        },
      };

    case 'dmarc_none_policy':
      return {
        riskKey,
        riskLabel: 'DMARC Monitor Only (p=none)',
        severity: 'Medium',
        title: 'Upgrade DMARC Policy from Monitoring to Enforcement',
        summary: `_dmarc.${domain} uses p=none, which collects telemetry but instructs mailbox providers to deliver spoofed emails normally.`,
        steps: [
          'Review DMARC aggregate reports (rua) to identify any unauthenticated third-party senders.',
          'Align SPF/DKIM for every legitimate source, then move to p=quarantine (e.g., pct=25 -> pct=100).',
          'Finalize protection with p=reject so unauthorized senders are blocked at the gateway.',
        ],
        recommendedRecord: {
          label: `TXT _dmarc.${domain}`,
          value: `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@${domain}`,
        },
      };

    case 'dkim_missing':
      return {
        riskKey,
        riskLabel: 'DKIM Key Missing',
        severity: 'Low',
        title: 'Generate & Publish DKIM Signing Keys',
        summary: `No DKIM public key was discovered across common selectors for ${domain} (or the message arrived unsigned).`,
        steps: [
          'Generate a 2048-bit RSA (or Ed25519) DKIM key pair in your mail provider admin console.',
          `Create the TXT or CNAME record at <selector>._domainkey.${domain}.`,
          'Enable outbound DKIM signing and validate with a custom selector probe.',
        ],
        recommendedRecord: {
          label: `TXT ${selector}._domainkey.${domain}`,
          value: `v=DKIM1; k=rsa; p=<YOUR_2048_BIT_PUBLIC_KEY>`,
        },
      };

    case 'no_mx':
      return {
        riskKey,
        riskLabel: 'No MX Exchangers',
        severity: 'Low',
        title: 'Publish Inbound MX or Explicit Null MX Record',
        summary: `No MX records were published for ${domain}, which prevents inbound replies/bounces and signals incomplete DNS mail setup.`,
        steps: [
          `If ${domain} receives email, add prioritized MX records pointing to your mail exchangers.`,
          `If ${domain} is intentionally non-receiving or parked, publish a Null MX record ("0 .") per RFC 7505 and pair with SPF "-all" and DMARC "p=reject".`,
        ],
        recommendedRecord: {
          label: `MX ${domain} (Null MX if send-only)`,
          value: `0 .`,
        },
      };
  }
}

export function getRemediationTipsForItem(item: RiskAnalyzableItem): RemediationTip[] {
  const matched: RemediationTip[] = [];
  for (const def of BULK_RISK_DEFINITIONS) {
    if (def.matches(item)) {
      matched.push(getRemediationTipForRisk(def.key, item));
    }
  }
  return matched;
}

export function itemMatchesChartFilter(
  item: RiskAnalyzableItem,
  filter: BulkChartFilter
): boolean {
  if (!filter) return true;
  if (filter.kind === 'risk') {
    const def = BULK_RISK_DEFINITIONS.find((d) => d.key === filter.riskKey);
    return def ? def.matches(item) : true;
  }
  const raw = (item.authResults[filter.control]?.status || 'none').toLowerCase();
  if (filter.outcome === 'none') {
    return raw !== 'pass' && raw !== 'softfail' && raw !== 'fail';
  }
  return raw === filter.outcome;
}
