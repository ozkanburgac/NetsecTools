import {
  getSmtpAnalyticsSnapshot,
  getSmtpCampaignComparison,
} from './smtpAnalyticsService.server.ts';
import {
  listSmtpWebhookChannels,
  listSmtpWebhookDeliveries,
} from './smtpWebhookService.server.ts';
import { listSocCases } from './socGovernanceService.server.ts';
import { getSyslogCollectorStatus } from './syslogSiemService.server.ts';
import { listMonitoredTargets } from './secmonTargetsService.server.ts';
import { getWatchlistSummaryStats } from './smtpPostureWatchlistService.server.ts';

export interface ExecutivePostureSnapshot {
  generatedAt: number;
  organizationName: string;
  overallScore: number;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: 'Low' | 'Moderate' | 'Elevated' | 'High';
  smtp: {
    totalRuns: number;
    totalRecipients: number;
    defenseRate: number;
    blockRate: number;
    quarantineRate: number;
    openRate: number;
    clickThroughRate: number;
    credentialCaptureRate: number;
    reportRate: number;
    activeWebhookChannels: number;
    totalWebhookDeliveries: number;
    topExposedDepartments: Array<{
      department: string;
      recipients: number;
      ctr: number;
      captureRate: number;
      reportRate: number;
    }>;
    topCampaigns: Array<{
      campaignName: string;
      runs: number;
      recipients: number;
      defenseRate: number;
      clickThroughRate: number;
      credentialCaptureRate: number;
      reportRate: number;
      riskScore: number;
    }>;
  };
  soc: {
    totalCases: number;
    openCases: number;
    criticalOpen: number;
    highOpen: number;
    recentCases: Array<{
      id: string;
      caseNumber: string;
      title: string;
      severity: string;
      status: string;
      createdAt: string;
    }>;
  };
  siem: {
    totalStoredEvents: number;
    totalAlertsTriggered: number;
    openAlertsCount: number;
    listenersActive: number;
  };
  secmon: {
    totalTargets: number;
    enabledTargets: number;
    targetsWithFindings: number;
  };
  postureWatchlist?: {
    totalDomains: number;
    averageScore: number | null;
    unacknowledgedDrifts: number;
    criticalDrifts: number;
  };
  recommendations: Array<{
    priority: 'Critical' | 'High' | 'Medium' | 'Low';
    domain: 'Email Security' | 'SOC Operations' | 'SIEM & Alerting' | 'Asset Monitoring';
    title: string;
    rationale: string;
  }>;
}

function gradeFromScore(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 93) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 73) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

export function buildExecutivePostureSnapshot(options?: {
  organizationName?: string;
  range?: string;
  includeBaseline?: boolean;
}): ExecutivePostureSnapshot {
  const organizationName = String(options?.organizationName || 'Enterprise Security Operations').trim();
  const range = options?.range || 'all';
  const includeBaseline = options?.includeBaseline !== false;

  const smtpSnap = getSmtpAnalyticsSnapshot({ range, includeBaseline });
  const campaignComp = getSmtpCampaignComparison({ range, includeBaseline });

  let webhookChannels: ReturnType<typeof listSmtpWebhookChannels> = [];
  let webhookDeliveries: ReturnType<typeof listSmtpWebhookDeliveries> = [];
  try {
    webhookChannels = listSmtpWebhookChannels();
    webhookDeliveries = listSmtpWebhookDeliveries(50);
  } catch {}

  let allCases: ReturnType<typeof listSocCases>['cases'] = [];
  try {
    allCases = listSocCases().cases || [];
  } catch {}

  const openCasesList = allCases.filter((c) => c.status !== 'closed');
  const criticalOpen = openCasesList.filter((c) => c.severity === 'Critical').length;
  const highOpen = openCasesList.filter((c) => c.severity === 'High').length;

  let siemStats = {
    totalStoredEvents: 0,
    totalAlertsTriggered: 0,
    openAlertsCount: 0,
    listenersActive: 0,
  };
  try {
    const st = getSyslogCollectorStatus();
    siemStats = {
      totalStoredEvents: st.totalStoredEvents || 0,
      totalAlertsTriggered: st.totalAlertsTriggered || 0,
      openAlertsCount: st.openAlertsCount || 0,
      listenersActive: [st.udpRunning, st.tcpRunning, st.tlsRunning].filter(Boolean).length,
    };
  } catch {}

  let secmonStats = {
    totalTargets: 0,
    enabledTargets: 0,
    targetsWithFindings: 0,
  };
  try {
    const targets = listMonitoredTargets();
    secmonStats = {
      totalTargets: targets.length,
      enabledTargets: targets.filter((t: any) => t.enabled !== false).length,
      targetsWithFindings: targets.filter((t: any) => Number(t.lastHighRiskCount || t.openPortsCount || 0) > 0).length,
    };
  } catch {}

  const s = smtpSnap.summary;
  // Weighted composite executive posture score (0–100)
  const emailDefenseComponent = s.totalRuns > 0 ? Math.min(40, (s.defenseRate / 100) * 40) : 28;
  const awarenessPenalty =
    s.totalRuns > 0
      ? Math.min(30, s.credentialCaptureRate * 1.4 + Math.max(0, s.clickThroughRate - 10) * 0.5)
      : 0;
  const reportingBonus = s.totalRuns > 0 ? Math.min(15, (s.reportRate / 100) * 15) : 8;
  const socPenalty = Math.min(20, criticalOpen * 6 + highOpen * 2.5);
  const siemPenalty = Math.min(10, siemStats.openAlertsCount * 1.2);

  let watchlistStats = {
    totalDomains: 0,
    averageScore: null as number | null,
    unacknowledgedDrifts: 0,
    criticalDrifts: 0,
  };
  try {
    const wl = getWatchlistSummaryStats();
    watchlistStats = {
      totalDomains: wl.totalDomains,
      averageScore: wl.averageScore,
      unacknowledgedDrifts: wl.unacknowledgedDrifts,
      criticalDrifts: wl.criticalDrifts,
    };
  } catch {}

  const driftPenalty = Math.min(12, watchlistStats.criticalDrifts * 5 + watchlistStats.unacknowledgedDrifts * 1.5);
  const rawScore = 45 + emailDefenseComponent + reportingBonus - awarenessPenalty - socPenalty - siemPenalty - driftPenalty;
  const overallScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const overallGrade = gradeFromScore(overallScore);
  const riskLevel: ExecutivePostureSnapshot['riskLevel'] =
    overallScore >= 85 ? 'Low' : overallScore >= 72 ? 'Moderate' : overallScore >= 55 ? 'Elevated' : 'High';

  const recommendations: ExecutivePostureSnapshot['recommendations'] = [];

  if (s.credentialCaptureRate >= 5) {
    recommendations.push({
      priority: 'Critical',
      domain: 'Email Security',
      title: 'Reduce simulated credential submission exposure with FIDO2/WebAuthn MFA',
      rationale: `Simulated credential capture rate is ${s.credentialCaptureRate.toFixed(1)}% across ${s.totalRecipients} recipients. Phishing-resistant MFA and targeted department training are recommended.`,
    });
  }
  if (s.defenseRate < 75 && s.totalRuns > 0) {
    recommendations.push({
      priority: 'High',
      domain: 'Email Security',
      title: 'Tighten mail gateway DMARC enforcement and attachment quarantine policies',
      rationale: `Current gateway defense rate is ${s.defenseRate.toFixed(1)}% (${s.deliveredRuns} of ${s.totalRuns} test probes reached inbox). Enforce DMARC p=reject and block macro/HTML smuggling attachments.`,
    });
  }
  if (watchlistStats.unacknowledgedDrifts > 0) {
    recommendations.push({
      priority: watchlistStats.criticalDrifts > 0 ? 'Critical' : 'High',
      domain: 'Email Security',
      title: `Investigate ${watchlistStats.unacknowledgedDrifts} unacknowledged DNS email posture drift alert${watchlistStats.unacknowledgedDrifts === 1 ? '' : 's'}`,
      rationale: `Continuous watchlist monitoring detected SPF, DKIM, DMARC, or MTA-STS configuration drift across ${watchlistStats.totalDomains} monitored domains (${watchlistStats.criticalDrifts} high/critical). Review DNS diffs and confirm authorized changes.`,
    });
  }
  if (criticalOpen > 0) {
    recommendations.push({
      priority: 'Critical',
      domain: 'SOC Operations',
      title: `Triage and contain ${criticalOpen} open Critical SOC case${criticalOpen === 1 ? '' : 's'}`,
      rationale: `${openCasesList.length} active SOC cases remain open (${criticalOpen} Critical, ${highOpen} High). Prioritize containment checklists and SLA adherence.`,
    });
  }
  if (webhookChannels.filter((c) => c.enabled).length === 0) {
    recommendations.push({
      priority: 'Medium',
      domain: 'SIEM & Alerting',
      title: 'Enable outbound Slack, Teams, or PagerDuty threshold webhooks',
      rationale: 'No active SMTP alert webhook channels are enabled. Configure threshold notifications so high-CTR or bypass drills page on-call analysts automatically.',
    });
  }
  if (secmonStats.totalTargets === 0) {
    recommendations.push({
      priority: 'Low',
      domain: 'Asset Monitoring',
      title: 'Register mail gateways and public perimeter IPs in Security Monitoring Service',
      rationale: 'Continuous ICMP ping, port drift, and Nmap vulnerability checks ensure mail relays remain hardened between scheduled drills.',
    });
  }
  if (recommendations.length === 0) {
    recommendations.push({
      priority: 'Low',
      domain: 'Email Security',
      title: 'Maintain continuous quarterly awareness simulations and DMARC monitoring',
      rationale: 'Defense posture and incident queues are healthy. Continue periodic testing across high-privilege departments.',
    });
  }

  return {
    generatedAt: Date.now(),
    organizationName,
    overallScore,
    overallGrade,
    riskLevel,
    smtp: {
      totalRuns: s.totalRuns,
      totalRecipients: s.totalRecipients,
      defenseRate: s.defenseRate,
      blockRate: s.blockRate,
      quarantineRate: s.quarantineRate,
      openRate: s.openRate,
      clickThroughRate: s.clickThroughRate,
      credentialCaptureRate: s.credentialCaptureRate,
      reportRate: s.reportRate,
      activeWebhookChannels: webhookChannels.filter((c) => c.enabled).length,
      totalWebhookDeliveries: webhookDeliveries.length,
      topExposedDepartments: smtpSnap.departments.slice(0, 6).map((d) => ({
        department: d.department,
        recipients: d.recipients,
        ctr: d.ctr,
        captureRate: d.captureRate,
        reportRate: d.reportRate,
      })),
      topCampaigns: campaignComp.campaigns.slice(0, 6).map((c) => ({
        campaignName: c.campaignName,
        runs: c.runs,
        recipients: c.recipients,
        defenseRate: c.defenseRate,
        clickThroughRate: c.clickThroughRate,
        credentialCaptureRate: c.credentialCaptureRate,
        reportRate: c.reportRate,
        riskScore: c.riskScore,
      })),
    },
    soc: {
      totalCases: allCases.length,
      openCases: openCasesList.length,
      criticalOpen,
      highOpen,
      recentCases: allCases.slice(0, 6).map((c) => ({
        id: c.id,
        caseNumber: c.caseNumber,
        title: c.title,
        severity: c.severity,
        status: c.status,
        createdAt: c.createdAt,
      })),
    },
    siem: siemStats,
    secmon: secmonStats,
    postureWatchlist: watchlistStats,
    recommendations,
  };
}
