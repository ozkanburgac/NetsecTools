import type { Express, Request, Response } from "express";
import {
  listEnterpriseTenants,
  createEnterpriseTenant,
  updateEnterpriseTenant,
  getKeycloakSsoConfig,
  updateKeycloakSsoConfig,
  listScopePolicies,
  createScopePolicy,
  toggleScopePolicy,
  deleteScopePolicy,
  getKillSwitchState,
  setKillSwitchState,
  evaluateTargetScope,
  listHybridScanJobs,
  enqueueHybridScanJob,
  getTestToSiemSummary,
  listSoarReliabilityState,
  recordSoarEndpointFailure,
  resetSoarCircuitBreaker,
  replaySoarWebhookRetry,
  listStixTaxiiFeeds,
  createStixTaxiiFeed,
  deleteStixTaxiiFeed,
  syncStixTaxiiFeed,
  parseSuricataEveAlerts,
  buildPrometheusMetricsText,
} from "./enterpriseHybridCore.server.ts";
import {
  getLatestDockerPostureAudit,
  runDockerPostureAudit,
  listBasState,
  executeBasScenario,
  listCmdbAssets,
  upsertCmdbAsset,
  deleteCmdbAsset,
  syncCmdbFromPlatformTelemetry,
  listCanaryState,
  createCanaryToken,
  deleteCanaryToken,
  triggerCanaryTripwire,
  listDetectionRules,
  createOrUpdateDetectionRule,
  deleteDetectionRule,
  testDetectionRuleDraft,
  evaluateSigmaRulesAgainstText,
  getMultiTenantPortalOverview,
  getHybridModulesMetricsSummary,
} from "./hybridModulesService.server.ts";
import {
  listControlEvidenceLinks,
  addControlEvidenceLink,
  deleteControlEvidenceLink,
} from "./complianceRiskService.server.ts";
import { setSyslogSigmaHook } from "./syslogSiemService.server.ts";
import { recordAuditEvent } from "./socGovernanceService.server.ts";

export interface HybridRouteDeps {
  requireSocRole: (
    req: Request,
    res: Response,
    minRole: "viewer" | "analyst" | "admin"
  ) => { actor: string; actorRole: string } | null;
  getReqClientIp: (req: Request) => string;
}

export function registerEnterpriseHybridRoutes(app: Express, deps: HybridRouteDeps): void {
  const { requireSocRole, getReqClientIp } = deps;

  // Hook live Detection Studio Sigma engine into incoming Syslog SIEM pipeline
  setSyslogSigmaHook((ev) => {
    const text = `${ev.hostname} ${ev.appName} ${ev.message} ${ev.rawMessage}`;
    evaluateSigmaRulesAgainstText(text);
  });

  // ============================================================
  // PROMETHEUS /metrics EXPOSITION ENDPOINT
  // ============================================================
  app.get("/metrics", (_req, res) => {
    try {
      const extra = getHybridModulesMetricsSummary();
      const body = buildPrometheusMetricsText(extra);
      res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
      return res.send(body);
    } catch (err: any) {
      return res.status(500).send(`# metrics error: ${err?.message || "unknown"}\n`);
    }
  });

  // ============================================================
  // MULTI-TENANCY, KEYCLOAK SSO & EXECUTIVE PORTAL
  // ============================================================
  app.get("/api/enterprise/tenants", (_req, res) => {
    return res.json({ tenants: listEnterpriseTenants(), sso: getKeycloakSsoConfig() });
  });

  app.post("/api/enterprise/tenants", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    try {
      const tenant = createEnterpriseTenant(req.body || {});
      recordAuditEvent({
        actor: access.actor,
        actorRole: access.actorRole,
        action: "enterprise.tenant.create",
        resource: tenant.name,
        details: { id: tenant.id, slug: tenant.slug, environment: tenant.environment },
        ipAddress: getReqClientIp(req),
      });
      return res.status(201).json({ tenant, tenants: listEnterpriseTenants() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to create tenant." });
    }
  });

  app.patch("/api/enterprise/tenants/:id", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    const tenant = updateEnterpriseTenant(req.params.id, req.body || {});
    if (!tenant) return res.status(404).json({ error: "Tenant not found." });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: "enterprise.tenant.update",
      resource: tenant.name,
      details: { id: tenant.id, mttdTargetMinutes: tenant.mttdTargetMinutes, mttrTargetMinutes: tenant.mttrTargetMinutes },
      ipAddress: getReqClientIp(req),
    });
    return res.json({ tenant, tenants: listEnterpriseTenants() });
  });

  app.get("/api/enterprise/sso", (_req, res) => {
    return res.json({ sso: getKeycloakSsoConfig() });
  });

  app.patch("/api/enterprise/sso", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    const sso = updateKeycloakSsoConfig(req.body || {});
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: "enterprise.sso.update",
      resource: sso.realm,
      details: { enabled: sso.enabled, issuerUrl: sso.issuerUrl, enforceMtlsHeader: sso.enforceMtlsHeader },
      ipAddress: getReqClientIp(req),
    });
    return res.json({ sso });
  });

  app.get("/api/enterprise/portal/overview", (_req, res) => {
    try {
      return res.json(getMultiTenantPortalOverview());
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || "Failed to compile multi-tenant overview." });
    }
  });

  // ============================================================
  // AUTHORIZED SCOPE GUARDRAILS & GLOBAL KILL-SWITCH
  // ============================================================
  app.get("/api/guardrails/state", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    return res.json({
      killSwitch: getKillSwitchState(),
      policies: listScopePolicies(tenantId),
      jobs: listHybridScanJobs(tenantId, 30),
      testToSiem: getTestToSiemSummary(tenantId),
      sso: getKeycloakSsoConfig(),
    });
  });

  app.post("/api/guardrails/policies", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const policy = createScopePolicy(req.body || {});
      recordAuditEvent({
        actor: access.actor,
        actorRole: access.actorRole,
        action: "guardrail.scope.create",
        resource: policy.label,
        details: { ruleType: policy.ruleType, targetPattern: policy.targetPattern },
        ipAddress: getReqClientIp(req),
      });
      return res.status(201).json({ policy, policies: listScopePolicies() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to add scope policy." });
    }
  });

  app.patch("/api/guardrails/policies/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const policy = toggleScopePolicy(req.params.id, Boolean(req.body?.enabled));
    if (!policy) return res.status(404).json({ error: "Scope policy not found." });
    return res.json({ policy, policies: listScopePolicies() });
  });

  app.delete("/api/guardrails/policies/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteScopePolicy(req.params.id)) return res.status(404).json({ error: "Scope policy not found." });
    return res.json({ ok: true, policies: listScopePolicies() });
  });

  app.post("/api/guardrails/check", (req, res) => {
    const target = String(req.body?.target || "");
    const tool = String(req.body?.tool || "nmap");
    const tenantId = req.body?.tenantId ? String(req.body.tenantId) : undefined;
    return res.json(evaluateTargetScope(target, tool, tenantId));
  });

  app.post("/api/guardrails/kill-switch", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = setKillSwitchState({
      active: Boolean(req.body?.active),
      reason: req.body?.reason ? String(req.body.reason) : undefined,
      actor: access.actor,
      actorRole: access.actorRole,
      ipAddress: getReqClientIp(req),
    });
    return res.json(result);
  });

  // ============================================================
  // QUEUED AUTHENTICATED JOBS & TEST-TO-SIEM VERIFICATION BRIDGE
  // ============================================================
  app.get("/api/hybrid/jobs", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    return res.json({
      jobs: listHybridScanJobs(tenantId, 40),
      summary: getTestToSiemSummary(tenantId),
    });
  });

  app.post("/api/hybrid/jobs", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = enqueueHybridScanJob({
      tenantId: req.body?.tenantId,
      kind: req.body?.kind || "nmap_profile",
      profileName: req.body?.profileName || "Authorized Enterprise Audit",
      target: req.body?.target || "",
      authMode: req.body?.authMode || "none",
      authProfileLabel: req.body?.authProfileLabel || "Unauthenticated",
      createdBy: access.actor,
      emitSiemVerificationTelemetry: req.body?.emitSiemVerificationTelemetry !== false,
    });
    if (!result.ok) {
      return res.status(403).json({
        error: result.error,
        scopeCheck: result.scopeCheck,
        job: result.job,
        jobs: listHybridScanJobs(req.body?.tenantId, 40),
        summary: getTestToSiemSummary(req.body?.tenantId),
      });
    }
    return res.status(201).json({
      ...result,
      jobs: listHybridScanJobs(req.body?.tenantId, 40),
      summary: getTestToSiemSummary(req.body?.tenantId),
    });
  });

  // ============================================================
  // SOAR CIRCUIT BREAKERS & WEBHOOK RETRY QUEUE
  // ============================================================
  app.get("/api/soar/reliability", (_req, res) => {
    return res.json(listSoarReliabilityState());
  });

  app.post("/api/soar/reliability/simulate-failure", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const out = recordSoarEndpointFailure({
      endpointKey: String(req.body?.endpointKey || "slack-soc-alerts"),
      label: req.body?.label ? String(req.body.label) : undefined,
      targetUrl: String(req.body?.targetUrl || "https://hooks.enterprise.local/soc"),
      eventTitle: String(req.body?.eventTitle || "Critical SIEM Containment Escalation"),
      payloadSummary: String(req.body?.payloadSummary || "SOAR webhook delivery attempt"),
      httpStatus: Number(req.body?.httpStatus || 503),
      error: String(req.body?.error || "Upstream HTTP 503 Service Unavailable"),
    });
    return res.json({ ...out, ...listSoarReliabilityState() });
  });

  app.post("/api/soar/reliability/breakers/:key/reset", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const breaker = resetSoarCircuitBreaker(req.params.key);
    if (!breaker) return res.status(404).json({ error: "Circuit breaker not found." });
    return res.json({ breaker, ...listSoarReliabilityState() });
  });

  app.post("/api/soar/reliability/retries/:id/replay", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const retryItem = replaySoarWebhookRetry(req.params.id);
    if (!retryItem) return res.status(404).json({ error: "Retry item not found." });
    return res.json({ retryItem, ...listSoarReliabilityState() });
  });

  // ============================================================
  // STIX / TAXII 2.1 & OFFLINE FEED MIRROR
  // ============================================================
  app.get("/api/threatintel/stix-feeds", (_req, res) => {
    return res.json({ feeds: listStixTaxiiFeeds() });
  });

  app.post("/api/threatintel/stix-feeds", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const feed = createStixTaxiiFeed(req.body || {});
      return res.status(201).json({ feed, feeds: listStixTaxiiFeeds() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to register STIX/TAXII feed." });
    }
  });

  app.post("/api/threatintel/stix-feeds/:id/sync", async (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = await syncStixTaxiiFeed(req.params.id);
    if (!result.ok) return res.status(404).json({ error: result.message });
    return res.json({ ...result, feeds: listStixTaxiiFeeds() });
  });

  app.delete("/api/threatintel/stix-feeds/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteStixTaxiiFeed(req.params.id)) return res.status(404).json({ error: "Feed not found." });
    return res.json({ ok: true, feeds: listStixTaxiiFeeds() });
  });

  // ============================================================
  // SURICATA EVE JSON OVERLAY (PCAP ANALYZER)
  // ============================================================
  app.post("/api/pcap/suricata-overlay", (req, res) => {
    const raw = typeof req.body?.eveJson === "string" ? req.body.eveJson : "";
    const alerts = parseSuricataEveAlerts(raw);
    return res.json({ count: alerts.length, alerts });
  });

  // ============================================================
  // COMPLIANCE EVIDENCE MAPPING
  // ============================================================
  app.get("/api/compliance/evidence", (req, res) => {
    const controlId = typeof req.query.controlId === "string" ? req.query.controlId : undefined;
    return res.json({ evidence: listControlEvidenceLinks(controlId) });
  });

  app.post("/api/compliance/evidence", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!req.body?.controlId || !req.body?.title) {
      return res.status(400).json({ error: "controlId and title are required." });
    }
    const item = addControlEvidenceLink({
      controlId: req.body.controlId,
      evidenceType: req.body.evidenceType || "audit_hash",
      title: req.body.title,
      referenceId: req.body.referenceId || "EVIDENCE-REF",
      summary: req.body.summary || "",
      linkedBy: access.actor,
    });
    return res.status(201).json({ item, evidence: listControlEvidenceLinks() });
  });

  app.delete("/api/compliance/evidence/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteControlEvidenceLink(req.params.id)) return res.status(404).json({ error: "Evidence link not found." });
    return res.json({ ok: true, evidence: listControlEvidenceLinks() });
  });

  // ============================================================
  // NEW MODULE 1: DOCKER & HOST POSTURE INSPECTOR (CIS & TRIVY)
  // ============================================================
  app.get("/api/docker-posture/latest", (_req, res) => {
    return res.json({ audit: getLatestDockerPostureAudit() });
  });

  app.post("/api/docker-posture/audit", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const audit = runDockerPostureAudit(req.body?.trivyJson);
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: "docker_posture.audit.run",
      resource: audit.hostName,
      details: { cisScorePct: audit.cisScorePct, trivyCount: audit.trivyFindings.length },
      ipAddress: getReqClientIp(req),
    });
    return res.status(201).json({ audit });
  });

  // ============================================================
  // NEW MODULE 2: BREACH & ATTACK SIMULATION (BAS) PURPLE-TEAM
  // ============================================================
  app.get("/api/bas/state", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    return res.json(listBasState(tenantId));
  });

  app.post("/api/bas/execute", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = executeBasScenario({
      scenarioId: String(req.body?.scenarioId || ""),
      target: req.body?.target ? String(req.body.target) : undefined,
      tenantId: req.body?.tenantId ? String(req.body.tenantId) : "tenant-hq",
      actor: access.actor,
      actorRole: access.actorRole,
    });
    if (!result.ok) {
      return res.status(403).json({ error: result.error, run: result.run, ...listBasState(req.body?.tenantId) });
    }
    return res.status(201).json({ run: result.run, ...listBasState(req.body?.tenantId) });
  });

  // ============================================================
  // NEW MODULE 3: ENTERPRISE CMDB & CONTINUOUS ASSET INVENTORY
  // ============================================================
  app.get("/api/cmdb/assets", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    return res.json({ assets: listCmdbAssets(tenantId) });
  });

  app.post("/api/cmdb/assets", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const asset = upsertCmdbAsset(req.body || {});
      return res.status(201).json({ asset, assets: listCmdbAssets() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to save CMDB asset." });
    }
  });

  app.post("/api/cmdb/sync", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const out = syncCmdbFromPlatformTelemetry();
    return res.json(out);
  });

  app.delete("/api/cmdb/assets/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteCmdbAsset(req.params.id)) return res.status(404).json({ error: "Asset not found." });
    return res.json({ ok: true, assets: listCmdbAssets() });
  });

  // ============================================================
  // NEW MODULE 4: INTERNAL HONEYPOT & CANARY TOKEN DECEPTION
  // ============================================================
  app.get("/api/canary/state", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    return res.json(listCanaryState(tenantId));
  });

  app.post("/api/canary/tokens", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const token = createCanaryToken(req.body || {});
      return res.status(201).json({ token, ...listCanaryState() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to create canary token." });
    }
  });

  app.delete("/api/canary/tokens/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteCanaryToken(req.params.id)) return res.status(404).json({ error: "Canary token not found." });
    return res.json({ ok: true, ...listCanaryState() });
  });

  // Live Tripwire Endpoint (triggers SIEM alert + optional Critical SOC case!)
  const handleCanaryTrip = (req: Request, res: Response) => {
    const result = triggerCanaryTripwire({
      tokenKey: req.params.tokenKey,
      sourceIp: getReqClientIp(req),
      userAgent: String(req.headers["user-agent"] || "internal-probe"),
      requestPath: req.originalUrl,
    });
    if (!result.ok) {
      return res.status(404).json({ status: "not_found" });
    }
    return res.json({ ok: true, tripped: true, hit: result.hit, ...listCanaryState() });
  };
  app.get("/api/canary/trip/:tokenKey", handleCanaryTrip);
  app.post("/api/canary/trip/:tokenKey", handleCanaryTrip);

  // ============================================================
  // NEW MODULE 5: DETECTION ENGINEERING STUDIO (SIGMA & YARA)
  // ============================================================
  app.get("/api/detection/rules", (req, res) => {
    const engine = req.query.engine === "sigma" || req.query.engine === "yara" ? req.query.engine : undefined;
    return res.json({ rules: listDetectionRules(engine) });
  });

  app.post("/api/detection/rules", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const rule = createOrUpdateDetectionRule({
        ...(req.body || {}),
        author: access.actor,
      });
      return res.status(201).json({ rule, rules: listDetectionRules() });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Failed to save detection rule." });
    }
  });

  app.delete("/api/detection/rules/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    if (!deleteDetectionRule(req.params.id)) return res.status(404).json({ error: "Rule not found." });
    return res.json({ ok: true, rules: listDetectionRules() });
  });

  app.post("/api/detection/test", (req, res) => {
    const result = testDetectionRuleDraft({
      engine: req.body?.engine === "yara" ? "yara" : "sigma",
      ruleContent: String(req.body?.ruleContent || ""),
      samplePayload: req.body?.samplePayload ? String(req.body.samplePayload) : "",
    });
    return res.json(result);
  });
}
