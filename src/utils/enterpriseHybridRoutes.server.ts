import type express from "express";
import type { SocRole } from "./socGovernanceService.server.ts";
import { recordAuditEvent } from "./socGovernanceService.server.ts";
import {
  getGuardrailState,
  setEmergencyKillSwitch,
  updateGuardrailSettings,
  addScopeRule,
  deleteScopeRule,
  validateAuthorizedTarget,
  recordAndVerifyPentestSiem,
  listPentestSiemVerifications,
  listScannerProfiles,
  createScannerProfile,
  recordScannerProfileDiff,
  listAuthenticatedScanJobs,
  queueAuthenticatedScanJob,
  getPcapSuricataState,
  importSuricataEveJson,
  listSoarCircuitBreakers,
  updateSoarCircuitBreaker,
  listStixTaxiiFeeds,
  runStixTaxiiSync,
  getEnterpriseSsoConfig,
  updateEnterpriseSsoConfig,
  listPentestFindings,
  createPentestFinding,
  updatePentestFinding,
  deletePentestFinding,
  calculateCvssV31Score,
} from "./enterpriseHybridCore.server.ts";
import {
  listBasRuns,
  executeBasDrill,
  listDetectionStudioRules,
  saveDetectionStudioRule,
  testDetectionRule,
  deployDetectionRuleToSiem,
  syncAndListCmdbAssets,
  upsertCmdbAsset,
  getDockerHostPosture,
  importTrivyJsonReport,
  listCanaryTokens,
  createCanaryToken,
  triggerCanaryToken,
  listCorporateTenants,
  createCorporateTenant,
  getTenantPortalSnapshot,
} from "./hybridModulesService.server.ts";
import {
  listScheduledJobs,
  createScheduledJob,
  updateScheduledJob,
  deleteScheduledJob,
  runScheduledJobNow,
  startHybridSchedulerLoop,
} from "./hybridSchedulerService.server.ts";
import {
  listSchedulerWebhooks,
  createSchedulerWebhook,
  updateSchedulerWebhook,
  deleteSchedulerWebhook,
  clearSchedulerWebhookDeliveries,
  testSchedulerWebhookChannel,
} from "./hybridWebhookService.server.ts";

interface HybridRouteDeps {
  requireSocRole: (
    req: express.Request,
    res: express.Response,
    minRole: SocRole
  ) => { actor: string; actorRole: SocRole | "unclaimed-local"; user?: { displayName?: string } | null } | null;
  getReqClientIp: (req: express.Request) => string;
}

export function registerEnterpriseHybridRoutes(app: express.Express, deps: HybridRouteDeps): void {
  const { requireSocRole, getReqClientIp } = deps;
  startHybridSchedulerLoop();

  // =========================================================================
  // 1. AUTHORIZED SCOPE GUARDRAILS & EMERGENCY KILL-SWITCH
  // =========================================================================
  app.get("/api/hybrid/guardrails", (_req, res) => {
    res.json(getGuardrailState());
  });

  app.post("/api/hybrid/guardrails/kill-switch", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const active = Boolean(req.body?.active);
    const reason = String(req.body?.reason || "");
    const state = setEmergencyKillSwitch(active, reason, access.actor);
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: active ? "hybrid.killswitch.activate" : "hybrid.killswitch.clear",
      resource: "global_scan_guardrails",
      details: { active, reason },
      ipAddress: getReqClientIp(req),
    });
    res.json(state);
  });

  app.patch("/api/hybrid/guardrails/settings", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    const state = updateGuardrailSettings(req.body || {});
    res.json(state);
  });

  app.post("/api/hybrid/guardrails/rules", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = addScopeRule({
      ruleType: req.body?.ruleType === "deny" ? "deny" : "allow",
      targetPattern: req.body?.targetPattern,
      label: req.body?.label,
      tenantId: req.body?.tenantId,
      createdBy: access.actor,
    });
    if (!result.ok) return res.status(400).json({ error: result.error });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: "hybrid.scope_rule.add",
      resource: String(req.body?.targetPattern || ""),
      details: { ruleType: req.body?.ruleType },
      ipAddress: getReqClientIp(req),
    });
    res.status(201).json(result.state);
  });

  app.delete("/api/hybrid/guardrails/rules/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = deleteScopeRule(req.params.id);
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.json(result.state);
  });

  app.post("/api/hybrid/guardrails/check", (req, res) => {
    const target = String(req.body?.target || "");
    res.json(validateAuthorizedTarget(target));
  });

  // =========================================================================
  // 2. PENTEST-TO-SIEM VERIFICATION BRIDGE
  // =========================================================================
  app.get("/api/hybrid/pentest-siem", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    res.json(listPentestSiemVerifications(tenantId));
  });

  app.post("/api/hybrid/pentest-siem/verify", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = recordAndVerifyPentestSiem({
      tenantId: req.body?.tenantId,
      sourceModule: req.body?.sourceModule || "Pentest Bridge",
      testName: req.body?.testName || "Authorized SIEM Detection Verification",
      target: req.body?.target || "10.10.20.14",
      mitreTechnique: req.body?.mitreTechnique || "T1046",
      emitTelemetryMarker: req.body?.emitTelemetryMarker !== false,
    });
    res.status(201).json(result);
  });

  // =========================================================================
  // 3. NMAP/ZMAP SCAN PROFILES & AUTHENTICATED WEB SCAN QUEUE
  // =========================================================================
  app.get("/api/hybrid/scan-profiles", (_req, res) => {
    res.json({ profiles: listScannerProfiles() });
  });

  app.post("/api/hybrid/scan-profiles", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = createScannerProfile(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  app.post("/api/hybrid/scan-profiles/:id/diff", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const ports = Array.isArray(req.body?.observedPorts) ? req.body.observedPorts : [];
    const result = recordScannerProfileDiff(req.params.id, ports);
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.json(result);
  });

  app.get("/api/hybrid/auth-scan-jobs", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" ? req.query.tenantId : undefined;
    res.json({ jobs: listAuthenticatedScanJobs(tenantId) });
  });

  app.post("/api/hybrid/auth-scan-jobs", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = queueAuthenticatedScanJob({
      tenantId: req.body?.tenantId,
      scannerType: req.body?.scannerType,
      targetUrl: req.body?.targetUrl,
      authMode: req.body?.authMode,
      authPrincipal: req.body?.authPrincipal,
      scheduleCron: req.body?.scheduleCron,
      createdBy: access.actor,
    });
    if (!result.ok) return res.status(403).json(result);
    res.status(201).json(result);
  });

  // =========================================================================
  // 4. PCAP LIVE CAPTURE PROFILES & SURICATA EVE OVERLAY
  // =========================================================================
  app.get("/api/hybrid/pcap-suricata", (_req, res) => {
    res.json(getPcapSuricataState());
  });

  app.post("/api/hybrid/pcap-suricata/import", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const raw = String(req.body?.eveJson || "");
    res.json(importSuricataEveJson(raw));
  });

  // =========================================================================
  // 5. SOAR CIRCUIT BREAKERS, STIX/TAXII 2.1 SYNC & KEYCLOAK SSO CONFIG
  // =========================================================================
  app.get("/api/hybrid/soar-breakers", (_req, res) => {
    res.json({ breakers: listSoarCircuitBreakers() });
  });

  app.patch("/api/hybrid/soar-breakers/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = updateSoarCircuitBreaker(req.params.id, req.body || {});
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });

  app.get("/api/hybrid/stix-feeds", (_req, res) => {
    res.json({ feeds: listStixTaxiiFeeds() });
  });

  app.post("/api/hybrid/stix-feeds/sync", async (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    try {
      const result = await runStixTaxiiSync(req.body?.feedId);
      res.json(result);
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "STIX/TAXII sync failed." });
    }
  });

  app.get("/api/hybrid/sso-config", (_req, res) => {
    res.json(getEnterpriseSsoConfig());
  });

  app.patch("/api/hybrid/sso-config", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    res.json(updateEnterpriseSsoConfig(req.body || {}));
  });

  // =========================================================================
  // 6. PENTEST FINDING TRACKER & CVSS v3.1 SCORING
  // =========================================================================
  app.get("/api/pentest/findings", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" && req.query.tenantId !== "all" ? req.query.tenantId : undefined;
    res.json(listPentestFindings(tenantId));
  });

  app.post("/api/pentest/findings/cvss", (req, res) => {
    res.json(calculateCvssV31Score(String(req.body?.vector || "")));
  });

  app.post("/api/pentest/findings", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = createPentestFinding(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole,
      action: "pentest.finding.create",
      resource: String(req.body?.title || ""),
      details: { asset: req.body?.asset, tenantId: req.body?.tenantId },
      ipAddress: getReqClientIp(req),
    });
    res.status(201).json(result);
  });

  app.patch("/api/pentest/findings/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = updatePentestFinding(req.params.id, req.body || {});
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });

  app.delete("/api/pentest/findings/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const ok = deletePentestFinding(req.params.id);
    if (!ok) return res.status(404).json({ error: "Finding not found." });
    res.json({ ok: true, ...listPentestFindings() });
  });

  // =========================================================================
  // 7. SIX NEW HYBRID APPLICATION MODULES
  // =========================================================================

  // Module 1: BAS Purple Team
  app.get("/api/bas/runs", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" && req.query.tenantId !== "all" ? req.query.tenantId : undefined;
    res.json(listBasRuns(tenantId));
  });

  app.post("/api/bas/run", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = executeBasDrill({
      scenarioId: req.body?.scenarioId,
      targetHost: req.body?.targetHost,
      tenantId: req.body?.tenantId,
      executedBy: access.actor,
    });
    if (!result.ok) return res.status(403).json(result);
    res.status(201).json(result);
  });

  // Module 2: Detection Engineering Studio (Sigma / YARA)
  app.get("/api/detection-studio/rules", (_req, res) => {
    res.json({ rules: listDetectionStudioRules() });
  });

  app.post("/api/detection-studio/rules", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = saveDetectionStudioRule({
      id: req.body?.id,
      kind: req.body?.kind,
      title: req.body?.title,
      mitreTechnique: req.body?.mitreTechnique,
      severity: req.body?.severity,
      sourceCode: req.body?.sourceCode,
      author: access.actor,
    });
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  app.post("/api/detection-studio/test", (req, res) => {
    const result = testDetectionRule({
      ruleId: req.body?.ruleId,
      kind: req.body?.kind === "yara" ? "yara" : "sigma",
      sourceCode: req.body?.sourceCode || "",
      samplePayload: req.body?.samplePayload || "",
    });
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.json(result);
  });

  app.post("/api/detection-studio/rules/:id/deploy", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = deployDetectionRuleToSiem(req.params.id);
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });

  // Module 3: Enterprise CMDB
  app.get("/api/cmdb/assets", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" && req.query.tenantId !== "all" ? req.query.tenantId : undefined;
    res.json(syncAndListCmdbAssets(tenantId));
  });

  app.post("/api/cmdb/assets", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = upsertCmdbAsset(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  // Module 4: Docker & Host Posture Inspector (CIS + Trivy)
  app.get("/api/docker-posture/status", (_req, res) => {
    res.json(getDockerHostPosture());
  });

  app.post("/api/docker-posture/trivy", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = importTrivyJsonReport(String(req.body?.trivyJson || ""), req.body?.imageName);
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  // Module 5: Honeypot & Canary Deception
  app.get("/api/deception/canaries", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" && req.query.tenantId !== "all" ? req.query.tenantId : undefined;
    res.json(listCanaryTokens(tenantId));
  });

  app.post("/api/deception/canaries", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = createCanaryToken(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  // Live HTTP Tripwire endpoint (intentionally unauthenticated so external/lateral hits fire!)
  app.all("/api/canary/t/:token", (req, res) => {
    const ip = getReqClientIp(req);
    const ua = String(req.headers["user-agent"] || "unknown");
    const result = triggerCanaryToken(req.params.token, ip, ua);
    if (!result.ok) return res.status(404).json({ status: "not_found" });
    res.status(200).json({
      status: "ok",
      recorded: true,
      caseNumber: result.caseNumber,
      triggeredAt: result.triggeredAt,
    });
  });

  // Module 6: Multi-Tenant Client Portal
  app.get("/api/tenants", (_req, res) => {
    res.json({ tenants: listCorporateTenants() });
  });

  app.post("/api/tenants", (req, res) => {
    const access = requireSocRole(req, res, "admin");
    if (!access) return;
    const result = createCorporateTenant(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    res.status(201).json(result);
  });

  app.get("/api/tenants/:id/portal", (req, res) => {
    const snapshot = getTenantPortalSnapshot(req.params.id);
    if (!snapshot.ok) return res.status(404).json({ error: snapshot.error });
    res.json(snapshot);
  });

  // =========================================================================
  // 8. UNIFIED HYBRID JOB SCHEDULER & AUTO-CASE ESCALATION
  // =========================================================================
  app.get("/api/hybrid/jobs", (req, res) => {
    const tenantId = typeof req.query.tenantId === "string" && req.query.tenantId !== "all" ? req.query.tenantId : undefined;
    res.json(listScheduledJobs(tenantId));
  });

  app.post("/api/hybrid/jobs", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = createScheduledJob(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole === "unclaimed-local" ? "admin" : access.actorRole,
      action: "hybrid.scheduler.create",
      resource: String(req.body?.name || "scheduled-job"),
      details: {
        jobType: req.body?.jobType || "bas_drill",
        intervalMinutes: req.body?.intervalMinutes || 60,
      },
    });
    res.status(201).json(result);
  });

  app.patch("/api/hybrid/jobs/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = updateScheduledJob(req.params.id, req.body || {});
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });

  app.post("/api/hybrid/jobs/:id/run", async (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = await runScheduledJobNow(req.params.id, access.actor);
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });

  app.delete("/api/hybrid/jobs/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const ok = deleteScheduledJob(req.params.id);
    if (!ok) return res.status(404).json({ error: "Scheduled job not found." });
    res.json({ ok: true, ...listScheduledJobs() });
  });

  // =========================================================================
  // 9. AUTOMATED JOBS WEBHOOK NOTIFICATION CHANNELS (SLACK & MS TEAMS)
  // =========================================================================
  app.get("/api/hybrid/webhooks", (req, res) => {
    const tenantScope =
      typeof req.query.tenantId === "string" && req.query.tenantId !== "all"
        ? req.query.tenantId
        : undefined;
    res.json(listSchedulerWebhooks(tenantScope));
  });

  app.post("/api/hybrid/webhooks", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = createSchedulerWebhook(req.body || {});
    if (!result.ok) return res.status(400).json({ error: result.error });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole === "unclaimed-local" ? "admin" : access.actorRole,
      action: "hybrid.webhook.create",
      resource: String(req.body?.name || "webhook-channel"),
      details: {
        provider: req.body?.provider || "slack",
        notifyTrigger: req.body?.notifyTrigger || "all",
        tenantScope: req.body?.tenantScope || "all",
      },
    });
    res.status(201).json(result);
  });

  app.patch("/api/hybrid/webhooks/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const result = updateSchedulerWebhook(req.params.id, req.body || {});
    if (!result.ok) {
      const status = result.error.includes("not found") ? 404 : 400;
      return res.status(status).json({ error: result.error });
    }
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole === "unclaimed-local" ? "admin" : access.actorRole,
      action: "hybrid.webhook.update",
      resource: req.params.id,
      details: { enabled: req.body?.enabled, notifyTrigger: req.body?.notifyTrigger },
    });
    res.json(result);
  });

  app.delete("/api/hybrid/webhooks/deliveries", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    clearSchedulerWebhookDeliveries();
    res.json({ ok: true, ...listSchedulerWebhooks() });
  });

  app.delete("/api/hybrid/webhooks/:id", (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const ok = deleteSchedulerWebhook(req.params.id);
    if (!ok) return res.status(404).json({ error: "Webhook channel not found." });
    recordAuditEvent({
      actor: access.actor,
      actorRole: access.actorRole === "unclaimed-local" ? "admin" : access.actorRole,
      action: "hybrid.webhook.delete",
      resource: req.params.id,
    });
    res.json({ ok: true, ...listSchedulerWebhooks() });
  });

  app.post("/api/hybrid/webhooks/:id/test", async (req, res) => {
    const access = requireSocRole(req, res, "analyst");
    if (!access) return;
    const dryRun = req.body?.dryRun === true;
    const result = await testSchedulerWebhookChannel(req.params.id, {
      dryRun,
      actor: access.actor,
    });
    if (!result.ok) return res.status(404).json({ error: result.error });
    res.json(result);
  });
}
