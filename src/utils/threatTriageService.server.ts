import { GoogleGenAI, Type, ThinkingLevel } from "@google/genai";

export interface IncomingSecurityEventInput {
  id: string;
  timestamp: string;
  port: number;
  service: string;
  sourceIp: string;
  signature: string;
  details: string;
  rawLog?: string;
  metrics?: {
    pps?: number;
    baselinePps?: number;
    latencyMs?: number;
    thresholdMs?: number;
  };
}

export interface ImmediateMitigationStep {
  step: string;
  command?: string;
  urgency: "Immediate" | "Short-Term";
}

export interface TriagedThreatAlert {
  id: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  priorityScore: number;
  priorityRank: "P1" | "P2" | "P3" | "P4";
  category: string;
  mitreTactic: string;
  rationale: string;
  recommendedActionSummary: string;
  immediateMitigations: ImmediateMitigationStep[];
}

export interface GeminiTriageBatchResponse {
  model: string;
  triagedAt: string;
  results: TriagedThreatAlert[];
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || !apiKey.trim()) {
    const err: any = new Error(
      "GEMINI_API_KEY is not configured. Please set your Gemini API key in Settings > Secrets."
    );
    err.statusCode = 400;
    err.code = "API_KEY_MISSING";
    throw err;
  }

  return new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

export async function triageSecurityEventsWithGemini(
  events: IncomingSecurityEventInput[]
): Promise<GeminiTriageBatchResponse> {
  if (!Array.isArray(events) || events.length === 0) {
    const err: any = new Error("At least one security event is required for AI triage.");
    err.statusCode = 400;
    throw err;
  }

  const ai = getGeminiClient();
  const batch = events.slice(0, 15);
  const model = "gemini-4-hydrogen";

  const systemInstruction = `You are a Principal SOC Triage Analyst in an enterprise Security Monitoring Service (secmon).
Your job is to categorize and prioritize incoming real-time network and host security events by severity ("Critical", "High", "Medium", "Low") and provide concrete, immediate mitigation steps for each alert.

Rules:
- Preserve each event's exact "id" in the output array.
- Assign "severity" strictly as one of: "Critical", "High", "Medium", "Low".
  - Critical (P1, priorityScore 90-100): Active exploitation, ransomware/SMB lateral movement, unauthenticated DB exposure with high volume, massive DDoS/flood overwhelming service, or severe credential compromise indicators.
  - High (P2, priorityScore 70-89): Targeted brute-force attacks (SSH/RDP), SQLi/RCE probes, severe latency anomalies (>2x SLA), suspicious Tor/known-malicious exit traffic.
  - Medium (P3, priorityScore 40-69): Port scans, service enumeration, moderate rate spikes, cipher downgrade probes, minor latency breaches.
  - Low (P4, priorityScore 1-39): Benign/low-impact reconnaissance, routine scanner noise, single informational TLS/version checks.
- Assign a clear "category" (e.g., "Credential Brute Force", "DDoS / Traffic Flood", "Database Exploitation", "Lateral Movement", "Reconnaissance & Port Scan", "Network Latency / Availability", "Web Application Attack", "Policy / Hygiene Alert").
- Assign a concise "mitreTactic" (e.g., "TA0006 - Credential Access (T1110)" or "TA0040 - Impact (T1498)").
- Provide 3 concrete "immediateMitigations" per alert with practical step text, an optional ready-to-run command/firewall rule tailored to the event's sourceIp/port/service (e.g., ufw/iptables/fail2ban/nginx), and urgency ("Immediate" or "Short-Term").
- Keep "rationale" and "recommendedActionSummary" concise, technical, and directly grounded in the event details.`;

  const prompt = `Analyze, categorize, and prioritize the following ${batch.length} incoming security event(s):\n${JSON.stringify(
    batch,
    null,
    2
  )}`;

  try {
    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: {
        systemInstruction,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              id: { type: Type.STRING, description: "Exact ID of the input event." },
              severity: {
                type: Type.STRING,
                enum: ["Critical", "High", "Medium", "Low"],
              },
              priorityScore: {
                type: Type.INTEGER,
                description: "Numeric priority score from 1 (lowest) to 100 (most urgent).",
              },
              priorityRank: {
                type: Type.STRING,
                enum: ["P1", "P2", "P3", "P4"],
              },
              category: {
                type: Type.STRING,
                description: "Normalized threat category name.",
              },
              mitreTactic: {
                type: Type.STRING,
                description: "Relevant MITRE ATT&CK tactic and technique ID.",
              },
              rationale: {
                type: Type.STRING,
                description: "Concise explanation of severity and risk impact.",
              },
              recommendedActionSummary: {
                type: Type.STRING,
                description: "Single-line immediate containment action summary.",
              },
              immediateMitigations: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    step: { type: Type.STRING },
                    command: { type: Type.STRING },
                    urgency: {
                      type: Type.STRING,
                      enum: ["Immediate", "Short-Term"],
                    },
                  },
                  required: ["step", "urgency"],
                },
              },
            },
            required: [
              "id",
              "severity",
              "priorityScore",
              "priorityRank",
              "category",
              "mitreTactic",
              "rationale",
              "recommendedActionSummary",
              "immediateMitigations",
            ],
          },
        },
      },
    });

    const rawText = (response.text ?? "[]").trim();
    const parsed = JSON.parse(rawText);
    const results: TriagedThreatAlert[] = (Array.isArray(parsed) ? parsed : []).map(
      (item: any) => ({
        id: String(item.id),
        severity: ["Critical", "High", "Medium", "Low"].includes(item.severity)
          ? item.severity
          : "Medium",
        priorityScore: Math.min(100, Math.max(1, Math.round(Number(item.priorityScore) || 50))),
        priorityRank: ["P1", "P2", "P3", "P4"].includes(item.priorityRank)
          ? item.priorityRank
          : "P3",
        category: String(item.category || "Security Anomaly"),
        mitreTactic: String(item.mitreTactic || "TA0043 - Reconnaissance"),
        rationale: String(item.rationale || "Anomalous traffic behavior detected."),
        recommendedActionSummary: String(
          item.recommendedActionSummary || "Inspect source IP and enforce rate limiting."
        ),
        immediateMitigations: Array.isArray(item.immediateMitigations)
          ? item.immediateMitigations.slice(0, 5).map((m: any) => ({
              step: String(m.step || ""),
              command: m.command ? String(m.command) : undefined,
              urgency: m.urgency === "Short-Term" ? "Short-Term" : "Immediate",
            }))
          : [],
      })
    );

    return {
      model,
      triagedAt: new Date().toISOString(),
      results,
    };
  } catch (err: any) {
    const rawMsg = err?.message || "Gemini AI threat triage failed.";
    if (
      rawMsg.includes("PERMISSION_DENIED") ||
      rawMsg.includes("API_KEY_INVALID") ||
      err?.status === 400 ||
      err?.status === 403
    ) {
      const wrapped: any = new Error(
        "Gemini API authentication failed. Please check your GEMINI_API_KEY in the Settings > Secrets panel."
      );
      wrapped.statusCode = err?.status || 403;
      wrapped.code = "GEMINI_AUTH_ERROR";
      throw wrapped;
    }
    if (rawMsg.includes("RESOURCE_EXHAUSTED") || err?.status === 429) {
      const wrapped: any = new Error(
        "Gemini API rate limit reached (429). Please retry shortly or check quota in Settings > Secrets."
      );
      wrapped.statusCode = 429;
      wrapped.code = "GEMINI_RATE_LIMIT";
      throw wrapped;
    }
    throw err;
  }
}
