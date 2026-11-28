import { GoogleGenAI, ThinkingLevel } from "@google/genai";

export type ThreatFeedTopic = "all" | "zerodays" | "ransomware" | "cloud_network";
export type ThreatFeedSeverity = "Critical" | "High" | "Medium" | "Advisory";

export interface LiveThreatAdvisoryItem {
  id: string;
  headline: string;
  severity: ThreatFeedSeverity;
  category: string;
  cves: string[];
  affectedSystems: string;
  summary: string;
  publishedAt: string;
  sourceName: string;
  sourceUrl: string | null;
}

export interface GroundingSourceLink {
  title: string;
  uri: string;
  domain: string;
}

export interface LiveThreatFeedResponse {
  topic: ThreatFeedTopic;
  query: string;
  model: string;
  fetchedAt: string;
  cached: boolean;
  briefing: string;
  items: LiveThreatAdvisoryItem[];
  groundingSources: GroundingSourceLink[];
  searchQueries: string[];
}

interface CacheEntry {
  expiresAt: number;
  data: LiveThreatFeedResponse;
}

const FEED_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const feedCache = new Map<string, CacheEntry>();
const inFlightRequests = new Map<string, Promise<LiveThreatFeedResponse>>();

const TOPIC_PROMPTS: Record<ThreatFeedTopic, string> = {
  all: "latest breaking global cybersecurity headlines, actively exploited vulnerabilities, CISA KEV advisories, major ransomware attacks, and critical vendor security patches from the past 7 days",
  zerodays: "latest actively exploited zero-day vulnerabilities, critical CVEs, CISA Known Exploited Vulnerabilities (KEV) additions, and emergency vendor patches from the past 7-14 days",
  ransomware: "latest ransomware campaigns, nation-state APT advisories, major enterprise data breaches, and active malware threat actor operations from the past 7-14 days",
  cloud_network: "latest network infrastructure, firewall, VPN, router, DNS, and cloud security vulnerabilities and advisories (Cisco, Fortinet, Palo Alto, Ivanti, AWS, Azure, Kubernetes) from the past 7-14 days",
};

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || !apiKey.trim()) {
    const err: any = new Error(
      "GEMINI_API_KEY is not configured. Please check your Gemini API key in the Settings > Secrets panel."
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

function sanitizeHttpUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function extractDomain(uri: string): string {
  try {
    return new URL(uri).hostname.replace(/^www\./i, "");
  } catch {
    return "web";
  }
}

function normalizeSeverity(raw: unknown): ThreatFeedSeverity {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "critical" || s === "crit") return "Critical";
  if (s === "high") return "High";
  if (s === "medium" || s === "moderate") return "Medium";
  return "Advisory";
}

function extractCves(rawCves: unknown, fallbackText: string): string[] {
  const set = new Set<string>();
  const cveRegex = /CVE-\d{4}-\d{4,7}/gi;

  if (Array.isArray(rawCves)) {
    for (const c of rawCves) {
      const matches = String(c || "").match(cveRegex);
      if (matches) matches.forEach((m) => set.add(m.toUpperCase()));
    }
  }
  const textMatches = fallbackText.match(cveRegex);
  if (textMatches) {
    textMatches.forEach((m) => set.add(m.toUpperCase()));
  }
  return Array.from(set).slice(0, 6);
}

function extractJsonObject(rawText: string): any | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  // Strip fenced ```json ... ``` blocks if present
  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1].trim() : trimmed;

  try {
    return JSON.parse(candidate);
  } catch {
    // Try locating outermost JSON object
    const firstBrace = candidate.indexOf("{");
    const lastBrace = candidate.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      try {
        return JSON.parse(candidate.slice(firstBrace, lastBrace + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseGroundingMetadata(response: any): {
  sources: GroundingSourceLink[];
  searchQueries: string[];
} {
  const metadata = response?.candidates?.[0]?.groundingMetadata;
  const rawChunks: any[] = Array.isArray(metadata?.groundingChunks)
    ? metadata.groundingChunks
    : [];

  const seenUrls = new Set<string>();
  const sources: GroundingSourceLink[] = [];

  for (const chunk of rawChunks) {
    const uri = sanitizeHttpUrl(chunk?.web?.uri);
    if (!uri || seenUrls.has(uri)) continue;
    seenUrls.add(uri);
    const title =
      typeof chunk?.web?.title === "string" && chunk.web.title.trim()
        ? chunk.web.title.trim()
        : extractDomain(uri);
    sources.push({
      title,
      uri,
      domain: extractDomain(uri),
    });
  }

  const searchQueries: string[] = Array.isArray(metadata?.webSearchQueries)
    ? metadata.webSearchQueries
        .filter((q: unknown): q is string => typeof q === "string" && q.trim().length > 0)
        .slice(0, 6)
    : [];

  return { sources, searchQueries };
}

function findBestMatchingSource(
  sourceName: string,
  headline: string,
  groundingSources: GroundingSourceLink[],
  fallbackIdx: number
): GroundingSourceLink | null {
  if (groundingSources.length === 0) return null;
  const nameLower = sourceName.toLowerCase();
  const headlineTokens = headline
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 4);

  let best: GroundingSourceLink | null = null;
  let bestScore = 0;

  for (const src of groundingSources) {
    const hay = `${src.title} ${src.domain}`.toLowerCase();
    let score = 0;
    if (nameLower && hay.includes(nameLower)) score += 5;
    for (const tok of headlineTokens) {
      if (hay.includes(tok)) score += 1;
    }
    if (score > bestScore) {
      bestScore = score;
      best = src;
    }
  }

  if (best && bestScore > 0) return best;
  return groundingSources[fallbackIdx % groundingSources.length] || null;
}

export function isValidThreatFeedTopic(raw: unknown): raw is ThreatFeedTopic {
  return raw === "all" || raw === "zerodays" || raw === "ransomware" || raw === "cloud_network";
}

export async function fetchLiveThreatFeed(options: {
  topic?: ThreatFeedTopic;
  query?: string;
  forceRefresh?: boolean;
}): Promise<LiveThreatFeedResponse> {
  const topic: ThreatFeedTopic = isValidThreatFeedTopic(options.topic) ? options.topic : "all";
  const cleanedQuery = (options.query || "").trim().slice(0, 120);
  const cacheKey = `${topic}::${cleanedQuery.toLowerCase()}`;

  if (!options.forceRefresh) {
    const cachedEntry = feedCache.get(cacheKey);
    if (cachedEntry && cachedEntry.expiresAt > Date.now()) {
      return {
        ...cachedEntry.data,
        cached: true,
      };
    }
    const existingInFlight = inFlightRequests.get(cacheKey);
    if (existingInFlight) {
      return existingInFlight;
    }
  }

  const runPromise = (async (): Promise<LiveThreatFeedResponse> => {
    const ai = getGeminiClient();
  const model = "gemini-4-hydrogen";
  const todayIso = new Date().toISOString().slice(0, 10);

  const focusDescription = cleanedQuery
    ? `latest global cybersecurity headlines, vulnerabilities, and threat advisories specifically related to "${cleanedQuery}" (focusing on recent developments as of ${todayIso})`
    : `${TOPIC_PROMPTS[topic]} (as of ${todayIso})`;

  const systemInstruction = `You are a Principal Cyber Threat Intelligence Analyst producing a real-time Global Security Threat Feed for a SOC Dashboard.
You MUST use Google Search to retrieve real, current, verifiable cybersecurity news, CVEs, CISA KEV advisories, vendor bulletins, and threat reports.

Return ONLY a single valid JSON object (no surrounding commentary, no markdown outside the JSON) with this exact structure:
{
  "briefing": "2-sentence executive summary of the most urgent current threat landscape.",
  "items": [
    {
      "headline": "Concise, factual security headline",
      "severity": "Critical" | "High" | "Medium" | "Advisory",
      "category": "Zero-Day" | "Vulnerability" | "Ransomware" | "APT / Espionage" | "Cloud & Network" | "Data Breach" | "Supply Chain" | "Advisory",
      "cves": ["CVE-YYYY-NNNNN"],
      "affectedSystems": "Specific affected products, vendors, or platforms",
      "summary": "2 concise technical sentences describing the impact and recommended defensive action.",
      "publishedAt": "Publication date or relative timeframe e.g. 2026-11-19 or Past 48h",
      "sourceName": "Publisher or authority name (e.g. CISA, BleepingComputer, The Hacker News, NVD, Vendor Advisory)",
      "sourceUrl": "Direct https:// URL from search results if known, otherwise empty string"
    }
  ]
}

Rules:
- Provide 6 distinct, high-signal, real items grounded strictly in the Google Search results.
- Never fabricate CVEs, URLs, or incidents. If a CVE ID does not apply, return an empty array [].
- Prioritize actively exploited vulnerabilities, emergency patches, and major advisories first.`;

  const prompt = `Search the web right now for the ${focusDescription}. Compile the top 6 global security headlines and threat advisories as the requested JSON object.`;

  let lastError: any = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config: {
          systemInstruction,
          tools: [{ googleSearch: {} }],
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      });

      const rawText = (response.text ?? "").trim();
      const { sources: groundingSources, searchQueries } = parseGroundingMetadata(response);

      const parsed = extractJsonObject(rawText);
      let briefing = "";
      let items: LiveThreatAdvisoryItem[] = [];

      if (parsed && typeof parsed === "object") {
        briefing =
          typeof parsed.briefing === "string" && parsed.briefing.trim()
            ? parsed.briefing.trim()
            : "Latest verified global security headlines and threat advisories retrieved via Google Search grounding.";

        const rawItems = Array.isArray(parsed.items) ? parsed.items : [];
        items = rawItems
          .slice(0, 8)
          .map((item: any, idx: number): LiveThreatAdvisoryItem | null => {
            const headline = String(item?.headline || item?.title || "").trim();
            if (!headline) return null;

            const summary = String(item?.summary || item?.description || "").trim();
            const sourceName = String(item?.sourceName || item?.source || "Security Advisory").trim();
            let sourceUrl = sanitizeHttpUrl(item?.sourceUrl || item?.url);

            if (!sourceUrl) {
              const matched = findBestMatchingSource(sourceName, headline, groundingSources, idx);
              if (matched) sourceUrl = matched.uri;
            }

            return {
              id: `ltf-${Date.now().toString(36)}-${idx}`,
              headline,
              severity: normalizeSeverity(item?.severity),
              category: String(item?.category || "Advisory").trim().slice(0, 40),
              cves: extractCves(item?.cves, `${headline} ${summary}`),
              affectedSystems: String(item?.affectedSystems || item?.affected || "Multiple Platforms").trim(),
              summary: summary || "Refer to the grounded security advisory source for full technical details.",
              publishedAt: String(item?.publishedAt || item?.date || "Recent").trim(),
              sourceName,
              sourceUrl,
            };
          })
          .filter((x): x is LiveThreatAdvisoryItem => x !== null);
      }

      // If the model returned markdown prose instead of JSON, synthesize structured cards from grounded response text
      if (items.length === 0 && rawText) {
        briefing = rawText.slice(0, 320).replace(/\s+/g, " ").trim();
        const paragraphs = rawText
          .split(/\n{2,}/)
          .map((p) => p.replace(/^[#*\-\d.\s]+/, "").trim())
          .filter((p) => p.length > 30)
          .slice(0, 6);

        items = paragraphs.map((p, idx) => {
          const firstSentence = p.split(/(?<=[.!?])\s+/)[0] || p.slice(0, 110);
          const matched = groundingSources[idx] || groundingSources[0] || null;
          return {
            id: `ltf-fallback-${Date.now().toString(36)}-${idx}`,
            headline: firstSentence.slice(0, 140),
            severity: /critical|zero-day|actively exploited|ransomware/i.test(p)
              ? "Critical"
              : /high|vulnerability|cve-/i.test(p)
              ? "High"
              : "Advisory",
            category: "Global Advisory",
            cves: extractCves([], p),
            affectedSystems: "See Advisory",
            summary: p,
            publishedAt: "Recent",
            sourceName: matched?.title || "Google Search Grounding",
            sourceUrl: matched?.uri || null,
          };
        });
      }

      const payload: LiveThreatFeedResponse = {
        topic,
        query: cleanedQuery,
        model,
        fetchedAt: new Date().toISOString(),
        cached: false,
        briefing:
          briefing ||
          "Real-time global cybersecurity advisories and headlines grounded via Google Search.",
        items,
        groundingSources,
        searchQueries,
      };

      feedCache.set(cacheKey, {
        expiresAt: Date.now() + FEED_CACHE_TTL_MS,
        data: payload,
      });

      return payload;
    } catch (error: any) {
      lastError = error;
      const status = Number(error?.status || error?.statusCode || 0);
      // Do not retry auth or quota errors
      if (status === 400 || status === 401 || status === 403 || status === 404 || status === 429) {
        break;
      }
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 900));
      }
    }
  }

  const msg = String(lastError?.message || "Failed to fetch live threat feed from Gemini.");
  const status = Number(lastError?.status || lastError?.statusCode || 500);

  const err: any = new Error(
    status === 403 || msg.includes("PERMISSION_DENIED") || msg.includes("API_KEY_INVALID")
      ? "Gemini API authentication failed. Please check your GEMINI_API_KEY in the Settings > Secrets panel."
      : status === 429 || msg.includes("RESOURCE_EXHAUSTED")
      ? "Gemini API quota exceeded. Please wait a moment or check billing/quota in Settings > Secrets."
      : msg
  );
  err.statusCode = status >= 400 && status < 600 ? status : 500;
  throw err;
  })();

  inFlightRequests.set(cacheKey, runPromise);
  try {
    return await runPromise;
  } finally {
    if (inFlightRequests.get(cacheKey) === runPromise) {
      inFlightRequests.delete(cacheKey);
    }
  }
}
