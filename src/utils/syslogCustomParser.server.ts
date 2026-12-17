import type {
  NormalizedDeviceTelemetry,
  NormalizedSecurityAction,
  SyslogDeviceType,
} from "./syslogCorrelationEngine.server.ts";

export type CustomParserSyntax = "grok" | "regex";

export interface CustomParserFieldMappings {
  srcIp?: string;
  dstIp?: string;
  srcPort?: string;
  dstPort?: string;
  netProto?: string;
  action?: string;
  hostname?: string;
  appName?: string;
}

export interface SyslogCustomParser {
  id: string;
  name: string;
  description: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  syntax: CustomParserSyntax;
  pattern: string;
  matchFilter: string;
  defaultAction: NormalizedSecurityAction;
  fieldMappings: CustomParserFieldMappings;
  sampleLog: string;
  priority: number;
  enabled: boolean;
  matchCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
}

export interface CustomParserDraftInput {
  name: string;
  description?: string;
  vendor: string;
  deviceType?: SyslogDeviceType;
  syntax?: CustomParserSyntax;
  pattern: string;
  matchFilter?: string;
  defaultAction?: NormalizedSecurityAction;
  fieldMappings?: CustomParserFieldMappings;
  sampleLog?: string;
  priority?: number;
  enabled?: boolean;
}

export interface CustomParserMatchResult {
  parserId: string;
  parserName: string;
  syntax: CustomParserSyntax;
  telemetry: NormalizedDeviceTelemetry;
  parsedFields: Record<string, string>;
  hostnameOverride: string | null;
  appNameOverride: string | null;
}

export interface CustomParserTestResult {
  valid: boolean;
  matched: boolean;
  error?: string;
  compiledRegex?: string;
  durationMs: number;
  extractedFields: Record<string, string>;
  normalizedTelemetry: NormalizedDeviceTelemetry | null;
  hostnameOverride: string | null;
  appNameOverride: string | null;
  preFilterPassed: boolean;
}

export interface GrokTokenDefinition {
  name: string;
  regex: string;
  description: string;
  exampleUsage: string;
}

export const GROK_PATTERNS: GrokTokenDefinition[] = [
  {
    name: "IPV4",
    regex: "(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)",
    description: "IPv4 address",
    exampleUsage: "%{IPV4:src_ip}",
  },
  {
    name: "IPV6",
    regex: "[0-9a-fA-F:]{2,39}",
    description: "IPv6 address",
    exampleUsage: "%{IPV6:src_ip}",
  },
  {
    name: "IP",
    regex: "(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)|[0-9a-fA-F:]{2,39}",
    description: "IPv4 or IPv6 address",
    exampleUsage: "%{IP:src_ip}",
  },
  {
    name: "PORT",
    regex: "\\d{1,5}",
    description: "TCP/UDP port number (1-65535)",
    exampleUsage: "%{PORT:dst_port}",
  },
  {
    name: "MAC",
    regex: "(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}",
    description: "Ethernet MAC address",
    exampleUsage: "%{MAC:src_mac}",
  },
  {
    name: "PROTO",
    regex: "(?:TCP|UDP|ICMP|ICMPV6|ESP|GRE|AH|SCTP|tcp|udp|icmp|6|17|1)",
    description: "Network protocol name or IANA number",
    exampleUsage: "%{PROTO:proto}",
  },
  {
    name: "FW_ACTION",
    regex: "(?:allow|allowed|accept|accepted|permit|permitted|pass|passed|deny|denied|drop|dropped|block|blocked|reject|rejected|reset|alert|detected|quarantine)",
    description: "Firewall or router policy verdict",
    exampleUsage: "%{FW_ACTION:action}",
  },
  {
    name: "IFACE",
    regex: "[a-zA-Z0-9._:/-]{1,32}",
    description: "Network interface or zone name (e.g., ge-0/0/0.0, eth1/1)",
    exampleUsage: "%{IFACE:in_iface}",
  },
  {
    name: "HOSTNAME",
    regex: "[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}",
    description: "Appliance or host name",
    exampleUsage: "%{HOSTNAME:hostname}",
  },
  {
    name: "USER",
    regex: "[a-zA-Z0-9._@\\\\-]{1,64}",
    description: "Username or account identifier",
    exampleUsage: "%{USER:user}",
  },
  {
    name: "PROG",
    regex: "[a-zA-Z0-9._/%-]{1,48}",
    description: "Daemon, facility, or program tag",
    exampleUsage: "%{PROG:app_name}",
  },
  {
    name: "INT",
    regex: "-?\\d{1,12}",
    description: "Integer number",
    exampleUsage: "%{INT:bytes}",
  },
  {
    name: "NUMBER",
    regex: "-?\\d+(?:\\.\\d+)?",
    description: "Decimal or integer number",
    exampleUsage: "%{NUMBER:latency_ms}",
  },
  {
    name: "WORD",
    regex: "\\w{1,64}",
    description: "Single alphanumeric token",
    exampleUsage: "%{WORD:rule_name}",
  },
  {
    name: "NOTSPACE",
    regex: "\\S{1,128}",
    description: "Non-whitespace token",
    exampleUsage: "%{NOTSPACE:policy_id}",
  },
  {
    name: "QUOTEDSTRING",
    regex: "\"[^\"]{0,256}\"",
    description: "Double-quoted string value",
    exampleUsage: "%{QUOTEDSTRING:reason}",
  },
  {
    name: "SYSLOGTIMESTAMP",
    regex: "[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}",
    description: "RFC 3164 BSD syslog timestamp",
    exampleUsage: "%{SYSLOGTIMESTAMP:log_ts}",
  },
  {
    name: "TIMESTAMP_ISO8601",
    regex: "\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?",
    description: "ISO-8601 timestamp",
    exampleUsage: "%{TIMESTAMP_ISO8601:log_ts}",
  },
  {
    name: "UUID",
    regex: "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    description: "UUID / correlation identifier",
    exampleUsage: "%{UUID:session_id}",
  },
  {
    name: "URI",
    regex: "/[^\\s\"']{0,256}",
    description: "URL path segment",
    exampleUsage: "%{URI:uri_path}",
  },
  {
    name: "DATA",
    regex: ".{0,256}?",
    description: "Lazy short text match (bounded)",
    exampleUsage: "%{DATA:rule_desc}",
  },
  {
    name: "GREEDYDATA",
    regex: ".{0,512}",
    description: "Remainder of line (bounded)",
    exampleUsage: "%{GREEDYDATA:detail}",
  },
];

const GROK_MAP = new Map<string, string>(GROK_PATTERNS.map((g) => [g.name, g.regex]));

export const VALID_DEVICE_TYPES: SyslogDeviceType[] = [
  "firewall",
  "router",
  "switch",
  "ids_waf",
  "server",
  "container",
  "unknown",
];

export const VALID_ACTIONS: NormalizedSecurityAction[] = [
  "allow",
  "deny",
  "drop",
  "block",
  "alert",
  "auth_fail",
  "auth_ok",
  "privesc",
  "config_change",
  "other",
];

const FORBIDDEN_CAPTURE_NAMES = new Set(["__proto__", "constructor", "prototype", "toString", "valueOf"]);
const MAX_RAW_PATTERN_LEN = 600;
const MAX_COMPILED_REGEX_LEN = 1800;
const MAX_GROK_TOKENS = 24;
const MAX_EVAL_INPUT_LEN = 2048;

export const DEFAULT_CUSTOM_PARSERS: Array<Omit<SyslogCustomParser, "matchCount" | "lastMatchedAt" | "createdAt">> = [
  {
    id: "parser-juniper-srx-flow",
    name: "Juniper SRX RT_FLOW Session Deny/Close",
    description: "Parses Juniper Networks SRX firewall RT_FLOW_SESSION_DENY and RT_FLOW_SESSION_CREATE telemetry using Grok macros.",
    vendor: "Juniper SRX",
    deviceType: "firewall",
    syntax: "grok",
    pattern: "RT_FLOW_SESSION_%{WORD:event_type}: session %{FW_ACTION:action} %{IPV4:src_ip}/%{PORT:src_port}->%{IPV4:dst_ip}/%{PORT:dst_port}\\s+%{NOTSPACE:service}\\s+%{INT:proto}\\(\\d+\\)\\s+%{NOTSPACE:policy}\\s+%{IFACE:src_zone}\\s+%{IFACE:dst_zone}",
    matchFilter: "RT_FLOW_SESSION_",
    defaultAction: "deny",
    fieldMappings: {
      srcIp: "src_ip",
      dstIp: "dst_ip",
      srcPort: "src_port",
      dstPort: "dst_port",
      netProto: "proto",
      action: "action",
    },
    sampleLog: "<14>Dec 17 11:15:02 jnpr-srx-edge01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 203.0.113.88/54210->10.40.2.15/445 junos-smb 6(0) deny-untrust untrust trust",
    priority: 10,
    enabled: true,
  },
  {
    id: "parser-checkpoint-fw",
    name: "Check Point Quantum Firewall Key-Value",
    description: "Extracts 5-tuple, policy action, and rule metadata from Check Point Gaia / SmartLog syslog streams.",
    vendor: "Check Point Firewall",
    deviceType: "firewall",
    syntax: "grok",
    pattern: "action=\"?%{FW_ACTION:action}\"?.*?src=\"?%{IPV4:src_ip}\"?.*?dst=\"?%{IPV4:dst_ip}\"?.*?proto=\"?%{PROTO:proto}\"?.*?s_port=\"?%{PORT:src_port}\"?.*?service=\"?%{PORT:dst_port}\"?",
    matchFilter: "Check Point",
    defaultAction: "drop",
    fieldMappings: {
      srcIp: "src_ip",
      dstIp: "dst_ip",
      srcPort: "src_port",
      dstPort: "dst_port",
      netProto: "proto",
      action: "action",
    },
    sampleLog: "<134>1 2026-12-17T11:16:10Z cp-gw-01 Check Point - - - [action=\"drop\" ifdir=\"inbound\" src=\"198.51.100.64\" dst=\"10.10.5.20\" proto=\"6\" s_port=\"49211\" service=\"3389\" rule_name=\"Block_RDP_External\"]",
    priority: 20,
    enabled: true,
  },
  {
    id: "parser-sonicwall-ngfw",
    name: "SonicWall NGFW Syslog Parser",
    description: "Normalizes SonicWall NSA/TZ firewall logs containing snwlid, src/dst IP:port:interface tuples, and action verdicts.",
    vendor: "SonicWall NGFW",
    deviceType: "firewall",
    syntax: "grok",
    pattern: "snwlid=%{NOTSPACE:fw_id}.*?msg=\"%{DATA:rule_msg}\".*?src=%{IPV4:src_ip}:%{PORT:src_port}:%{IFACE:src_iface}.*?dst=%{IPV4:dst_ip}:%{PORT:dst_port}:%{IFACE:dst_iface}.*?proto=%{PROTO:proto}",
    matchFilter: "snwlid=",
    defaultAction: "drop",
    fieldMappings: {
      srcIp: "src_ip",
      dstIp: "dst_ip",
      srcPort: "src_port",
      dstPort: "dst_port",
      netProto: "proto",
    },
    sampleLog: "<129>id=firewall snwlid=C0EAE4A12B3C time=\"2026-12-17 11:18:04\" fw=10.0.0.1 pri=1 c=1024 m=537 msg=\"Connection Closed / Packet Dropped\" src=192.0.2.77:51842:X1 dst=10.50.1.9:22:X0 proto=tcp/ssh",
    priority: 30,
    enabled: true,
  },
  {
    id: "parser-vyos-edgerouter-regex",
    name: "VyOS / Ubiquiti EdgeRouter Firewall Rule (Regex)",
    description: "Custom named-group regex parser for VyOS and Ubiquiti EdgeRouter netfilter logs ([WAN_IN-10-D] IN=... SRC=... DST=...).",
    vendor: "VyOS / EdgeRouter",
    deviceType: "router",
    syntax: "regex",
    pattern: "\\[(?<rule_set>[A-Z0-9_-]+)-(?<rule_action>[ADR])\\]\\s+IN=(?<in_iface>\\S+)\\s+OUT=(?<out_iface>\\S*).*?SRC=(?<src_ip>(?:\\d{1,3}\\.){3}\\d{1,3})\\s+DST=(?<dst_ip>(?:\\d{1,3}\\.){3}\\d{1,3}).*?PROTO=(?<proto>TCP|UDP|ICMP)(?:.*?SPT=(?<src_port>\\d{1,5})\\s+DPT=(?<dst_port>\\d{1,5}))?",
    matchFilter: "IN=",
    defaultAction: "drop",
    fieldMappings: {
      srcIp: "src_ip",
      dstIp: "dst_ip",
      srcPort: "src_port",
      dstPort: "dst_port",
      netProto: "proto",
      action: "rule_action",
    },
    sampleLog: "<4>Dec 17 11:19:44 edge-vyos-01 kernel: [WAN_IN-20-D] IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55 SRC=203.0.113.199 DST=10.20.8.14 LEN=60 TOS=0x00 TTL=54 PROTO=TCP SPT=44102 DPT=22 WINDOW=64240 SYN",
    priority: 40,
    enabled: true,
  },
];

export interface CustomParserTemplate {
  id: string;
  label: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  syntax: CustomParserSyntax;
  name: string;
  description: string;
  matchFilter: string;
  defaultAction: NormalizedSecurityAction;
  pattern: string;
  fieldMappings: CustomParserFieldMappings;
  sampleLog: string;
}

export const CUSTOM_PARSER_TEMPLATES: CustomParserTemplate[] = [
  {
    id: "tpl-juniper-srx",
    label: "Juniper SRX (Grok)",
    vendor: "Juniper SRX",
    deviceType: "firewall",
    syntax: "grok",
    name: "Juniper SRX RT_FLOW Policy Parser",
    description: "Extracts session action, 5-tuple, policy name, and security zones from Juniper SRX RT_FLOW syslogs.",
    matchFilter: "RT_FLOW_SESSION_",
    defaultAction: "deny",
    pattern: "RT_FLOW_SESSION_%{WORD:event_type}: session %{FW_ACTION:action} %{IPV4:src_ip}/%{PORT:src_port}->%{IPV4:dst_ip}/%{PORT:dst_port}\\s+%{NOTSPACE:service}\\s+%{INT:proto}\\(\\d+\\)\\s+%{NOTSPACE:policy}\\s+%{IFACE:src_zone}\\s+%{IFACE:dst_zone}",
    fieldMappings: { srcIp: "src_ip", dstIp: "dst_ip", srcPort: "src_port", dstPort: "dst_port", netProto: "proto", action: "action" },
    sampleLog: "<14>Dec 17 11:15:02 jnpr-srx-edge01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 203.0.113.88/54210->10.40.2.15/445 junos-smb 6(0) deny-untrust untrust trust",
  },
  {
    id: "tpl-watchguard",
    label: "WatchGuard Firebox (Grok)",
    vendor: "WatchGuard Firebox",
    deviceType: "firewall",
    syntax: "grok",
    name: "WatchGuard Firebox Traffic Deny/Allow",
    description: "Parses WatchGuard Fireware firewall packet filter events with interface, protocol, and 5-tuple.",
    matchFilter: "firewall: msg_id=",
    defaultAction: "deny",
    pattern: "firewall: msg_id=\"%{NOTSPACE:msg_id}\"\\s+%{FW_ACTION:action}\\s+%{IFACE:src_iface}\\s+%{IFACE:dst_iface}\\s+%{PROTO:proto}\\s+%{IPV4:src_ip}\\s+%{IPV4:dst_ip}\\s+%{PORT:src_port}\\s+%{PORT:dst_port}",
    fieldMappings: { srcIp: "src_ip", dstIp: "dst_ip", srcPort: "src_port", dstPort: "dst_port", netProto: "proto", action: "action" },
    sampleLog: "<132>Dec 17 11:21:11 wg-firebox-hq firewall: msg_id=\"3000-0148\" Deny 0-External 1-Trusted tcp 198.51.100.145 10.1.2.40 58210 3389 offset 8 S 14210234 win 64240",
  },
  {
    id: "tpl-huawei-usg",
    label: "Huawei USG / VRP (Grok)",
    vendor: "Huawei USG Firewall",
    deviceType: "firewall",
    syntax: "grok",
    name: "Huawei USG / VRP Security Policy Parser",
    description: "Parses Huawei USG firewall %%01POLICY / %%01SEC log lines with SourceIP, DestinationIP, ports, and Action.",
    matchFilter: "%%01",
    defaultAction: "deny",
    pattern: "Protocol=%{PROTO:proto},\\s*SourceIP=%{IPV4:src_ip},\\s*SourcePort=%{PORT:src_port},\\s*DestinationIP=%{IPV4:dst_ip},\\s*DestinationPort=%{PORT:dst_port},.*?Action=%{FW_ACTION:action}",
    fieldMappings: { srcIp: "src_ip", dstIp: "dst_ip", srcPort: "src_port", dstPort: "dst_port", netProto: "proto", action: "action" },
    sampleLog: "<188>Dec 17 11:22:09 hw-usg6500-01 %%01POLICY/4/POLICYDENY(l): Protocol=TCP, SourceIP=203.0.113.52, SourcePort=47921, DestinationIP=10.80.1.12, DestinationPort=445, Policy=Deny_SMB, Action=deny",
  },
  {
    id: "tpl-sophos-xg",
    label: "Sophos XG / SFOS (Regex)",
    vendor: "Sophos XG Firewall",
    deviceType: "firewall",
    syntax: "regex",
    name: "Sophos XG / SFOS Firewall Log Parser",
    description: "Extracts Sophos Firewall key=value status, 5-tuple, and firewall rule ID using named capture groups.",
    matchFilter: "device_name=\"SFW\"",
    defaultAction: "deny",
    pattern: "status=\"(?<action>[A-Za-z]+)\".*?fw_rule_id=\"(?<rule_id>\\d+)\".*?protocol=\"(?<proto>[A-Z]+)\".*?src_ip=(?<src_ip>(?:\\d{1,3}\\.){3}\\d{1,3}).*?src_port=(?<src_port>\\d{1,5}).*?dst_ip=(?<dst_ip>(?:\\d{1,3}\\.){3}\\d{1,3}).*?dst_port=(?<dst_port>\\d{1,5})",
    fieldMappings: { srcIp: "src_ip", dstIp: "dst_ip", srcPort: "src_port", dstPort: "dst_port", netProto: "proto", action: "action" },
    sampleLog: "<30>device_name=\"SFW\" timestamp=\"2026-12-17T11:23:05+0000\" log_type=\"Firewall\" status=\"Denied\" fw_rule_id=\"14\" protocol=\"TCP\" src_ip=198.51.100.91 src_port=51904 dst_ip=10.2.4.18 dst_port=22",
  },
  {
    id: "tpl-arista-eos",
    label: "Arista EOS Switch/Router (Grok)",
    vendor: "Arista EOS",
    deviceType: "switch",
    syntax: "grok",
    name: "Arista EOS Config & AAA Parser",
    description: "Parses Arista EOS %SYS-5-CONFIG_I and AAA authentication messages for router/switch change auditing.",
    matchFilter: "%SYS-5-CONFIG",
    defaultAction: "config_change",
    pattern: "%SYS-5-CONFIG_I:\\s+Configured from\\s+%{WORD:source_method}\\s+by\\s+%{USER:user}\\s+on\\s+%{NOTSPACE:tty}\\s+\\(%{IPV4:src_ip}\\)",
    fieldMappings: { srcIp: "src_ip" },
    sampleLog: "<189>Dec 17 11:24:00 arista-leaf-04 ConfigAgent: %SYS-5-CONFIG_I: Configured from vty by netops on vty1 (10.99.4.22)",
  },
  {
    id: "tpl-f5-asm",
    label: "F5 BIG-IP ASM / WAF (Regex)",
    vendor: "F5 BIG-IP ASM",
    deviceType: "ids_waf",
    syntax: "regex",
    name: "F5 BIG-IP ASM WAF Violation Parser",
    description: "Captures blocked WAF attacks, client IP, virtual server IP/port, and attack signature from F5 BIG-IP ASM logs.",
    matchFilter: "ASM:",
    defaultAction: "block",
    pattern: "ASM:.*?request_status=\"(?<action>[A-Za-z]+)\".*?ip_client=\"(?<src_ip>(?:\\d{1,3}\\.){3}\\d{1,3})\".*?dest_ip=\"(?<dst_ip>(?:\\d{1,3}\\.){3}\\d{1,3})\".*?dest_port=\"(?<dst_port>\\d{1,5})\".*?violations=\"(?<violations>[^\"]{1,160})\"",
    fieldMappings: { srcIp: "src_ip", dstIp: "dst_ip", dstPort: "dst_port", action: "action" },
    sampleLog: "<132>Dec 17 11:25:12 f5-waf-01 ASM: unit_hostname=\"f5-waf-01\" request_status=\"blocked\" ip_client=\"203.0.113.204\" dest_ip=\"10.12.0.50\" dest_port=\"443\" violations=\"Attack signature detected: SQL Injection\"",
  },
];

function parsePortSafe(raw: string | undefined): number | null {
  if (!raw) return null;
  const n = Number(raw);
  if (Number.isInteger(n) && n >= 1 && n <= 65535) return n;
  return null;
}

function normalizeProtoSafe(raw: string | undefined): string | null {
  if (!raw) return null;
  const v = raw.trim().toUpperCase();
  if (v === "6") return "TCP";
  if (v === "17") return "UDP";
  if (v === "1") return "ICMP";
  if (["TCP", "UDP", "ICMP", "ESP", "GRE", "ICMPV6", "SCTP", "AH"].includes(v)) return v;
  return v.slice(0, 12);
}

function normalizeActionValue(
  raw: string | undefined,
  fallback: NormalizedSecurityAction
): NormalizedSecurityAction {
  if (!raw) return fallback;
  const v = raw.trim().toLowerCase();
  if (v === "d" || v === "deny" || v === "denied" || v === "reject" || v === "rejected" || v === "reset") {
    return "deny";
  }
  if (v === "drop" || v === "dropped") return "drop";
  if (v === "r" || v === "block" || v === "blocked" || v === "quarantine") return "block";
  if (
    v === "a" ||
    v === "allow" ||
    v === "allowed" ||
    v === "accept" ||
    v === "accepted" ||
    v === "permit" ||
    v === "permitted" ||
    v === "pass" ||
    v === "passed"
  ) {
    return "allow";
  }
  if (v === "alert" || v === "detected" || v === "warn" || v === "warning") return "alert";
  if (v === "auth_fail" || v === "login_failed" || v === "failed") return "auth_fail";
  if (v === "auth_ok" || v === "login_ok" || v === "succeeded") return "auth_ok";
  if (v === "privesc") return "privesc";
  if (v === "config_change" || v === "config") return "config_change";
  return fallback;
}

function checkRegexSafety(source: string): { safe: boolean; error?: string } {
  if (!source.trim()) {
    return { safe: false, error: "Pattern cannot be empty." };
  }
  if (source.length > MAX_COMPILED_REGEX_LEN) {
    return {
      safe: false,
      error: `Compiled pattern exceeds ${MAX_COMPILED_REGEX_LEN} characters (${source.length}). Simplify the pattern.`,
    };
  }
  if (/\\[1-9]|\\k</.test(source)) {
    return { safe: false, error: "Regex backreferences (\\1, \\k<...>) are disallowed for ReDoS safety." };
  }
  if (/\([^()]*[+*][^()]*\)\s*[+*?{]/.test(source)) {
    return { safe: false, error: "Unsafe nested quantifier detected. Simplify repeated sub-expressions." };
  }
  if (/\([^()]*\|[^()]*\)\s*[+*]{1,2}/.test(source) && /\(\?:[^()]*[+*][^()]*\)[+*]/.test(source)) {
    return { safe: false, error: "Unsafe quantified alternation detected." };
  }
  if (/\(\?<[=!][^)]*[+*][^)]*\)/.test(source)) {
    return { safe: false, error: "Variable-length lookbehinds are disallowed for ReDoS safety." };
  }
  if (/\.\*\s*\.\*|\.\+\s*\.\+/.test(source)) {
    return { safe: false, error: "Adjacent wildcards (.*.*) can cause backtracking; use a single bounded match." };
  }

  const groupNameRegex = /\(\?<([a-zA-Z0-9_]+)>/g;
  const seen = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = groupNameRegex.exec(source)) !== null) {
    const gName = m[1];
    if (!/^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/.test(gName)) {
      return { safe: false, error: `Invalid capture group name "${gName}". Use letters, digits, and underscores.` };
    }
    if (FORBIDDEN_CAPTURE_NAMES.has(gName)) {
      return { safe: false, error: `Capture group name "${gName}" is reserved.` };
    }
    if (seen.has(gName)) {
      return { safe: false, error: `Duplicate capture group name "${gName}". Each extracted field name must be unique.` };
    }
    seen.add(gName);
  }

  return { safe: true };
}

export function compileParserPattern(
  pattern: string,
  syntax: CustomParserSyntax
): { valid: boolean; regex?: RegExp; compiledSource?: string; error?: string } {
  const trimmed = (pattern || "").trim();
  if (!trimmed) {
    return { valid: false, error: "Pattern expression is required." };
  }
  if (trimmed.length > MAX_RAW_PATTERN_LEN) {
    return { valid: false, error: `Pattern must be at most ${MAX_RAW_PATTERN_LEN} characters.` };
  }

  let compiledSource = trimmed;

  if (syntax === "grok") {
    let tokenCount = 0;
    const seenFields = new Set<string>();
    const tokenRegex = /%\{([A-Z0-9_]+)(?::([a-zA-Z_][a-zA-Z0-9_]{0,31}))?\}/g;
    let expandError: string | null = null;

    compiledSource = trimmed.replace(tokenRegex, (_full, tokenName: string, fieldName?: string) => {
      tokenCount += 1;
      if (tokenCount > MAX_GROK_TOKENS) {
        expandError = `Grok pattern cannot contain more than ${MAX_GROK_TOKENS} %{...} macros.`;
        return "";
      }
      const macro = GROK_MAP.get(tokenName);
      if (!macro) {
        expandError = `Unknown Grok token "%{${tokenName}}". Check the Grok Reference Palette for supported tokens.`;
        return "";
      }
      if (fieldName) {
        if (FORBIDDEN_CAPTURE_NAMES.has(fieldName)) {
          expandError = `Field name "${fieldName}" is reserved.`;
          return "";
        }
        if (seenFields.has(fieldName)) {
          expandError = `Duplicate Grok field name "${fieldName}". Use unique field names per parser.`;
          return "";
        }
        seenFields.add(fieldName);
        return `(?<${fieldName}>${macro})`;
      }
      return `(?:${macro})`;
    });

    if (expandError) {
      return { valid: false, error: expandError };
    }

    if (/%\{[^}]*$/.test(compiledSource) || /%\{[^}]*\}/.test(compiledSource)) {
      return {
        valid: false,
        error: "Malformed Grok macro syntax. Use %{TOKEN:field_name} or %{TOKEN} with uppercase token names.",
      };
    }
  }

  const safety = checkRegexSafety(compiledSource);
  if (!safety.safe) {
    return { valid: false, error: safety.error };
  }

  try {
    const regex = new RegExp(compiledSource, "i");
    return { valid: true, regex, compiledSource };
  } catch (err: any) {
    return {
      valid: false,
      error: `Invalid regular expression: ${err?.message || "syntax error"}`,
    };
  }
}

export function sanitizeFieldMappings(raw: unknown): CustomParserFieldMappings {
  const out: CustomParserFieldMappings = {};
  if (!raw || typeof raw !== "object") return out;
  const obj = raw as Record<string, unknown>;
  const allowedKeys: Array<keyof CustomParserFieldMappings> = [
    "srcIp",
    "dstIp",
    "srcPort",
    "dstPort",
    "netProto",
    "action",
    "hostname",
    "appName",
  ];
  for (const key of allowedKeys) {
    const val = obj[key];
    if (typeof val === "string") {
      const cleaned = val.trim();
      if (cleaned && /^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/.test(cleaned) && !FORBIDDEN_CAPTURE_NAMES.has(cleaned)) {
        out[key] = cleaned;
      }
    }
  }
  return out;
}

function pickField(
  fields: Record<string, string>,
  explicitKey: string | undefined,
  aliases: string[]
): string | undefined {
  if (explicitKey && fields[explicitKey] !== undefined && fields[explicitKey] !== "") {
    return fields[explicitKey];
  }
  for (const alias of aliases) {
    if (fields[alias] !== undefined && fields[alias] !== "") {
      return fields[alias];
    }
  }
  return undefined;
}

function isIpv4(val: string | undefined): string | null {
  if (!val) return null;
  const trimmed = val.trim();
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

export interface CompiledCustomParser {
  parser: SyslogCustomParser;
  regex: RegExp;
  compiledSource: string;
}

export function compileCustomParserList(parsers: SyslogCustomParser[]): CompiledCustomParser[] {
  const compiled: CompiledCustomParser[] = [];
  const ordered = [...parsers]
    .filter((p) => p.enabled)
    .sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));

  for (const parser of ordered) {
    const res = compileParserPattern(parser.pattern, parser.syntax);
    if (res.valid && res.regex && res.compiledSource) {
      compiled.push({ parser, regex: res.regex, compiledSource: res.compiledSource });
    }
  }
  return compiled;
}

function buildMatchResultFromExec(
  parser: Pick<
    SyslogCustomParser,
    "id" | "name" | "syntax" | "vendor" | "deviceType" | "defaultAction" | "fieldMappings"
  >,
  match: RegExpExecArray
): CustomParserMatchResult {
  const rawGroups = match.groups || {};
  const parsedFields: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawGroups)) {
    if (v !== undefined && v !== null && !FORBIDDEN_CAPTURE_NAMES.has(k)) {
      const cleaned = String(v).replace(/^"|"$/g, "").trim().slice(0, 256);
      if (cleaned !== "") {
        parsedFields[k] = cleaned;
      }
    }
  }

  const m = parser.fieldMappings || {};
  const rawSrcIp = pickField(parsedFields, m.srcIp, ["src_ip", "srcip", "src", "source_ip", "client_ip", "ip_client"]);
  const rawDstIp = pickField(parsedFields, m.dstIp, ["dst_ip", "dstip", "dst", "dest_ip", "destination_ip"]);
  const rawSrcPort = pickField(parsedFields, m.srcPort, ["src_port", "srcport", "spt", "sport", "s_port", "source_port"]);
  const rawDstPort = pickField(parsedFields, m.dstPort, ["dst_port", "dstport", "dpt", "dport", "dest_port", "destination_port", "service"]);
  const rawProto = pickField(parsedFields, m.netProto, ["proto", "protocol", "net_proto", "ip_proto"]);
  const rawAction = pickField(parsedFields, m.action, ["action", "act", "verdict", "status", "rule_action", "request_status"]);
  const rawHost = pickField(parsedFields, m.hostname, ["hostname", "host", "devname", "device_name"]);
  const rawApp = pickField(parsedFields, m.appName, ["app_name", "app", "program", "prog"]);

  const telemetry: NormalizedDeviceTelemetry = {
    deviceType: parser.deviceType,
    vendor: parser.vendor,
    action: normalizeActionValue(rawAction, parser.defaultAction),
    srcIp: isIpv4(rawSrcIp),
    dstIp: isIpv4(rawDstIp),
    srcPort: parsePortSafe(rawSrcPort),
    dstPort: parsePortSafe(rawDstPort),
    netProto: normalizeProtoSafe(rawProto),
  };

  return {
    parserId: parser.id,
    parserName: parser.name,
    syntax: parser.syntax,
    telemetry,
    parsedFields,
    hostnameOverride: rawHost ? rawHost.slice(0, 128) : null,
    appNameOverride: rawApp ? rawApp.slice(0, 96) : null,
  };
}

export function evaluateCustomParsers(
  compiledParsers: CompiledCustomParser[],
  message: string,
  rawMessage: string
): CustomParserMatchResult | null {
  if (compiledParsers.length === 0) return null;
  const boundedMsg = message.length > MAX_EVAL_INPUT_LEN ? message.slice(0, MAX_EVAL_INPUT_LEN) : message;
  const boundedRaw = rawMessage.length > MAX_EVAL_INPUT_LEN ? rawMessage.slice(0, MAX_EVAL_INPUT_LEN) : rawMessage;
  const lowerRaw = boundedRaw.toLowerCase();

  for (const entry of compiledParsers) {
    const filter = entry.parser.matchFilter.trim().toLowerCase();
    if (filter && !lowerRaw.includes(filter)) {
      continue;
    }

    const match = entry.regex.exec(boundedMsg) || (boundedRaw !== boundedMsg ? entry.regex.exec(boundedRaw) : null);
    if (match) {
      return buildMatchResultFromExec(entry.parser, match);
    }
  }
  return null;
}

export function testCustomParserPattern(params: {
  syntax: CustomParserSyntax;
  pattern: string;
  matchFilter?: string;
  vendor?: string;
  deviceType?: SyslogDeviceType;
  defaultAction?: NormalizedSecurityAction;
  fieldMappings?: CustomParserFieldMappings;
  sampleLog: string;
}): CustomParserTestResult {
  const start = performance.now();
  const sample = (params.sampleLog || "").trim();
  if (!sample) {
    return {
      valid: false,
      matched: false,
      error: "Provide a sample syslog line to test against.",
      durationMs: 0,
      extractedFields: {},
      normalizedTelemetry: null,
      hostnameOverride: null,
      appNameOverride: null,
      preFilterPassed: false,
    };
  }

  const compiled = compileParserPattern(params.pattern, params.syntax);
  if (!compiled.valid || !compiled.regex || !compiled.compiledSource) {
    return {
      valid: false,
      matched: false,
      error: compiled.error || "Invalid pattern.",
      durationMs: Number((performance.now() - start).toFixed(2)),
      extractedFields: {},
      normalizedTelemetry: null,
      hostnameOverride: null,
      appNameOverride: null,
      preFilterPassed: false,
    };
  }

  const boundedSample = sample.length > MAX_EVAL_INPUT_LEN ? sample.slice(0, MAX_EVAL_INPUT_LEN) : sample;
  const filter = (params.matchFilter || "").trim().toLowerCase();
  const preFilterPassed = !filter || boundedSample.toLowerCase().includes(filter);

  if (!preFilterPassed) {
    return {
      valid: true,
      matched: false,
      compiledRegex: compiled.compiledSource,
      durationMs: Number((performance.now() - start).toFixed(2)),
      extractedFields: {},
      normalizedTelemetry: null,
      hostnameOverride: null,
      appNameOverride: null,
      preFilterPassed: false,
      error: `Pre-filter keyword "${params.matchFilter?.trim()}" was not found in the sample log.`,
    };
  }

  const match = compiled.regex.exec(boundedSample);
  const durationMs = Number((performance.now() - start).toFixed(2));

  if (!match) {
    return {
      valid: true,
      matched: false,
      compiledRegex: compiled.compiledSource,
      durationMs,
      extractedFields: {},
      normalizedTelemetry: null,
      hostnameOverride: null,
      appNameOverride: null,
      preFilterPassed: true,
    };
  }

  const deviceType = VALID_DEVICE_TYPES.includes(params.deviceType as SyslogDeviceType)
    ? (params.deviceType as SyslogDeviceType)
    : "firewall";
  const defaultAction = VALID_ACTIONS.includes(params.defaultAction as NormalizedSecurityAction)
    ? (params.defaultAction as NormalizedSecurityAction)
    : "deny";

  const result = buildMatchResultFromExec(
    {
      id: "sandbox-test",
      name: "Sandbox Test",
      syntax: params.syntax,
      vendor: (params.vendor || "Custom Appliance").trim().slice(0, 80),
      deviceType,
      defaultAction,
      fieldMappings: sanitizeFieldMappings(params.fieldMappings),
    },
    match
  );

  return {
    valid: true,
    matched: true,
    compiledRegex: compiled.compiledSource,
    durationMs,
    extractedFields: result.parsedFields,
    normalizedTelemetry: result.telemetry,
    hostnameOverride: result.hostnameOverride,
    appNameOverride: result.appNameOverride,
    preFilterPassed: true,
  };
}
