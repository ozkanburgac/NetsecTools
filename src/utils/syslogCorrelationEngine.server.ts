export type SyslogDeviceType =
  | "firewall"
  | "router"
  | "switch"
  | "ids_waf"
  | "server"
  | "container"
  | "unknown";

export type NormalizedSecurityAction =
  | "allow"
  | "deny"
  | "drop"
  | "block"
  | "alert"
  | "auth_fail"
  | "auth_ok"
  | "privesc"
  | "config_change"
  | "other";

export interface NormalizedDeviceTelemetry {
  deviceType: SyslogDeviceType;
  vendor: string;
  action: NormalizedSecurityAction;
  srcIp: string | null;
  dstIp: string | null;
  srcPort: number | null;
  dstPort: number | null;
  netProto: string | null;
}

export interface CorrelationPlaybookDef {
  id: string;
  name: string;
  description: string;
  mitreTactic: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  windowSeconds: number;
  cooldownSeconds: number;
  requiredStages: string[];
}

export interface CorrelationTimelineEntry {
  eventId: number;
  receivedAt: string;
  hostname: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  appName: string;
  action: NormalizedSecurityAction;
  srcIp: string | null;
  dstIp: string | null;
  dstPort: number | null;
  stageLabel: string;
  message: string;
}

export interface SyslogCorrelationRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  playbookId: string;
  playbookName: string;
  mitreTactic: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  entityKey: string;
  distinctHosts: string[];
  distinctDeviceTypes: SyslogDeviceType[];
  distinctPorts: number[];
  eventCount: number;
  stageSummary: string;
  timeline: CorrelationTimelineEntry[];
  eventIds: number[];
  status: "open" | "investigating" | "resolved";
  updatedAt: string | null;
}

export const CORRELATION_PLAYBOOKS: CorrelationPlaybookDef[] = [
  {
    id: "corr-fw-to-auth",
    name: "Perimeter Firewall Probe → Internal Host Authentication Attack",
    description:
      "Correlates inbound firewall or router deny/drop telemetry from an IP with subsequent SSH, VPN, or web authentication failures from the same IP on internal services.",
    mitreTactic: "TA0001 Initial Access → TA0006 Credential Access",
    severity: "Critical",
    windowSeconds: 300,
    cooldownSeconds: 60,
    requiredStages: ["Firewall/Router Deny", "Host Auth Failure"],
  },
  {
    id: "corr-perimeter-to-privesc",
    name: "External Perimeter Attack → Internal Privilege Escalation Chain",
    description:
      "Links perimeter firewall/WAF attack events or authentication attacks with a sudoers violation or root privilege escalation involving the same source IP or compromised host.",
    mitreTactic: "TA0001 Initial Access → TA0004 Privilege Escalation",
    severity: "Critical",
    windowSeconds: 600,
    cooldownSeconds: 60,
    requiredStages: ["Perimeter/Auth Event", "Privilege Escalation"],
  },
  {
    id: "corr-multi-device-sweep",
    name: "Cross-Appliance Lateral Sweep (Multiple Firewalls / Routers)",
    description:
      "Detects a single source IP generating blocked or denied traffic across 2+ distinct firewalls, routers, or perimeter gateways within 3 minutes.",
    mitreTactic: "TA0043 Reconnaissance / TA0008 Lateral Movement",
    severity: "High",
    windowSeconds: 180,
    cooldownSeconds: 45,
    requiredStages: ["2+ Distinct Appliances", "Deny/Drop Traffic"],
  },
  {
    id: "corr-auth-to-netconfig",
    name: "Network Device Auth Failure → Router / Firewall Config Change",
    description:
      "Flags potential network infrastructure tampering when failed administrative logins are followed by configuration changes (%SYS-5-CONFIG_I, policy/ACL edit) on a router or firewall.",
    mitreTactic: "TA0005 Defense Evasion / TA0003 Persistence",
    severity: "Critical",
    windowSeconds: 600,
    cooldownSeconds: 60,
    requiredStages: ["Device Auth Failure", "Config/ACL Modification"],
  },
  {
    id: "corr-port-sweep",
    name: "Perimeter Multi-Port Enumeration Scan",
    description:
      "Correlates firewall or router drops from a single source IP probing 4+ distinct destination ports within 2 minutes.",
    mitreTactic: "TA0007 Discovery (Network Service Scanning)",
    severity: "High",
    windowSeconds: 120,
    cooldownSeconds: 45,
    requiredStages: ["Firewall/Router Drops", "4+ Distinct Dst Ports"],
  },
];

function parsePortSafe(raw: string | undefined): number | null {
  if (!raw) return null;
  const n = Number(raw);
  if (Number.isInteger(n) && n >= 1 && n <= 65535) return n;
  return null;
}

function normalizeProto(raw: string | undefined): string | null {
  if (!raw) return null;
  const v = raw.trim().toUpperCase();
  if (v === "6") return "TCP";
  if (v === "17") return "UDP";
  if (v === "1") return "ICMP";
  if (["TCP", "UDP", "ICMP", "ESP", "GRE", "ICMPV6"].includes(v)) return v;
  return v.slice(0, 12);
}

/**
 * Parses vendor-specific firewall, router, switch, WAF/IDS, Docker, and Linux syslog payloads
 * into normalized SIEM fields (deviceType, vendor, 5-tuple, and security action).
 */
export function normalizeDeviceTelemetry(params: {
  hostname: string;
  appName: string;
  message: string;
  rawMessage: string;
  extractedIps: string[];
}): NormalizedDeviceTelemetry {
  const { hostname, appName, message, rawMessage, extractedIps } = params;
  const combined = `${hostname} ${appName} ${message}`;
  const lower = combined.toLowerCase();

  let deviceType: SyslogDeviceType = "unknown";
  let vendor = "Generic Syslog";
  let action: NormalizedSecurityAction = "other";
  let srcIp: string | null = null;
  let dstIp: string | null = null;
  let srcPort: number | null = null;
  let dstPort: number | null = null;
  let netProto: string | null = null;

  // 1. Cisco ASA / FTD (%ASA-4-106023, %FTD-...)
  if (/%asa-|%ftd-/i.test(rawMessage) || /cisco-asa|asa-fw/i.test(lower)) {
    deviceType = "firewall";
    vendor = "Cisco ASA/FTD";
    const asaFlow = message.match(
      /\b(Deny|Built|Teardown|Permit)\s+(\w+)\s+src\s+\S+:(\d+\.\d+\.\d+\.\d+)\/(\d+)\s+dst\s+\S+:(\d+\.\d+\.\d+\.\d+)\/(\d+)/i
    );
    if (asaFlow) {
      const act = asaFlow[1].toLowerCase();
      action = act === "deny" ? "deny" : act === "permit" || act === "built" ? "allow" : "other";
      netProto = normalizeProto(asaFlow[2]);
      srcIp = asaFlow[3];
      srcPort = parsePortSafe(asaFlow[4]);
      dstIp = asaFlow[5];
      dstPort = parsePortSafe(asaFlow[6]);
    }
  }
  // 2. Cisco IOS / NX-OS Router & Switch (%SEC-6-IPACCESSLOGP, %SYS-5-CONFIG_I, %LINEPROTO-5-UPDOWN, %SSH-...)
  else if (
    /%sys-|%sec-|%lineproto-|%link-|%ssh-|%authmgr-/i.test(rawMessage) ||
    /cisco-rtr|cisco-sw|ios-xe|nx-os/i.test(lower)
  ) {
    deviceType = /switch|-sw\b|%authmgr-/i.test(lower) ? "switch" : "router";
    vendor = "Cisco IOS/NX-OS";
    const iosAcl = message.match(
      /\b(denied|permitted)\s+(tcp|udp|icmp)\s+(\d+\.\d+\.\d+\.\d+)\((\d+)\)\s*->\s*(\d+\.\d+\.\d+\.\d+)\((\d+)\)/i
    );
    if (iosAcl) {
      action = iosAcl[1].toLowerCase() === "denied" ? "deny" : "allow";
      netProto = normalizeProto(iosAcl[2]);
      srcIp = iosAcl[3];
      srcPort = parsePortSafe(iosAcl[4]);
      dstIp = iosAcl[5];
      dstPort = parsePortSafe(iosAcl[6]);
    }
  }
  // 3. Fortinet FortiGate (devname=... logid=... srcip=... dstip=... action=...)
  else if (/\bdevname=|\blogid=|\bsrcip=.*dstip=/i.test(message) || /fortigate|fortios/i.test(lower)) {
    deviceType = "firewall";
    vendor = "Fortinet FortiGate";
    srcIp = message.match(/\bsrcip="?(\d+\.\d+\.\d+\.\d+)"?/i)?.[1] ?? null;
    dstIp = message.match(/\bdstip="?(\d+\.\d+\.\d+\.\d+)"?/i)?.[1] ?? null;
    srcPort = parsePortSafe(message.match(/\bsrcport="?(\d+)"?/i)?.[1]);
    dstPort = parsePortSafe(message.match(/\bdstport="?(\d+)"?/i)?.[1]);
    netProto = normalizeProto(message.match(/\bproto="?(\w+)"?/i)?.[1]);
    const fgAction = message.match(/\baction="?([^\s"]+)"?/i)?.[1]?.toLowerCase();
    if (fgAction) {
      if (["deny", "drop", "block", "blocked", "close", "timeout"].includes(fgAction)) action = "deny";
      else if (["accept", "allow", "pass"].includes(fgAction)) action = "allow";
      else if (["detected", "alert"].includes(fgAction)) action = "alert";
    }
  }
  // 4. Palo Alto PAN-OS (TRAFFIC / THREAT CSV or key-value)
  else if (/pan-os|paloalto|,TRAFFIC,|,THREAT,|,SYSTEM,/i.test(rawMessage)) {
    deviceType = "firewall";
    vendor = "Palo Alto PAN-OS";
    if (/,TRAFFIC,|,THREAT,/.test(message)) {
      const parts = message.split(",");
      if (parts.length >= 10) {
        const ipRegex = /^\d+\.\d+\.\d+\.\d+$/;
        const candidateSrc = parts.find((p) => ipRegex.test(p.trim()));
        const candidateDst = parts.find((p) => ipRegex.test(p.trim()) && p.trim() !== candidateSrc);
        srcIp = candidateSrc?.trim() ?? null;
        dstIp = candidateDst?.trim() ?? null;
        if (parts[24]) srcPort = parsePortSafe(parts[24].trim());
        if (parts[25]) dstPort = parsePortSafe(parts[25].trim());
        if (parts[29]) netProto = normalizeProto(parts[29]);
        if (parts[30]) {
          const a = parts[30].trim().toLowerCase();
          if (a.includes("deny") || a.includes("drop") || a.includes("reset")) action = "drop";
          else if (a.includes("allow")) action = "allow";
          else if (a.includes("alert")) action = "alert";
        }
      }
    }
  }
  // 5. pfSense / OPNsense filterlog CSV
  else if (/filterlog/i.test(appName) || /pfsense|opnsense/i.test(lower)) {
    deviceType = "firewall";
    vendor = /opnsense/i.test(lower) ? "OPNsense" : "pfSense";
    const csvParts = message.split(",");
    if (csvParts.length >= 20) {
      const actToken = (csvParts[6] || "").toLowerCase();
      if (actToken === "block" || actToken === "reject") action = "block";
      else if (actToken === "pass") action = "allow";
      netProto = normalizeProto(csvParts[16]);
      srcIp = /^\d+\.\d+\.\d+\.\d+$/.test(csvParts[18] || "") ? csvParts[18] : null;
      dstIp = /^\d+\.\d+\.\d+\.\d+$/.test(csvParts[19] || "") ? csvParts[19] : null;
      srcPort = parsePortSafe(csvParts[20]);
      dstPort = parsePortSafe(csvParts[21]);
    }
  }
  // 6. MikroTik RouterOS
  else if (/mikrotik|routeros|in:ether\d|src-mac/i.test(lower)) {
    deviceType = "router";
    vendor = "MikroTik RouterOS";
    const mtFlow = message.match(
      /proto\s+(TCP|UDP|ICMP)[^,]*,\s*(\d+\.\d+\.\d+\.\d+)(?::(\d+))?->(\d+\.\d+\.\d+\.\d+)(?::(\d+))?/i
    );
    if (mtFlow) {
      netProto = normalizeProto(mtFlow[1]);
      srcIp = mtFlow[2];
      srcPort = parsePortSafe(mtFlow[3]);
      dstIp = mtFlow[4];
      dstPort = parsePortSafe(mtFlow[5]);
    }
    if (/drop|reject|block|input-drop|fw-drop/i.test(lower)) action = "drop";
    else if (/accept|allow/i.test(lower)) action = "allow";
  }
  // 7. CEF (Common Event Format)
  else if (message.startsWith("CEF:") || rawMessage.includes("CEF:0|")) {
    const cefMatch = message.match(/CEF:\d+\|([^|]*)\|([^|]*)\|/);
    vendor = cefMatch ? `${cefMatch[1]} ${cefMatch[2]}`.trim() : "CEF Appliance";
    deviceType = /firewall|asa|palo|forti|checkpoint/i.test(lower)
      ? "firewall"
      : /ids|ips|waf|suricata|snort/i.test(lower)
        ? "ids_waf"
        : "router";
    srcIp = message.match(/\bsrc=(\d+\.\d+\.\d+\.\d+)/i)?.[1] ?? null;
    dstIp = message.match(/\bdst=(\d+\.\d+\.\d+\.\d+)/i)?.[1] ?? null;
    srcPort = parsePortSafe(message.match(/\bspt=(\d+)/i)?.[1]);
    dstPort = parsePortSafe(message.match(/\bdpt=(\d+)/i)?.[1]);
    netProto = normalizeProto(message.match(/\bproto=(\w+)/i)?.[1]);
    const act = message.match(/\bact=([^\s]+)/i)?.[1]?.toLowerCase();
    if (act && /(deny|drop|block|reject)/.test(act)) action = "deny";
    else if (act && /(allow|permit|accept)/.test(act)) action = "allow";
    else if (act && /alert/.test(act)) action = "alert";
  }
  // 8. Linux UFW / IPTables / nftables
  else if (/\[ufw\s+(block|allow|audit)\]|iptables|nftables/i.test(lower)) {
    deviceType = "firewall";
    vendor = "Linux Netfilter/UFW";
    srcIp = message.match(/\bSRC=(\d+\.\d+\.\d+\.\d+)/)?.[1] ?? null;
    dstIp = message.match(/\bDST=(\d+\.\d+\.\d+\.\d+)/)?.[1] ?? null;
    srcPort = parsePortSafe(message.match(/\bSPT=(\d+)/)?.[1]);
    dstPort = parsePortSafe(message.match(/\bDPT=(\d+)/)?.[1]);
    netProto = normalizeProto(message.match(/\bPROTO=(\w+)/)?.[1]);
    if (/ufw block|drop|deny|reject/i.test(lower)) action = "block";
    else if (/ufw allow|accept/i.test(lower)) action = "allow";
  }
  // 9. IDS / WAF (Suricata, Snort, ModSecurity, NGINX WAF)
  else if (/suricata|snort|modsecurity|waf|zeek|clamav/i.test(lower)) {
    deviceType = "ids_waf";
    vendor = /suricata/i.test(lower)
      ? "Suricata IDS/IPS"
      : /snort/i.test(lower)
        ? "Snort IDS"
        : /modsecurity|nginx/i.test(lower)
          ? "ModSecurity / WAF"
          : "IDS / EDR Sensor";
    action = "alert";
  }
  // 10. Docker / Container Runtime
  else if (/dockerd|containerd|kubelet|podman|docker-/i.test(lower)) {
    deviceType = "container";
    vendor = "Docker / Container Runtime";
  }
  // 11. Linux / Unix Servers (sshd, sudo, su, systemd, kernel, nginx, postgres)
  else if (/sshd|sudo|systemd|pam_unix|kernel|cron|postgres|mysql|nginx|apache|httpd/i.test(lower)) {
    deviceType = "server";
    vendor = "Linux/Unix Host";
  }

  // Generic key=value fallbacks for 5-tuple if not already extracted
  if (!srcIp) {
    srcIp =
      message.match(/\b(?:src|srcip|src_ip|from|rhost)[=:\s]+(\d+\.\d+\.\d+\.\d+)/i)?.[1] ??
      extractedIps.find((ip) => ip !== "127.0.0.1" && ip !== "0.0.0.0") ??
      null;
  }
  if (!dstIp) {
    dstIp =
      message.match(/\b(?:dst|dstip|dst_ip|to)[=:\s]+(\d+\.\d+\.\d+\.\d+)/i)?.[1] ??
      extractedIps.find((ip) => ip !== srcIp && ip !== "127.0.0.1" && ip !== "0.0.0.0") ??
      null;
  }
  if (!srcPort) {
    srcPort = parsePortSafe(message.match(/\b(?:spt|srcport|sport|port)[=:\s]+(\d{1,5})\b/i)?.[1]);
  }
  if (!dstPort) {
    dstPort = parsePortSafe(message.match(/\b(?:dpt|dstport|dport)[=:\s]+(\d{1,5})\b/i)?.[1]);
  }
  if (!netProto) {
    netProto = normalizeProto(message.match(/\b(?:proto|protocol)[=:\s]+(tcp|udp|icmp)\b/i)?.[1]);
  }

  // Semantic security action classification (overrides generic 'other' cleanly)
  if (
    /(user not in sudoers|session opened for user root|usermod.*sudo|visudo|chmod\s+[u+s47]|pam_unix\(sudo:auth\): authentication failure|su: authentication failure)/i.test(
      message
    )
  ) {
    action = "privesc";
  } else if (
    /(%sys-5-config_i|configured from|config-change|configuration changed|policy modified|firewall rule (added|deleted|modified)|acl updated|commit complete)/i.test(
      message
    )
  ) {
    action = "config_change";
  } else if (
    /(failed password|invalid user|authentication failure|login failed|401 unauthorized|invalid credentials|vpn auth failed|too many authentication failures|login_failed)/i.test(
      message
    )
  ) {
    action = "auth_fail";
  } else if (/(accepted password|accepted publickey|login succeeded|session opened for user (?!root))/i.test(message)) {
    action = "auth_ok";
  } else if (action === "other") {
    if (/(action=deny|action=drop|action=block|\bdeny\b|\bdrop\b|\bblocked\b|\bufw block\b)/i.test(message)) {
      action = "deny";
    } else if (/(union\s+select|\.\.\/\.\.\/|modsecurity|suricata|snort|malware|trojan|ransomware)/i.test(message)) {
      action = "alert";
    }
  }

  // Infer router/firewall deviceType from hostname conventions if still unknown
  if (deviceType === "unknown") {
    if (/\b(fw|firewall|asa|fg|forti|pan|pfsense|opnsense|edge-gw)\b/i.test(hostname)) {
      deviceType = "firewall";
      if (vendor === "Generic Syslog") vendor = "Network Firewall";
    } else if (/\b(rtr|router|core-gw|gw|bgp|mikrotik|cisco)\b/i.test(hostname)) {
      deviceType = "router";
      if (vendor === "Generic Syslog") vendor = "Network Router";
    } else if (/\b(sw|switch|tor-)\b/i.test(hostname)) {
      deviceType = "switch";
      if (vendor === "Generic Syslog") vendor = "Network Switch";
    }
  }

  return {
    deviceType,
    vendor,
    action,
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    netProto,
  };
}
