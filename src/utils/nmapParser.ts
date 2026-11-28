export interface NmapScriptOutput {
  name: string;
  output: string[];
}

export interface NmapPort {
  port: number;
  protocol: string;
  state: string;
  service: string;
  reason?: string;
  version?: string;
  scripts?: NmapScriptOutput[];
}

export interface NmapTracerouteHop {
  hop: number;
  rtt: string;
  address: string;
}

export interface NmapOsGuess {
  name: string;
  accuracy?: number;
}

export interface NmapCpeEntry {
  uri: string;
  part: 'o' | 'a' | 'h';
  vendor: string;
  product: string;
  version?: string;
  source: 'raw' | 'inferred';
  port?: number;
}

export interface NmapHostResult {
  host: string;
  hostname?: string;
  ip?: string;
  status: 'up' | 'down' | 'unknown';
  statusReason?: string;
  latency?: string;
  notShownSummary?: string;
  ports: NmapPort[];
  os?: string;
  osRunning?: string;
  osGuesses?: NmapOsGuess[];
  osCpes?: string[];
  serviceCpes?: string[];
  cpes?: NmapCpeEntry[];
  uptime?: string;
  serviceInfo?: string;
  macAddress?: string;
  deviceType?: string;
  networkDistance?: string;
  hostScripts?: NmapScriptOutput[];
  traceroute?: NmapTracerouteHop[];
}

export interface NmapResult {
  host?: string;
  latency?: string;
  ports: NmapPort[];
  os?: string;
  macAddress?: string;
  deviceType?: string;
  networkDistance?: string;
  hostScripts?: NmapScriptOutput[];
  hosts: NmapHostResult[];
  unresolvedTargets: string[];
  nmapVersion?: string;
  scanStartTime?: string;
  commandLine?: string;
  elapsedSeconds?: number;
  hostsTotal?: number;
  hostsUp?: number;
  raw: string;
}

function parseHostReportIdentity(rawHost: string): { host: string; hostname?: string; ip?: string; isDownFlag: boolean } {
  const isDownFlag = /\[host down\]/i.test(rawHost);
  const cleaned = rawHost.replace(/\s*\[host down\]\s*/i, '').trim();
  const parenMatch = cleaned.match(/^(.+?)\s+\(([0-9a-fA-F:.]+)\)$/);
  if (parenMatch) {
    return {
      host: cleaned,
      hostname: parenMatch[1].trim(),
      ip: parenMatch[2].trim(),
      isDownFlag,
    };
  }
  const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleaned) || cleaned.includes(':');
  return {
    host: cleaned,
    hostname: isIp ? undefined : cleaned,
    ip: isIp ? cleaned : undefined,
    isDownFlag,
  };
}

const CPE_TOKEN_REGEX = /cpe:(?:\/[oah]:[^\s,;)]+|2\.3:[oah]:[^\s,;)]+)/gi;

export function parseCpeUri(
  rawUri: string,
  source: 'raw' | 'inferred',
  port?: number
): NmapCpeEntry | null {
  const uri = rawUri.trim().replace(/[.,;)]+$/, '');
  // CPE 2.2: cpe:/part:vendor:product[:version]
  const m22 = uri.match(/^cpe:\/([oah]):([^:]+):([^:]+)(?::([^:]+))?/i);
  if (m22) {
    return {
      uri,
      part: m22[1].toLowerCase() as 'o' | 'a' | 'h',
      vendor: m22[2],
      product: m22[3],
      version: m22[4] && m22[4] !== '*' ? m22[4] : undefined,
      source,
      port,
    };
  }
  // CPE 2.3: cpe:2.3:part:vendor:product:version:...
  const m23 = uri.match(/^cpe:2\.3:([oah]):([^:]+):([^:]+):([^:]*)/i);
  if (m23) {
    return {
      uri,
      part: m23[1].toLowerCase() as 'o' | 'a' | 'h',
      vendor: m23[2],
      product: m23[3],
      version: m23[4] && m23[4] !== '*' && m23[4] !== '-' ? m23[4] : undefined,
      source,
      port,
    };
  }
  return null;
}

function extractCpesFromText(text: string): string[] {
  if (!text) return [];
  const matches = text.match(CPE_TOKEN_REGEX);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.trim().replace(/[.,;)]+$/, ''))));
}

function inferServiceCpesFromPort(port: NmapPort): NmapCpeEntry[] {
  const results: NmapCpeEntry[] = [];
  const banner = `${port.service || ''} ${port.version || ''}`.trim();
  if (!banner) return results;

  const push = (uri: string) => {
    const parsed = parseCpeUri(uri, 'inferred', port.port);
    if (parsed) results.push(parsed);
  };

  const sshMatch = banner.match(/OpenSSH[_\s-]+([0-9.]+(?:p\d+)?)/i);
  if (sshMatch) push(`cpe:/a:openbsd:openssh:${sshMatch[1]}`);

  const apacheMatch = banner.match(/Apache(?:\s+httpd)?\/?([0-9.]+)/i);
  if (apacheMatch) push(`cpe:/a:apache:http_server:${apacheMatch[1]}`);

  const nginxMatch = banner.match(/nginx(?:\/|\s+)([0-9.]+)/i);
  if (nginxMatch) push(`cpe:/a:igor_sysoev:nginx:${nginxMatch[1]}`);
  else if (/\bnginx\b/i.test(banner)) push('cpe:/a:igor_sysoev:nginx');

  if (/\bcloudflare\b/i.test(banner)) push('cpe:/a:cloudflare:cloudflare_http_proxy');

  const iisMatch = banner.match(/Microsoft-IIS\/?([0-9.]+)/i);
  if (iisMatch) push(`cpe:/a:microsoft:iis:${iisMatch[1]}`);

  const mysqlMatch = banner.match(/(?:MySQL|MariaDB)[\s/]+([0-9.]+)/i);
  if (mysqlMatch) {
    const isMaria = /MariaDB/i.test(banner);
    push(isMaria ? `cpe:/a:mariadb:mariadb:${mysqlMatch[1]}` : `cpe:/a:oracle:mysql:${mysqlMatch[1]}`);
  }

  const pgMatch = banner.match(/PostgreSQL[\s/]+([0-9.]+)/i);
  if (pgMatch) push(`cpe:/a:postgresql:postgresql:${pgMatch[1]}`);

  const redisMatch = banner.match(/Redis(?:\s+key-value\s+store)?[\s/]*([0-9.]+)?/i);
  if (redisMatch && /\bredis\b/i.test(banner)) {
    push(redisMatch[1] ? `cpe:/a:redis:redis:${redisMatch[1]}` : 'cpe:/a:redis:redis');
  }

  const phpMatch = banner.match(/PHP\/([0-9.]+)/i);
  if (phpMatch) push(`cpe:/a:php:php:${phpMatch[1]}`);

  const opensslMatch = banner.match(/OpenSSL\/([0-9.]+[a-z]?)/i);
  if (opensslMatch) push(`cpe:/a:openssl:openssl:${opensslMatch[1]}`);

  const postfixMatch = banner.match(/Postfix/i);
  if (postfixMatch) push('cpe:/a:postfix:postfix');

  const eximMatch = banner.match(/Exim[\s/]+([0-9.]+)/i);
  if (eximMatch) push(`cpe:/a:exim:exim:${eximMatch[1]}`);

  const vsftpdMatch = banner.match(/vsftpd[\s/]+([0-9.]+)/i);
  if (vsftpdMatch) push(`cpe:/a:vsftpd_project:vsftpd:${vsftpdMatch[1]}`);

  const bindMatch = banner.match(/(?:ISC\s+BIND|BIND)[\s/]+([0-9.]+)/i);
  if (bindMatch) push(`cpe:/a:isc:bind:${bindMatch[1]}`);

  return results;
}

function inferOsCpesFromHost(host: NmapHostResult): NmapCpeEntry[] {
  const results: NmapCpeEntry[] = [];
  const osText = `${host.os || ''} ${host.osRunning || ''} ${host.serviceInfo || ''}`.trim();
  if (!osText) return results;

  const push = (uri: string) => {
    const parsed = parseCpeUri(uri, 'inferred');
    if (parsed) results.push(parsed);
  };

  if (/ubuntu/i.test(osText)) push('cpe:/o:canonical:ubuntu_linux');
  else if (/debian/i.test(osText)) push('cpe:/o:debian:debian_linux');
  else if (/centos|red hat|rhel/i.test(osText)) push('cpe:/o:redhat:enterprise_linux');
  else if (/alpine/i.test(osText)) push('cpe:/o:alpinelinux:alpine_linux');
  else if (/freebsd/i.test(osText)) push('cpe:/o:freebsd:freebsd');
  else if (/openbsd/i.test(osText)) push('cpe:/o:openbsd:openbsd');
  else if (/windows/i.test(osText)) push('cpe:/o:microsoft:windows');
  else if (/macos|darwin|mac os/i.test(osText)) push('cpe:/o:apple:mac_os_x');
  else if (/linux/i.test(osText)) {
    const kMatch = osText.match(/Linux\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
    push(kMatch ? `cpe:/o:linux:linux_kernel:${kMatch[1]}` : 'cpe:/o:linux:linux_kernel');
  }

  return results;
}

function finalizeHostCpes(host: NmapHostResult): NmapHostResult {
  const map = new Map<string, NmapCpeEntry>();
  const add = (entry: NmapCpeEntry | null) => {
    if (!entry) return;
    const key = entry.uri.toLowerCase();
    const existing = map.get(key);
    if (!existing || (existing.source === 'inferred' && entry.source === 'raw')) {
      map.set(key, entry);
    }
  };

  for (const rawUri of host.osCpes || []) {
    add(parseCpeUri(rawUri, 'raw'));
  }
  for (const rawUri of host.serviceCpes || []) {
    add(parseCpeUri(rawUri, 'raw'));
  }
  for (const p of host.ports) {
    if (p.version) {
      for (const rawUri of extractCpesFromText(p.version)) {
        add(parseCpeUri(rawUri, 'raw', p.port));
      }
    }
    for (const sc of p.scripts || []) {
      for (const line of sc.output) {
        for (const rawUri of extractCpesFromText(line)) {
          add(parseCpeUri(rawUri, 'raw', p.port));
        }
      }
    }
    if (p.state === 'open') {
      for (const inferred of inferServiceCpesFromPort(p)) {
        add(inferred);
      }
    }
  }

  // Only infer OS CPE if no raw OS CPE already exists
  const hasRawOsCpe = Array.from(map.values()).some((e) => e.part === 'o' && e.source === 'raw');
  if (!hasRawOsCpe) {
    for (const inferredOs of inferOsCpesFromHost(host)) {
      add(inferredOs);
    }
  }

  host.cpes = Array.from(map.values());
  return host;
}

export function parseNmapOutput(output: string): NmapResult {
  const hosts: NmapHostResult[] = [];
  const unresolvedTargets: string[] = [];
  let currentHost: NmapHostResult | null = null;
  let parsingState: 'none' | 'ports' | 'host_scripts' | 'traceroute' = 'none';
  let portTableHasReason = false;
  let currentPort: NmapPort | null = null;
  let currentScript: NmapScriptOutput | null = null;
  const osGuesses: string[] = [];

  let nmapVersion: string | undefined;
  let scanStartTime: string | undefined;
  let commandLine: string | undefined;
  let elapsedSeconds: number | undefined;
  let hostsTotal: number | undefined;
  let hostsUp: number | undefined;

  const lines = output.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Header metadata
    const startMatch = line.match(/^Starting Nmap\s+([^\s]+).*?\s+at\s+(.+)$/i);
    if (startMatch) {
      nmapVersion = startMatch[1];
      scanStartTime = startMatch[2].trim();
      continue;
    }

    const cmdMatch = line.match(/^(?:Command|Arguments):\s*(.+)$/i);
    if (cmdMatch) {
      commandLine = cmdMatch[1].trim();
      continue;
    }

    const failedResolveMatch = line.match(/^Failed to resolve "([^"]+)"/i);
    if (failedResolveMatch) {
      unresolvedTargets.push(failedResolveMatch[1]);
      continue;
    }

    // Footer metadata
    const doneMatch = line.match(/Nmap done:\s+(\d+)\s+IP address(?:es)?\s+\((\d+)\s+hosts?\s+up\)\s+scanned in\s+([0-9.]+)\s+seconds/i);
    if (doneMatch) {
      hostsTotal = parseInt(doneMatch[1], 10);
      hostsUp = parseInt(doneMatch[2], 10);
      elapsedSeconds = parseFloat(doneMatch[3]);
      parsingState = 'none';
      continue;
    }

    // Check for start of a new host
    const reportMatch = line.match(/^Nmap scan report for\s+(.*)$/i);
    if (reportMatch) {
      if (currentHost) {
        if (!currentHost.os && osGuesses.length > 0) {
          currentHost.os = osGuesses[0];
        }
        hosts.push(finalizeHostCpes(currentHost));
        osGuesses.length = 0;
      }
      const id = parseHostReportIdentity(reportMatch[1]);
      currentHost = {
        host: id.host,
        hostname: id.hostname,
        ip: id.ip,
        status: id.isDownFlag ? 'down' : 'unknown',
        ports: [],
        osGuesses: [],
        osCpes: [],
        serviceCpes: [],
        hostScripts: [],
        traceroute: [],
      };
      parsingState = 'none';
      portTableHasReason = false;
      currentPort = null;
      currentScript = null;
      continue;
    }

    if (!currentHost) {
      continue;
    }

    // Host status & latency
    if (/^Host seems down/i.test(trimmed) || /^Note:\s*Host seems down/i.test(trimmed)) {
      currentHost.status = 'down';
      currentHost.statusReason = 'no-response';
      continue;
    }

    const hostUpWithLatency = line.match(/^Host is up\s+\(([^,\)]+?)\s+latency(?:,\s*([^\)]+))?\)/i);
    if (hostUpWithLatency) {
      currentHost.status = 'up';
      currentHost.latency = hostUpWithLatency[1].trim();
      if (hostUpWithLatency[2]) {
        currentHost.statusReason = hostUpWithLatency[2].trim();
      }
      continue;
    }

    const hostUpSimple = line.match(/^Host is up(?:\s+\(([^\)]+)\))?\.?$/i);
    if (hostUpSimple) {
      currentHost.status = 'up';
      if (hostUpSimple[1]) {
        const inner = hostUpSimple[1].trim();
        if (/latency/i.test(inner)) {
          currentHost.latency = inner.replace(/\s*latency.*/i, '').trim();
        } else {
          currentHost.statusReason = inner;
        }
      }
      continue;
    }

    // Not shown summary line
    const notShownMatch = line.match(/^Not shown:\s*(.+)$/i);
    if (notShownMatch) {
      currentHost.notShownSummary = notShownMatch[1].trim();
      continue;
    }

    // Service Info (including CPEs)
    const serviceInfoMatch = line.match(/^Service Info:\s*(.+)$/i);
    if (serviceInfoMatch) {
      currentHost.serviceInfo = serviceInfoMatch[1].trim();
      const foundCpes = extractCpesFromText(serviceInfoMatch[1]);
      if (foundCpes.length > 0) {
        currentHost.serviceCpes = Array.from(new Set([...(currentHost.serviceCpes || []), ...foundCpes]));
      }
      if (!currentHost.os) {
        const osInInfo = serviceInfoMatch[1].match(/OS:\s*([^;]+)/i);
        if (osInInfo) osGuesses.push(osInInfo[1].trim());
      }
      continue;
    }

    // OS CPE line (e.g. "OS CPE: cpe:/o:linux:linux_kernel:5.4 cpe:/o:canonical:ubuntu_linux")
    const osCpeMatch = line.match(/^OS CPE:\s*(.+)$/i);
    if (osCpeMatch) {
      const foundCpes = extractCpesFromText(osCpeMatch[1]);
      if (foundCpes.length > 0) {
        currentHost.osCpes = Array.from(new Set([...(currentHost.osCpes || []), ...foundCpes]));
      }
      continue;
    }

    // Advanced OS detection parsing
    const osDetailsMatch = line.match(/^OS details:\s*(.*)/i);
    if (osDetailsMatch) {
      currentHost.os = osDetailsMatch[1].trim();
      continue;
    }

    const osGuessesMatch = line.match(/^Aggressive OS guesses:\s*(.*)/i);
    if (osGuessesMatch) {
      const rawGuesses = osGuessesMatch[1]
        .split(',')
        .map((g) => g.trim())
        .filter(Boolean);
      const parsedGuesses: NmapOsGuess[] = rawGuesses.map((g) => {
        const accMatch = g.match(/^(.+?)\s*\((\d+)%\)$/);
        if (accMatch) {
          return { name: accMatch[1].trim(), accuracy: parseInt(accMatch[2], 10) };
        }
        return { name: g };
      });
      currentHost.osGuesses = [...(currentHost.osGuesses || []), ...parsedGuesses];
      if (!currentHost.os && parsedGuesses.length > 0) {
        osGuesses.push(rawGuesses[0]);
      }
      continue;
    }

    const runningMatch = line.match(/^Running(?:\s*\(JUST GUESSING\))?:\s*(.*)/i);
    if (runningMatch) {
      currentHost.osRunning = runningMatch[1].trim();
      if (!currentHost.os) {
        osGuesses.push(runningMatch[1].trim());
      }
      continue;
    }

    // Uptime guess
    const uptimeMatch = line.match(/^Uptime guess:\s*(.*)/i);
    if (uptimeMatch) {
      currentHost.uptime = uptimeMatch[1].trim();
      continue;
    }

    // MAC Address
    const macMatch = line.match(/^MAC Address:\s*([0-9A-Fa-f:]+)(?:\s+\((.*?)\))?/);
    if (macMatch) {
      currentHost.macAddress = macMatch[1] + (macMatch[2] ? ` (${macMatch[2]})` : '');
      continue;
    }

    // Device type
    const deviceMatch = line.match(/^Device type:\s*(.*)/);
    if (deviceMatch) {
      currentHost.deviceType = deviceMatch[1].trim();
      continue;
    }

    // Network Distance
    const distanceMatch = line.match(/^Network Distance:\s*(.*)/);
    if (distanceMatch) {
      currentHost.networkDistance = distanceMatch[1].trim();
      continue;
    }

    // Detect section transitions
    if (trimmed.startsWith('PORT') && line.includes('STATE') && line.includes('SERVICE')) {
      parsingState = 'ports';
      portTableHasReason = /\bREASON\b/.test(line);
      continue;
    }

    if (trimmed.startsWith('Host script results:')) {
      parsingState = 'host_scripts';
      currentScript = null;
      continue;
    }

    if (trimmed.startsWith('TRACEROUTE')) {
      parsingState = 'traceroute';
      continue;
    }

    if (
      trimmed === '' ||
      trimmed.startsWith('Service detection performed') ||
      trimmed.startsWith('OS detection performed')
    ) {
      if (trimmed === '') {
        parsingState = 'none';
        currentPort = null;
        currentScript = null;
      }
      continue;
    }

    const scriptMatchRegex = /^\|\s+([a-zA-Z0-9._-]+):\s*(.*)/;
    const scriptMatchRegexUnderscore = /^\|_([a-zA-Z0-9._-]+):\s*(.*)/;

    if (parsingState === 'ports') {
      if (!line.startsWith('|')) {
        const portMatchWithReason = portTableHasReason
          ? line.match(/^(\d+)\/([a-zA-Z0-9.-]+)\s+([a-zA-Z0-9|.-]+)\s+([^ \t]+)\s+([^ \t]+)(?:\s+(.*))?$/)
          : null;
        const portMatchStandard = !portTableHasReason
          ? line.match(/^(\d+)\/([a-zA-Z0-9.-]+)\s+([a-zA-Z0-9|.-]+)\s+([^ \t]+)(?:\s+(.*))?$/)
          : null;

        if (portMatchWithReason) {
          currentPort = {
            port: parseInt(portMatchWithReason[1], 10),
            protocol: portMatchWithReason[2],
            state: portMatchWithReason[3],
            service: portMatchWithReason[4],
            reason: portMatchWithReason[5],
            version: portMatchWithReason[6] ? portMatchWithReason[6].trim() : undefined,
            scripts: [],
          };
          currentHost.ports.push(currentPort);
          currentScript = null;
          continue;
        } else if (portMatchStandard) {
          currentPort = {
            port: parseInt(portMatchStandard[1], 10),
            protocol: portMatchStandard[2],
            state: portMatchStandard[3],
            service: portMatchStandard[4],
            version: portMatchStandard[5] ? portMatchStandard[5].trim() : undefined,
            scripts: [],
          };
          currentHost.ports.push(currentPort);
          currentScript = null;
          continue;
        }
      }

      if (currentPort && line.startsWith('|')) {
        const scriptMatch = line.match(scriptMatchRegex) || line.match(scriptMatchRegexUnderscore);
        if (scriptMatch) {
          currentScript = {
            name: scriptMatch[1].trim(),
            output: scriptMatch[2] ? [scriptMatch[2].trim()] : [],
          };
          if (!currentPort.scripts) currentPort.scripts = [];
          currentPort.scripts.push(currentScript);
        } else if (currentScript) {
          const continuationMatch = line.match(/^\|_?\s*(.*)/);
          if (continuationMatch && continuationMatch[1].trim()) {
            currentScript.output.push(continuationMatch[1].trim());
          }
        }
      }
    } else if (parsingState === 'host_scripts') {
      if (line.startsWith('|')) {
        const scriptMatch = line.match(scriptMatchRegex) || line.match(scriptMatchRegexUnderscore);
        if (scriptMatch) {
          currentScript = {
            name: scriptMatch[1].trim(),
            output: scriptMatch[2] ? [scriptMatch[2].trim()] : [],
          };
          if (!currentHost.hostScripts) currentHost.hostScripts = [];
          currentHost.hostScripts.push(currentScript);
        } else if (currentScript) {
          const continuationMatch = line.match(/^\|_?\s*(.*)/);
          if (continuationMatch && continuationMatch[1].trim()) {
            currentScript.output.push(continuationMatch[1].trim());
          }
        }
      }
    } else if (parsingState === 'traceroute') {
      const hopMatch = trimmed.match(/^(\d+)\s+([0-9.]+\s*ms|\.\.\.)\s+(.+)$/i);
      if (hopMatch) {
        if (!currentHost.traceroute) currentHost.traceroute = [];
        currentHost.traceroute.push({
          hop: parseInt(hopMatch[1], 10),
          rtt: hopMatch[2].trim(),
          address: hopMatch[3].trim(),
        });
      }
    }
  }

  if (currentHost) {
    if (!currentHost.os && osGuesses.length > 0) {
      currentHost.os = osGuesses[0];
    }
    hosts.push(finalizeHostCpes(currentHost));
  }

  const primaryHost = hosts[0];

  return {
    host: primaryHost?.host,
    latency: primaryHost?.latency,
    ports: primaryHost?.ports || [],
    os: primaryHost?.os,
    macAddress: primaryHost?.macAddress,
    deviceType: primaryHost?.deviceType,
    networkDistance: primaryHost?.networkDistance,
    hostScripts: primaryHost?.hostScripts || [],
    hosts,
    unresolvedTargets,
    nmapVersion,
    scanStartTime,
    commandLine,
    elapsedSeconds,
    hostsTotal,
    hostsUp,
    raw: output,
  };
}
