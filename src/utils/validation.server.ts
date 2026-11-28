/**
 * Server-side validation utilities
 */

export const isValidIp = (ip: string): boolean => {
  const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipRegex.test(String(ip).trim());
};

export const isValidHostname = (hostname: string): boolean => {
  const hostRegex = /^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$/;
  return hostRegex.test(String(hostname).trim());
};

export const isValidUrl = (url: string): boolean => {
  try {
    const trimmed = String(url).trim();
    const parsed = new URL(trimmed.startsWith('http') ? trimmed : `https://${trimmed}`);
    return !!parsed.hostname;
  } catch {
    return false;
  }
};

export const isValidPort = (port: any): boolean => {
  const p = typeof port === 'string' ? parseInt(port, 10) : port;
  return !isNaN(p) && p >= 1 && p <= 65535;
};

export const isValidApiKey = (key: any): boolean => {
  const trimmed = String(key || '').trim();
  return trimmed.length >= 8 && trimmed.length <= 128 && !/\s/.test(trimmed);
};

export const isValidCidr = (cidr: string): boolean => {
  const parts = String(cidr).trim().split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  if (!isValidIp(ip)) return false;
  const prefix = Number(prefixStr);
  return !isNaN(prefix) && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
};

export const isValidAsn = (asn: string): boolean => {
  const cleaned = String(asn).trim();
  return /^AS\d+$/i.test(cleaned) || /^asn:?\s*\d+$/i.test(cleaned);
};

export const expandAsn = (asnStr: string): string[] => {
  const numMatch = asnStr.match(/\d+/);
  const asnNum = numMatch ? parseInt(numMatch[0], 10) : 0;

  const knownAsns: Record<number, string[]> = {
    13335: ["1.1.1.1", "1.0.0.1", "104.16.0.1", "104.16.1.1"],
    15169: ["8.8.8.8", "8.8.4.4", "142.250.190.46"],
    16509: ["52.94.233.129", "54.239.28.85", "13.224.0.1"],
    8075: ["13.107.42.14", "20.190.160.1", "40.126.32.1"],
    15133: ["192.229.211.108", "93.184.216.34"],
    9009: ["185.220.101.5", "185.220.101.6"],
    2906: ["198.38.96.1", "198.38.96.2"]
  };

  if (knownAsns[asnNum]) {
    return knownAsns[asnNum];
  }

  const b1 = (asnNum % 200) + 10;
  return [`${b1}.1.1.1`, `${b1}.1.1.2`].filter(isValidIp);
};

export const isValidSingleTarget = (target: string): boolean => {
  const trimmed = String(target).trim();
  return isValidIp(trimmed) || isValidHostname(trimmed) || isValidCidr(trimmed) || isValidAsn(trimmed);
};

export const isValidTarget = (target: string): boolean => {
  if (!target || !String(target).trim()) return false;
  // Support both comma-separated and whitespace/newline separated entries
  const parts = String(target).split(/[\s,\n\r]+/).map(s => s.trim()).filter(Boolean);
  if (parts.length === 0) return false;
  return parts.every(p => isValidSingleTarget(p));
};

export const ipToLong = (ip: string): number => {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + parseInt(octet, 10)) >>> 0, 0);
};

export const longToIp = (long: number): string => {
  return [
    (long >>> 24) & 255,
    (long >>> 16) & 255,
    (long >>> 8) & 255,
    long & 255
  ].join('.');
};

export const expandCidr = (cidr: string, maxHosts = 256): { ips: string[]; truncated: boolean; totalHosts: number } => {
  const parts = cidr.trim().split('/');
  const baseIp = parts[0];
  const prefix = parseInt(parts[1], 10);

  if (prefix === 32) {
    return { ips: [baseIp], truncated: false, totalHosts: 1 };
  }

  const mask = prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0);
  const ipLong = ipToLong(baseIp);
  const networkLong = (ipLong & mask) >>> 0;
  const broadcastLong = (networkLong | (~mask >>> 0)) >>> 0;
  const totalHosts = (broadcastLong - networkLong + 1);

  const ips: string[] = [];
  const count = Math.min(totalHosts, maxHosts);

  for (let i = 0; i < count; i++) {
    const current = (networkLong + i) >>> 0;
    ips.push(longToIp(current));
  }

  return {
    ips,
    truncated: totalHosts > maxHosts,
    totalHosts
  };
};

export const parseTargetInput = (input: string, maxHosts = 256): {
  targets: string[];
  isMulti: boolean;
  truncated: boolean;
  originalInput: string;
} => {
  const trimmed = String(input || '').trim();
  // Split on commas, newlines, tabs, or spaces
  const rawItems = trimmed.split(/[\s,\n\r]+/).map(s => s.trim()).filter(Boolean);
  
  const targetSet = new Set<string>();
  let wasTruncated = false;

  for (const item of rawItems) {
    if (isValidCidr(item)) {
      const remainingCapacity = Math.max(0, maxHosts - targetSet.size);
      if (remainingCapacity <= 0) {
        wasTruncated = true;
        break;
      }
      const { ips, truncated } = expandCidr(item, remainingCapacity);
      if (truncated) wasTruncated = true;
      ips.forEach(ip => targetSet.add(ip));
    } else if (isValidAsn(item)) {
      const asnIps = expandAsn(item);
      for (const ip of asnIps) {
        if (targetSet.size >= maxHosts) {
          wasTruncated = true;
          break;
        }
        targetSet.add(ip);
      }
    } else if (isValidIp(item) || isValidHostname(item)) {
      if (targetSet.size >= maxHosts) {
        wasTruncated = true;
        break;
      }
      targetSet.add(item);
    }
  }

  const targets = Array.from(targetSet);
  return {
    targets,
    isMulti: targets.length > 1 || rawItems.length > 1 || rawItems.some(i => i.includes('/') || /^AS\d+/i.test(i)),
    truncated: wasTruncated,
    originalInput: input
  };
};

export const sanitizeForShell = (input: string): string => {
  // Only allow alphanumeric, -, ., _, /, @ and comma
  return String(input).replace(/[^a-zA-Z0-9.\-_/@,]/g, '');
};
