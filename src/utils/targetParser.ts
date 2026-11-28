/**
 * Target parsing and CIDR expansion utilities for NetSec Tool
 */

import { isValidIp, isValidHostname } from './validation';

/**
 * Validates whether a string is a valid IPv4 CIDR notation (e.g. 192.168.1.0/24)
 */
export const isValidCidr = (cidr: string): boolean => {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  
  const [ip, prefixStr] = parts;
  if (!isValidIp(ip)) return false;

  const prefix = Number(prefixStr);
  if (isNaN(prefix) || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }

  return true;
};

/**
 * Validates a single target: IP, hostname, or CIDR block
 */
export const isValidTargetOrCidr = (target: string): boolean => {
  const trimmed = target.trim();
  return isValidIp(trimmed) || isValidHostname(trimmed) || isValidCidr(trimmed);
};

/**
 * Validates a comma-separated list of targets / CIDRs
 */
export const isValidTargetList = (input: string): boolean => {
  if (!input || !input.trim()) return false;
  const items = input.split(',').map(s => s.trim()).filter(Boolean);
  if (items.length === 0) return false;
  return items.every(isValidTargetOrCidr);
};

/**
 * Convert IPv4 dotted-decimal string to 32-bit unsigned number
 */
export function ipToLong(ip: string): number {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + parseInt(octet, 10)) >>> 0, 0);
}

/**
 * Convert 32-bit unsigned number to IPv4 dotted-decimal string
 */
export function longToIp(long: number): number | string {
  return [
    (long >>> 24) & 255,
    (long >>> 16) & 255,
    (long >>> 8) & 255,
    long & 255
  ].join('.');
}

/**
 * Expands an IPv4 CIDR block into a list of individual IP addresses.
 * Limits the number of generated hosts to maxHosts (default 256) to prevent denial of service.
 */
export function expandCidr(cidr: string, maxHosts = 256): { ips: string[]; truncated: boolean; totalHosts: number } {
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
    ips.push(longToIp(current) as string);
  }

  return {
    ips,
    truncated: totalHosts > maxHosts,
    totalHosts
  };
}

/**
 * Parse an input string which may contain:
 * - Single IP or hostname
 * - Comma-separated list of IPs or hostnames
 * - CIDR block (e.g. 192.168.1.0/28)
 * - Mixed list (e.g. 192.168.1.1, 10.0.0.0/29, scanme.nmap.org)
 */
export function parseTargetInput(input: string, maxHosts = 256): {
  targets: string[];
  isMulti: boolean;
  truncated: boolean;
  originalInput: string;
} {
  const trimmed = input.trim();
  const rawItems = trimmed.split(',').map(s => s.trim()).filter(Boolean);
  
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
    isMulti: targets.length > 1 || rawItems.length > 1 || rawItems.some(i => i.includes('/')),
    truncated: wasTruncated,
    originalInput: input
  };
}
