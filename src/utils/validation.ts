/**
 * Input validation utilities for NetSec Tool
 */

/**
 * Validates an IPv4 address
 */
export const isValidIp = (ip: string): boolean => {
  const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipRegex.test(ip.trim());
};

/**
 * Validates a hostname or domain name
 */
export const isValidHostname = (hostname: string): boolean => {
  const hostRegex = /^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$/;
  return hostRegex.test(hostname.trim());
};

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

export const isValidAsn = (asn: string): boolean => {
  const cleaned = String(asn).trim();
  return /^AS\d+$/i.test(cleaned) || /^asn:?\s*\d+$/i.test(cleaned);
};

/**
 * Validates a single target: IP, hostname, CIDR block, or ASN
 */
export const isValidSingleTarget = (target: string): boolean => {
  const trimmed = target.trim();
  return isValidIp(trimmed) || isValidHostname(trimmed) || isValidCidr(trimmed) || isValidAsn(trimmed);
};

/**
 * Validates IPs, hostnames, CIDR blocks, ASNs, or lists of them (comma or newline separated)
 */
export const isValidTarget = (target: string): boolean => {
  if (!target || !target.trim()) return false;
  const parts = target.split(/[\s,\n\r]+/).map(s => s.trim()).filter(Boolean);
  if (parts.length === 0) return false;
  return parts.every(p => isValidSingleTarget(p));
};

/**
 * Validates a URL
 */
export const isValidUrl = (url: string): boolean => {
  try {
    const parsed = new URL(url.trim().startsWith('http') ? url.trim() : `https://${url.trim()}`);
    return !!parsed.hostname;
  } catch {
    return false;
  }
};

/**
 * Validates a port number
 */
export const isValidPort = (port: string | number): boolean => {
  const p = typeof port === 'string' ? parseInt(port, 10) : port;
  return !isNaN(p) && p >= 1 && p <= 65535;
};

/**
 * Validates an API key (basic length and character check)
 * Most keys (VirusTotal, Shodan, WPScan) are 32-64 hex or alphanumeric chars
 */
export const isValidApiKey = (key: string): boolean => {
  const trimmed = key.trim();
  // Basic check: non-empty, no spaces, reasonable length
  return trimmed.length >= 8 && trimmed.length <= 128 && !/\s/.test(trimmed);
};

/**
 * Validates a generic required string
 */
export const isRequired = (val: string): boolean => {
  return val.trim().length > 0;
};
