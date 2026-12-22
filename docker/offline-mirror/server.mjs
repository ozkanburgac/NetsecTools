import http from 'http';
import fs from 'fs';
import path from 'path';

const PORT = Number(process.env.PORT || 8088);
const BUNDLE_DIR = process.env.BUNDLE_DIR || '/data/bundles';

const DEFAULT_STIX_BUNDLE = {
  type: 'bundle',
  id: 'bundle--netsec-airgap-2026-q4',
  spec_version: '2.1',
  generated_at: new Date().toISOString(),
  objects: [
    {
      type: 'indicator',
      id: 'indicator--airgap-001',
      name: 'Airgap Mirror: Observed C2 Beacon IP',
      pattern: "[ipv4-addr:value = '203.0.113.88']",
      pattern_type: 'stix',
      confidence: 92,
      labels: ['malicious-activity', 'c2', 'airgap-mirror'],
    },
    {
      type: 'indicator',
      id: 'indicator--airgap-002',
      name: 'Airgap Mirror: Credential Phishing Domain',
      pattern: "[domain-name:value = 'sso-verify-portal.invalid']",
      pattern_type: 'stix',
      confidence: 88,
      labels: ['phishing', 'airgap-mirror'],
    },
    {
      type: 'indicator',
      id: 'indicator--airgap-003',
      name: 'Airgap Mirror: Ransomware Dropper Hash',
      pattern: "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
      pattern_type: 'stix',
      confidence: 95,
      labels: ['malware', 'ransomware', 'airgap-mirror'],
    },
  ],
};

const DEFAULT_CVE_CATALOG = {
  catalog: 'netsec-airgap-cve-mirror',
  updatedAt: new Date().toISOString(),
  advisories: [
    {
      cveId: 'CVE-2024-3094',
      severity: 'Critical',
      cvss: 10.0,
      product: 'xz-utils',
      summary: 'Supply-chain compromise in upstream xz-utils 5.6.0/5.6.1 tarball.',
    },
    {
      cveId: 'CVE-2024-6387',
      severity: 'High',
      cvss: 8.1,
      product: 'OpenSSH',
      summary: 'Signal handler race condition in sshd on glibc-based Linux systems.',
    },
    {
      cveId: 'CVE-2025-21605',
      severity: 'High',
      cvss: 7.5,
      product: 'Redis',
      summary: 'Unauthenticated client output buffer growth leading to DoS.',
    },
  ],
};

function readCustomOrDefault(filename, fallback) {
  try {
    const filePath = path.join(BUNDLE_DIR, filename);
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    }
  } catch {
    // Fall back to bundled snapshot
  }
  return fallback;
}

const server = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.url === '/health') {
    res.writeHead(200);
    res.end(JSON.stringify({ status: 'ok', service: 'netsec-offline-mirror', bundleDir: BUNDLE_DIR }));
    return;
  }
  if (req.url === '/stix/bundle.json') {
    res.writeHead(200);
    res.end(JSON.stringify(readCustomOrDefault('stix-bundle.json', DEFAULT_STIX_BUNDLE)));
    return;
  }
  if (req.url === '/cve/recent.json') {
    res.writeHead(200);
    res.end(JSON.stringify(readCustomOrDefault('cve-catalog.json', DEFAULT_CVE_CATALOG)));
    return;
  }
  res.writeHead(404);
  res.end(JSON.stringify({ error: 'Not found. Available endpoints: /health, /stix/bundle.json, /cve/recent.json' }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[OfflineMirror] Air-gapped CVE & STIX/IOC feed mirror listening on 0.0.0.0:${PORT}`);
});
