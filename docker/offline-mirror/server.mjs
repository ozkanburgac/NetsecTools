import http from 'node:http';

const PORT = Number(process.env.PORT || 8085);

const OFFLINE_CVES = [
  {
    id: 'CVE-2024-5535',
    severity: 'CRITICAL',
    cvss: 9.1,
    package: 'openssl',
    summary: 'OpenSSL SSL_select_next_proto buffer overread in ALPN negotiation',
    fixedVersion: '3.0.14',
  },
  {
    id: 'CVE-2024-3094',
    severity: 'CRITICAL',
    cvss: 10.0,
    package: 'xz-utils',
    summary: 'Supply-chain compromise in xz/liblzma 5.6.0-5.6.1 build artifacts',
    fixedVersion: '5.4.6',
  },
  {
    id: 'CVE-2024-45296',
    severity: 'HIGH',
    cvss: 7.5,
    package: 'path-to-regexp',
    summary: 'Regular expression denial of service via backtracking on malformed paths',
    fixedVersion: '0.1.10',
  },
  {
    id: 'CVE-2024-6387',
    severity: 'HIGH',
    cvss: 8.1,
    package: 'openssh-server',
    summary: 'regreSSHion signal handler race condition in OpenSSH sshd on glibc Linux',
    fixedVersion: '9.8p1',
  },
];

const STIX_BUNDLE = {
  type: 'bundle',
  id: 'bundle--a9b02e70-6a9c-4f21-8854-010203040506',
  spec_version: '2.1',
  objects: [
    {
      type: 'indicator',
      spec_version: '2.1',
      id: 'indicator--11111111-1111-4111-8111-111111111101',
      name: 'Air-Gapped Mirror: Known C2 Infrastructure IP',
      pattern_type: 'stix',
      pattern: "[ipv4-addr:value = '198.51.100.77']",
      confidence: 92,
      labels: ['malicious-activity', 'command-and-control', 'offline-mirror'],
    },
    {
      type: 'indicator',
      spec_version: '2.1',
      id: 'indicator--11111111-1111-4111-8111-111111111102',
      name: 'Air-Gapped Mirror: Credential Phishing Domain',
      pattern_type: 'stix',
      pattern: "[domain-name:value = 'sso-verify-corp.invalid']",
      confidence: 88,
      labels: ['phishing', 'credential-access', 'offline-mirror'],
    },
    {
      type: 'indicator',
      spec_version: '2.1',
      id: 'indicator--11111111-1111-4111-8111-111111111103',
      name: 'Air-Gapped Mirror: Suspicious Dropper SHA-256',
      pattern_type: 'stix',
      pattern: "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
      confidence: 85,
      labels: ['malware', 'dropper', 'offline-mirror'],
    },
    {
      type: 'indicator',
      spec_version: '2.1',
      id: 'indicator--11111111-1111-4111-8111-111111111104',
      name: 'Air-Gapped Mirror: Unauthorized Scanner Subnet Node',
      pattern_type: 'stix',
      pattern: "[ipv4-addr:value = '203.0.113.84']",
      confidence: 80,
      labels: ['reconnaissance', 'scanner', 'offline-mirror'],
    },
  ],
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');

  if (url.pathname === '/health') {
    res.writeHead(200);
    res.end(
      JSON.stringify({
        ok: true,
        service: 'netsec-offline-feed-mirror',
        cveCount: OFFLINE_CVES.length,
        stixObjectCount: STIX_BUNDLE.objects.length,
        updatedAt: new Date().toISOString(),
      })
    );
    return;
  }

  if (url.pathname === '/cves/index.json') {
    res.writeHead(200);
    res.end(JSON.stringify({ schema: 'netsec-offline-cve-v1', items: OFFLINE_CVES }));
    return;
  }

  if (url.pathname === '/stix21/collections/default/objects' || url.pathname === '/taxii2/collections/default/objects') {
    res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
    res.writeHead(200);
    res.end(JSON.stringify(STIX_BUNDLE));
    return;
  }

  res.writeHead(404);
  res.end(JSON.stringify({ error: 'Offline mirror endpoint not found', endpoints: ['/health', '/cves/index.json', '/stix21/collections/default/objects'] }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[Offline Mirror] Serving air-gapped CVE & STIX 2.1 feeds on 0.0.0.0:${PORT}`);
});
