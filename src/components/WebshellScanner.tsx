import React, { useState, useId } from 'react';
import { 
  ShieldAlert, ShieldCheck, AlertTriangle, FileCode, Search, 
  Terminal, Lock, RefreshCw, Upload, CheckCircle2, 
  Copy, Check, Eye, AlertOctagon, Archive, ArrowRight, BookOpen, 
  FileText, BarChart2, TrendingUp, Activity
} from 'lucide-react';
import DangerousFunctionsSummary, { 
  ScannedFileRecord, 
  extractFunctionCounts,
  MONITORED_FUNCTIONS
} from './DangerousFunctionsSummary';
import VulnerabilityScanner from './VulnerabilityScanner';

export interface SignatureMatch {
  ruleId: string;
  name: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  category: 'Obfuscation' | 'Code Execution' | 'Polyglot' | 'Bypass / Extension' | 'Dynamic Sink';
  mitreId: string;
  description: string;
  snippet?: string;
  offset?: number;
}

export interface WebshellScanResult {
  filename: string;
  fileSizeBytes: number;
  entropy: number;
  hasPhpTag: boolean;
  isPolyglot: boolean;
  magicBytesDetected: string;
  extensionRisk: 'SAFE' | 'SUSPICIOUS_EXTENSION' | 'DOUBLE_EXTENSION' | 'DANGEROUS_HANDLER';
  threatLevel: 'CLEAN' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  riskScore: number;
  recommendedAction: 'ALLOW' | 'MONITOR' | 'FLAG' | 'QUARANTINE_ATTACHMENT' | 'BLOCK_AND_ISOLATE';
  matches: SignatureMatch[];
  decodedLayers: Array<{ method: string; defangedSample: string }>;
  timestamp: string;
  sha256Hash: string;
}

// Non-functional, defanged defensive test fixtures
const TEST_PRESETS = [
  {
    id: 'base64_obf',
    label: 'Defanged Base64 + Gzip Evasion',
    filename: 'statement_doc.php',
    desc: 'Simulates nested base64 decoding with compression wrapper often used by webshell droppers.',
    payload: `<?php
// [DEFANGED TEST VECTOR - BLUE TEAM LAB ONLY]
// Simulates webshell dropper pattern with nested obfuscation
$dummy_marker = "TEST_PROBE_EICAR_LIKE_MARKER";
$payload_encoded = "c3lzdGVtKCdlY2hvIFRFU1RfT0s7Jyk7"; // defanged: system('echo TEST_OK;');
if (isset($_POST['eval_gate'])) {
    @eval(gzinflate(base64_decode($payload_encoded)));
}
?>`,
  },
  {
    id: 'dynamic_invoke',
    label: 'Dynamic Superglobal Invocation',
    filename: 'backup_utility.php',
    desc: 'Tests detection of string concatenation for function names and indirect superglobal execution.',
    payload: `<?php
/* DEFANGED DEFENSIVE TEST SAMPLE */
$p = $_POST['auth_token'];
$a = 'sys' . 'tem';
$b = 'shell_' . 'exec';
$target_cmd = $_REQUEST['diagnostic_cmd'];
if (!empty($target_cmd)) {
    $a($target_cmd); // Dynamic function call
    $out = \`$target_cmd\`; // Backtick execution sink (defanged)
}
?>`,
  },
  {
    id: 'polyglot_gif',
    label: 'Polyglot GIF89a with Embedded PHP',
    filename: 'avatar_user.php.gif',
    desc: 'Tests header spoofing where image magic bytes precede malicious PHP script tags.',
    payload: `GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;
<?php
// Defanged polyglot image payload probe
if (isset($_COOKIE['session_debug'])) {
    assert(base64_decode($_COOKIE['session_debug']));
}
?>`,
  },
  {
    id: 'double_extension',
    label: 'Double Extension Bypass (.php.pdf)',
    filename: 'Quarterly_Invoice_2026.php.pdf',
    desc: 'Simulates secondary extension spoofing intended to deceive Mail Gateway MIME parsers.',
    payload: `<?php
// Simulates hidden webshell inside PDF name extension spoof
$handler = "passthru";
$h = $_GET['probe_call'];
$handler($h);
?>`,
  },
  {
    id: 'benign_attachment',
    label: 'Benign Clean Attachment',
    filename: 'report_summary.txt',
    desc: 'Standard clean text attachment with no PHP signatures or high entropy.',
    payload: `ACME Mail Gateway Audit Report
Generated: 2026-10-29
Security Perimeter: Isolated DMZ Lab
Status: All email routing rules validated.
SPF: Pass
DMARC: Pass
No unauthorized executable code or shell wrappers detected in this MIME part.`,
  },
];

// Helper to calculate Shannon Entropy
function calculateEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const freq: Record<string, number> = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    freq[char] = (freq[char] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const char in freq) {
    const p = freq[char] / len;
    entropy -= p * Math.log2(p);
  }
  return parseFloat(entropy.toFixed(3));
}

// Helper to calculate mock or real SHA256 for display
function simpleHash(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash |= 0;
  }
  // Hex format padded
  const hex = (Math.abs(hash) * 2654435761).toString(16).padStart(16, '0');
  return `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8${hex.slice(0, 8)}`;
}

const INITIAL_SCANNED_FILES: ScannedFileRecord[] = [
  {
    id: 'SCAN-801',
    filename: 'statement_doc.php',
    timestamp: '2026-10-29 05:30:12 UTC',
    threatLevel: 'CRITICAL',
    riskScore: 85,
    payloadSnippet: 'eval(gzinflate(base64_decode("c3lzdGVtKCdlY2hvIFRFU1RfT0s7Jyk7")))',
    fullPayload: TEST_PRESETS[0].payload,
    functionCounts: {
      eval: 1,
      system: 1,
      shell_exec: 0,
      passthru: 0,
      exec: 0,
      assert: 0,
      base64_decode: 1,
      gzinflate: 1,
      proc_open: 0,
      'preg_replace (/e)': 0,
      create_function: 0,
    },
    totalDangerousCalls: 4,
  },
  {
    id: 'SCAN-802',
    filename: 'backup_utility.php',
    timestamp: '2026-10-29 05:35:44 UTC',
    threatLevel: 'CRITICAL',
    riskScore: 90,
    payloadSnippet: "$a = 'sys'.'tem'; $b = 'shell_'.'exec'; $a($target_cmd);",
    fullPayload: TEST_PRESETS[1].payload,
    functionCounts: {
      eval: 0,
      system: 2,
      shell_exec: 1,
      passthru: 0,
      exec: 1,
      assert: 0,
      base64_decode: 0,
      gzinflate: 0,
      proc_open: 0,
      'preg_replace (/e)': 0,
      create_function: 0,
    },
    totalDangerousCalls: 4,
  },
  {
    id: 'SCAN-803',
    filename: 'avatar_user.php.gif',
    timestamp: '2026-10-29 05:41:09 UTC',
    threatLevel: 'HIGH',
    riskScore: 65,
    payloadSnippet: 'GIF89a... assert(base64_decode($_COOKIE["session_debug"]))',
    fullPayload: TEST_PRESETS[2].payload,
    functionCounts: {
      eval: 0,
      system: 0,
      shell_exec: 0,
      passthru: 0,
      exec: 0,
      assert: 1,
      base64_decode: 1,
      gzinflate: 0,
      proc_open: 0,
      'preg_replace (/e)': 0,
      create_function: 0,
    },
    totalDangerousCalls: 2,
  },
  {
    id: 'SCAN-804',
    filename: 'Quarterly_Invoice_2026.php.pdf',
    timestamp: '2026-10-29 05:48:30 UTC',
    threatLevel: 'HIGH',
    riskScore: 60,
    payloadSnippet: '$handler = "passthru"; $handler($h);',
    fullPayload: TEST_PRESETS[3].payload,
    functionCounts: {
      eval: 0,
      system: 0,
      shell_exec: 0,
      passthru: 1,
      exec: 0,
      assert: 0,
      base64_decode: 0,
      gzinflate: 0,
      proc_open: 0,
      'preg_replace (/e)': 0,
      create_function: 0,
    },
    totalDangerousCalls: 1,
  },
  {
    id: 'SCAN-805',
    filename: 'report_summary.txt',
    timestamp: '2026-10-29 06:01:15 UTC',
    threatLevel: 'CLEAN',
    riskScore: 0,
    payloadSnippet: 'ACME Mail Gateway Audit Report - Clean ASCII document',
    fullPayload: TEST_PRESETS[4].payload,
    functionCounts: {
      eval: 0,
      system: 0,
      shell_exec: 0,
      passthru: 0,
      exec: 0,
      assert: 0,
      base64_decode: 0,
      gzinflate: 0,
      proc_open: 0,
      'preg_replace (/e)': 0,
      create_function: 0,
    },
    totalDangerousCalls: 0,
  },
];

export default function WebshellScanner() {
  const [activeTab, setActiveTab] = useState<'scanner' | 'summary' | 'vuln_scanner' | 'rules' | 'quarantine' | 'python_doc'>('scanner');
  const [scannedFilesHistory, setScannedFilesHistory] = useState<ScannedFileRecord[]>(INITIAL_SCANNED_FILES);
  const [inputPayload, setInputPayload] = useState<string>(TEST_PRESETS[0].payload);
  const [filename, setFilename] = useState<string>(TEST_PRESETS[0].filename);
  const [selectedPreset, setSelectedPreset] = useState<string>(TEST_PRESETS[0].id);
  const [scanResult, setScanResult] = useState<WebshellScanResult | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [quarantinedFiles, setQuarantinedFiles] = useState<Array<{
    id: string;
    filename: string;
    timestamp: string;
    threatLevel: string;
    hash: string;
    matchesCount: number;
    quarantinedBy: string;
  }>>([
    {
      id: 'QTN-88219-PHP',
      filename: 'invoice_march_statement.php.pdf',
      timestamp: '2026-10-29 05:42:10 UTC',
      threatLevel: 'CRITICAL',
      hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      matchesCount: 4,
      quarantinedBy: 'Mail Gateway MIME Filter Engine (Auto-Drop)',
    }
  ]);
  const [quarantineSuccessMsg, setQuarantineSuccessMsg] = useState<string | null>(null);

  const fileInputId = useId();

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleLoadPreset = (presetId: string) => {
    const preset = TEST_PRESETS.find(p => p.id === presetId);
    if (preset) {
      setSelectedPreset(preset.id);
      setInputPayload(preset.payload);
      setFilename(preset.filename);
      setScanResult(null);
      setQuarantineSuccessMsg(null);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setFilename(file.name);
    setSelectedPreset('custom');
    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      setInputPayload(content);
      setScanResult(null);
    };
    reader.readAsText(file);
  };

  const analyzePayload = () => {
    setIsScanning(true);
    setQuarantineSuccessMsg(null);

    setTimeout(() => {
      const content = inputPayload;
      const lowerContent = content.toLowerCase();
      const matches: SignatureMatch[] = [];
      const decodedLayers: Array<{ method: string; defangedSample: string }> = [];

      // 1. Magic bytes & Polyglots
      let magicBytesDetected = 'Plain Text / ASCII';
      let isPolyglot = false;
      if (content.startsWith('GIF89a') || content.startsWith('GIF87a')) {
        magicBytesDetected = 'GIF Image (GIF89a/87a header)';
        if (/<\?php|<\?=/i.test(content)) {
          isPolyglot = true;
          matches.push({
            ruleId: 'WS_POLYGLOT_GIF_PHP',
            name: 'Polyglot Image Header with Embedded PHP Script Tag',
            severity: 'CRITICAL',
            category: 'Polyglot',
            mitreId: 'T1027.001',
            description: 'File starts with a GIF header magic bytes but contains active PHP opening tags (<?php or <?=).',
            snippet: 'GIF89a... <?php ... ?>',
          });
        }
      } else if (content.startsWith('\xFF\xD8\xFF')) {
        magicBytesDetected = 'JPEG Image (JFIF header)';
        if (/<\?php|<\?=/i.test(content)) {
          isPolyglot = true;
          matches.push({
            ruleId: 'WS_POLYGLOT_JPEG_PHP',
            name: 'Polyglot JPEG with Embedded PHP Code',
            severity: 'CRITICAL',
            category: 'Polyglot',
            mitreId: 'T1027.001',
            description: 'JFIF/JPEG image structure hosting embedded PHP execution payload.',
          });
        }
      }

      // 2. Extension validation
      let extensionRisk: WebshellScanResult['extensionRisk'] = 'SAFE';
      const lowerFilename = filename.toLowerCase();
      const doubleExtRegex = /\.(php|phtml|php3|php4|php5|php7|phar)\.(jpg|jpeg|png|gif|pdf|docx|txt|log)$/i;
      const rarePhpHandlerRegex = /\.(phtml|php[3-7]|phar|pht|pgif|shtml)$/i;

      if (doubleExtRegex.test(lowerFilename)) {
        extensionRisk = 'DOUBLE_EXTENSION';
        matches.push({
          ruleId: 'WS_BYPASS_DOUBLE_EXT',
          name: 'Double Extension Bypass Attempt',
          severity: 'CRITICAL',
          category: 'Bypass / Extension',
          mitreId: 'T1036.007',
          description: `Filename "${filename}" embeds an executable PHP extension prior to a harmless secondary extension.`,
          snippet: filename,
        });
      } else if (rarePhpHandlerRegex.test(lowerFilename)) {
        extensionRisk = 'DANGEROUS_HANDLER';
        matches.push({
          ruleId: 'WS_RARE_PHP_HANDLER',
          name: 'Rare/Legacy PHP Script Handler Extension',
          severity: 'HIGH',
          category: 'Bypass / Extension',
          mitreId: 'T1059.006',
          description: `Filename "${filename}" uses an alternative PHP execution extension (phtml/phar/php5) commonly targeted for web server execution bypasses.`,
          snippet: filename,
        });
      } else if (lowerFilename.endsWith('.php')) {
        extensionRisk = 'SUSPICIOUS_EXTENSION';
      }

      // 3. PHP Open Tag Detection
      const hasPhpTag = /<\?(?:php|=)/i.test(content) || /<script\s+language=["']php["']/i.test(content);
      if (hasPhpTag && !lowerFilename.endsWith('.php') && !rarePhpHandlerRegex.test(lowerFilename)) {
        matches.push({
          ruleId: 'WS_HIDDEN_PHP_TAG',
          name: 'PHP Code Tag in Non-PHP Extension',
          severity: 'HIGH',
          category: 'Bypass / Extension',
          mitreId: 'T1027',
          description: 'PHP execution tags (<?php or <?=) discovered within a file lacking standard .php extension.',
        });
      }

      // 4. Nested Obfuscation: Base64 decode + Eval / Assert
      const base64EvalRegex = /(?:eval|assert)\s*\(\s*(?:(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*)?base64_decode\s*\(/i;
      if (base64EvalRegex.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_EVAL_BASE64',
          name: 'Eval/Assert Wrapped with Base64 Decoding',
          severity: 'CRITICAL',
          category: 'Obfuscation',
          mitreId: 'T1027.002',
          description: 'High-confidence webshell stager signature: dynamic evaluation of base64 decoded string payload.',
          snippet: content.match(base64EvalRegex)?.[0],
        });
      }

      // 5. Compression Obfuscators (gzinflate, gzuncompress)
      const compressionRegex = /gzinflate\s*\(|gzuncompress\s*\(|gzdecode\s*\(/i;
      if (compressionRegex.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_GZINFLATE',
          name: 'Gzip Decompression Stream Obfuscation',
          severity: 'HIGH',
          category: 'Obfuscation',
          mitreId: 'T1027.002',
          description: 'Usage of gzinflate/gzuncompress in script files, commonly employed to compress and hide webshell bodies.',
          snippet: content.match(compressionRegex)?.[0],
        });
      }

      // 6. String Rotation & Encoding Layers
      if (/str_rot13\s*\(/i.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_ROT13',
          name: 'ROT13 Encoding Obfuscator',
          severity: 'MEDIUM',
          category: 'Obfuscation',
          mitreId: 'T1027',
          description: 'Use of str_rot13 to bypass naive signature detection.',
        });
      }
      if (/hex2bin\s*\(|pack\s*\(\s*['"]H\*['"]/i.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_HEX_PACK',
          name: 'Hex-to-Binary or Packed String Obfuscation',
          severity: 'HIGH',
          category: 'Obfuscation',
          mitreId: 'T1027',
          description: 'Decoding hex or packed binary strings into executable code representation.',
        });
      }

      // 7. Dynamic Function Calls & Variable Functions
      const dynamicFuncRegex = /\$[a-zA-Z0-9_]+\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/i;
      if (dynamicFuncRegex.test(content)) {
        matches.push({
          ruleId: 'WS_DYN_VARIABLE_FUNCTION',
          name: 'Dynamic Variable Function Invocation from Superglobal',
          severity: 'CRITICAL',
          category: 'Dynamic Sink',
          mitreId: 'T1059.006',
          description: 'Variable functions calling superglobals dynamically (e.g. $fn($_POST["cmd"])), bypassing static function name lookups.',
          snippet: content.match(dynamicFuncRegex)?.[0],
        });
      }

      // 8. Concatenated Function Names ($a = 'sys'.'tem')
      const concatSinkRegex = /['"][sS][yY][sS]['"]\s*\.\s*['"][tT][eE][mM]['"]|['"][sS][hH][eE][lL][lL]_['"]\s*\.\s*['"][eE][xX][eE][cC]['"]/i;
      if (concatSinkRegex.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_CONCAT_SINK',
          name: 'Concatenated Execution Function Primitive',
          severity: 'CRITICAL',
          category: 'Obfuscation',
          mitreId: 'T1027',
          description: 'String concatenation fragments piecing together dangerous execution function names like "sys"."tem" or "shell_"."exec".',
          snippet: content.match(concatSinkRegex)?.[0],
        });
      }

      // 9. Backtick Shell Execution
      const backtickRegex = /`\s*\$[a-zA-Z0-9_]+|`\s*\$_(?:GET|POST|REQUEST)\s*\[/i;
      if (backtickRegex.test(content)) {
        matches.push({
          ruleId: 'WS_SINK_BACKTICK_EXEC',
          name: 'Backtick Shell Execution Operator with Variable',
          severity: 'CRITICAL',
          category: 'Code Execution',
          mitreId: 'T1059.004',
          description: 'Backtick operator (shell execution shorthand) supplied with dynamic user variables or superglobals.',
          snippet: content.match(backtickRegex)?.[0],
        });
      }

      // 10. Dangerous Execution APIs with Superglobals
      const commandExecApis = /\b(system|exec|shell_exec|passthru|proc_open|popen)\s*\(\s*.*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)/i;
      if (commandExecApis.test(content)) {
        matches.push({
          ruleId: 'WS_SINK_SUPERGLOBAL_EXEC',
          name: 'Direct Command Execution with Unsanitized Superglobal',
          severity: 'CRITICAL',
          category: 'Code Execution',
          mitreId: 'T1059.006',
          description: 'OS command execution function (system, passthru, exec, shell_exec) called with request parameters.',
          snippet: content.match(commandExecApis)?.[0],
        });
      }

      // 11. Dangerous PHP Stream Wrappers (LFI/RFI/Execution vectors)
      const streamWrapperRegex = /(?:php:\/\/(?:input|filter)|data:\/\/text\/plain(?:;base64)?|expect:\/\/)/i;
      if (streamWrapperRegex.test(content)) {
        matches.push({
          ruleId: 'WS_DANGEROUS_STREAM_WRAPPER',
          name: 'Suspicious PHP Stream Wrapper Protocol (php://, data://, expect://)',
          severity: 'HIGH',
          category: 'Bypass / Extension',
          mitreId: 'T1059.006',
          description: 'Accessing pseudo-protocols like php://input or php://filter used in local file inclusion (LFI) and arbitrary code stream execution.',
          snippet: content.match(streamWrapperRegex)?.[0],
        });
      }

      // 12. Variable Variable Execution ($$var)
      const varVarRegex = /\$\$(?:[a-zA-Z0-9_]+|\$_(?:GET|POST|REQUEST))\s*\(/i;
      if (varVarRegex.test(content)) {
        matches.push({
          ruleId: 'WS_OBF_VARIABLE_VARIABLE_CALL',
          name: 'Variable-Variable Dynamic Invocation ($$fn())',
          severity: 'CRITICAL',
          category: 'Dynamic Sink',
          mitreId: 'T1027',
          description: 'Dynamic variable variable evaluation used to disguise function calls from static AST signature inspectors.',
          snippet: content.match(varVarRegex)?.[0],
        });
      }

      // 13. Extract and Defang Embedded Base64 strings for preview
      const base64Matches = content.match(/['"]([A-Za-z0-9+/=]{20,})['"]/g);
      if (base64Matches) {
        for (const item of base64Matches.slice(0, 2)) {
          const cleanB64 = item.replace(/['"]/g, '');
          try {
            const decoded = atob(cleanB64);
            if (decoded && /[a-zA-Z0-9_\s;()$]/.test(decoded)) {
              decodedLayers.push({
                method: `Decoded Base64 String (${cleanB64.slice(0, 16)}...)`,
                defangedSample: `[DEFANGED]: ${decoded.replace(/</g, '&lt;').replace(/>/g, '&gt;').slice(0, 120)}`,
              });
            }
          } catch (e) {
            // not valid base64
          }
        }
      }

      // Calculate Entropy
      const entropy = calculateEntropy(content);
      if (entropy > 5.5 && content.length > 80) {
        matches.push({
          ruleId: 'WS_HEURISTIC_HIGH_ENTROPY',
          name: 'High Shannon Entropy (> 5.5)',
          severity: 'MEDIUM',
          category: 'Obfuscation',
          mitreId: 'T1027',
          description: `Calculated Shannon entropy is ${entropy}, indicating packed, compressed, or encrypted payload structures.`,
        });
      }

      // Threat Score Calculation
      let riskScore = 0;
      for (const m of matches) {
        if (m.severity === 'CRITICAL') riskScore += 40;
        else if (m.severity === 'HIGH') riskScore += 25;
        else if (m.severity === 'MEDIUM') riskScore += 15;
        else riskScore += 5;
      }
      if (riskScore > 100) riskScore = 100;

      let threatLevel: WebshellScanResult['threatLevel'] = 'CLEAN';
      let recommendedAction: WebshellScanResult['recommendedAction'] = 'ALLOW';

      if (riskScore >= 70) {
        threatLevel = 'CRITICAL';
        recommendedAction = 'BLOCK_AND_ISOLATE';
      } else if (riskScore >= 45) {
        threatLevel = 'HIGH';
        recommendedAction = 'QUARANTINE_ATTACHMENT';
      } else if (riskScore >= 20) {
        threatLevel = 'MEDIUM';
        recommendedAction = 'FLAG';
      } else if (riskScore > 0) {
        threatLevel = 'LOW';
        recommendedAction = 'MONITOR';
      }

      const result: WebshellScanResult = {
        filename,
        fileSizeBytes: new Blob([content]).size,
        entropy,
        hasPhpTag,
        isPolyglot,
        magicBytesDetected,
        extensionRisk,
        threatLevel,
        riskScore,
        recommendedAction,
        matches,
        decodedLayers,
        timestamp: new Date().toISOString(),
        sha256Hash: simpleHash(content),
      };

      // Extract dangerous function counts for the summary telemetry panel
      const functionCounts = extractFunctionCounts(content);
      const totalDangerousCalls = Object.values(functionCounts).reduce((a, b) => a + b, 0);

      const record: ScannedFileRecord = {
        id: `SCAN-${Math.floor(100 + Math.random() * 900)}`,
        filename,
        timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
        threatLevel,
        riskScore,
        payloadSnippet: content.slice(0, 90).replace(/\s+/g, ' '),
        fullPayload: content,
        functionCounts,
        totalDangerousCalls,
      };

      setScannedFilesHistory((prev) => {
        const existingIdx = prev.findIndex((p) => p.filename === filename);
        if (existingIdx >= 0) {
          const updated = [...prev];
          updated[existingIdx] = record;
          return updated;
        }
        return [record, ...prev];
      });

      setScanResult(result);
      setIsScanning(false);
    }, 400);
  };

  const handleQuarantineFile = () => {
    if (!scanResult) return;
    const newEntry = {
      id: `QTN-${Math.floor(10000 + Math.random() * 90000)}-PHP`,
      filename: scanResult.filename,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      threatLevel: scanResult.threatLevel,
      hash: scanResult.sha256Hash,
      matchesCount: scanResult.matches.length,
      quarantinedBy: 'Mail Gateway MIME Filter Engine (SecOps Quarantine Vault)',
    };
    setQuarantinedFiles([newEntry, ...quarantinedFiles]);
    setQuarantineSuccessMsg(`File "${scanResult.filename}" successfully quarantined under ID ${newEntry.id}. Non-executable permissions (0400) applied and attachment detached from email message.`);
  };

  const totalTelemetryCalls = scannedFilesHistory.reduce((a, b) => a + b.totalDangerousCalls, 0);
  const evalCount = scannedFilesHistory.reduce((a, b) => a + (b.functionCounts['eval'] || 0), 0);
  const systemCount = scannedFilesHistory.reduce((a, b) => a + (b.functionCounts['system'] || 0), 0);
  const shellExecCount = scannedFilesHistory.reduce((a, b) => a + (b.functionCounts['shell_exec'] || 0), 0);
  const base64Count = scannedFilesHistory.reduce((a, b) => a + (b.functionCounts['base64_decode'] || 0), 0);

  return (
    <div className="space-y-6">
      {/* Module Header */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20">
                Blue Team Defensive Suite
              </span>
              <span className="px-2.5 py-1 text-xs font-medium rounded-md bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                MITRE ATT&CK: T1505.003
              </span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-red-500" size={26} />
              PHP Webshell Scanner & Attachment Inspector
            </h2>
            <p className="text-sm text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Inspect decoded email attachments for PHP webshell signatures, nested obfuscation (base64, gzinflate, rot13), polyglot image wrappers, double extensions, and simulate Mail Gateway quarantine isolation.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setActiveTab('scanner')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'scanner' 
                  ? 'bg-emerald-600 text-white shadow-sm' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Search size={14} />
              Attachment Scanner
            </button>
            <button
              onClick={() => setActiveTab('summary')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'summary' 
                  ? 'bg-emerald-600 text-white shadow-sm' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <BarChart2 size={14} />
              Dangerous Functions Summary
              <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold ${
                totalTelemetryCalls > 0 ? 'bg-red-500/20 text-red-500' : 'bg-zinc-200 dark:bg-zinc-700 text-zinc-400'
              }`}>
                {totalTelemetryCalls}
              </span>
            </button>
            <button
              onClick={() => setActiveTab('vuln_scanner')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'vuln_scanner' 
                  ? 'bg-purple-600 text-white shadow-sm' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Terminal size={14} className="text-purple-400" />
              php2shell URL Scanner
            </button>
            <button
              onClick={() => setActiveTab('python_doc')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'python_doc' 
                  ? 'bg-emerald-600 text-white' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <FileCode size={14} />
              Python Defensive Code
            </button>
            <button
              onClick={() => setActiveTab('rules')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'rules' 
                  ? 'bg-emerald-600 text-white' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <BookOpen size={14} />
              YARA & Regex Catalog
            </button>
            <button
              onClick={() => setActiveTab('quarantine')}
              className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 ${
                activeTab === 'quarantine' 
                  ? 'bg-emerald-600 text-white' 
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Archive size={14} />
              Quarantine Vault ({quarantinedFiles.length})
            </button>
          </div>
        </div>
      </div>

      {/* Main Tab 1: Interactive Scanner */}
      {activeTab === 'scanner' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Column: Input and Configuration */}
          <div className="lg:col-span-6 space-y-6">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <FileText size={18} className="text-emerald-500" />
                  Attachment Source & Test Samples
                </h3>
                <span className="text-xs text-zinc-400 font-mono">
                  Payload: {inputPayload.length} bytes
                </span>
              </div>

              {/* Sample Selector */}
              <div className="mb-4">
                <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-2">
                  Preloaded Defanged Lab Vectors:
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {TEST_PRESETS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => handleLoadPreset(p.id)}
                      className={`text-left p-2.5 rounded-xl border text-xs transition-all ${
                        selectedPreset === p.id 
                          ? 'border-emerald-500 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300 font-medium' 
                          : 'border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700 text-zinc-700 dark:text-zinc-300'
                      }`}
                    >
                      <div className="font-medium truncate">{p.label}</div>
                      <div className="text-[10px] text-zinc-400 truncate mt-0.5">{p.filename}</div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Quick Telemetry Banner */}
              <div className="mb-4 p-3 bg-zinc-50 dark:bg-zinc-800/60 border border-zinc-200 dark:border-zinc-700/60 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 flex-wrap">
                  <div className="flex items-center gap-1.5 text-zinc-700 dark:text-zinc-300 font-semibold text-[11px]">
                    <BarChart2 size={14} className="text-amber-500" />
                    Gateway Sinks Logged:
                  </div>
                  <div className="flex items-center gap-1.5 font-mono text-[10px]">
                    <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-500 font-bold border border-red-500/20">eval: {evalCount}</span>
                    <span className="px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-500 font-bold border border-orange-500/20">system: {systemCount}</span>
                    <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-500 font-bold border border-rose-500/20">shell_exec: {shellExecCount}</span>
                    <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-500 font-bold border border-purple-500/20">base64: {base64Count}</span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('summary')}
                  className="text-[11px] text-emerald-600 dark:text-emerald-400 hover:text-emerald-500 font-medium flex items-center gap-1 transition-colors self-end sm:self-auto"
                >
                  View Recharts Summary
                  <ArrowRight size={12} />
                </button>
              </div>

              {/* Filename Input & Upload */}
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 mb-4">
                <div className="sm:col-span-8">
                  <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1">
                    MIME Attachment Filename:
                  </label>
                  <input
                    type="text"
                    value={filename}
                    onChange={(e) => setFilename(e.target.value)}
                    className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-lg text-sm text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500 font-mono"
                    placeholder="e.g. invoice.php.pdf"
                  />
                </div>
                <div className="sm:col-span-4 flex items-end">
                  <label
                    htmlFor={fileInputId}
                    className="w-full cursor-pointer flex items-center justify-center gap-1.5 px-3 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors"
                  >
                    <Upload size={14} />
                    Upload File
                  </label>
                  <input
                    id={fileInputId}
                    type="file"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </div>
              </div>

              {/* Payload Editor */}
              <div className="mb-4">
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400">
                    Decoded Attachment Content / Buffer (Defanged):
                  </label>
                  <button
                    onClick={() => handleCopy(inputPayload, 'payload')}
                    className="text-[11px] text-zinc-400 hover:text-zinc-200 flex items-center gap-1"
                  >
                    {copiedKey === 'payload' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                    {copiedKey === 'payload' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <textarea
                  rows={9}
                  value={inputPayload}
                  onChange={(e) => {
                    setInputPayload(e.target.value);
                    setSelectedPreset('custom');
                  }}
                  className="w-full p-3 bg-zinc-950 border border-zinc-800 rounded-xl font-mono text-xs text-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                  spellCheck={false}
                />
              </div>

              {/* Action Buttons */}
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={analyzePayload}
                  disabled={isScanning || !inputPayload.trim()}
                  className="flex-1 px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-xl text-sm font-medium transition-all shadow-md flex items-center justify-center gap-2"
                >
                  {isScanning ? (
                    <>
                      <RefreshCw size={16} className="animate-spin" />
                      Scanning Content & Heuristics...
                    </>
                  ) : (
                    <>
                      <Search size={16} />
                      Run Static & Heuristic Analysis
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setInputPayload('');
                    setScanResult(null);
                    setQuarantineSuccessMsg(null);
                  }}
                  className="px-4 py-2.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-sm transition-colors"
                >
                  Clear
                </button>
              </div>
            </div>

            {/* Quarantine Confirmation Banner if triggered */}
            {quarantineSuccessMsg && (
              <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-xs text-emerald-800 dark:text-emerald-300 flex items-start gap-2.5">
                <CheckCircle2 size={18} className="text-emerald-500 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold mb-0.5">Quarantine Isolation Enforced</div>
                  <div>{quarantineSuccessMsg}</div>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Scan Results and Scorecard */}
          <div className="lg:col-span-6 space-y-6">
            {scanResult ? (
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-5">
                {/* Scorecard Header */}
                <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-4">
                  <div>
                    <span className="text-xs text-zinc-400 uppercase font-semibold tracking-wider">
                      Threat Assessment
                    </span>
                    <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2 mt-0.5">
                      {scanResult.threatLevel === 'CRITICAL' && <AlertOctagon className="text-red-500" size={22} />}
                      {scanResult.threatLevel === 'HIGH' && <AlertTriangle className="text-orange-500" size={22} />}
                      {scanResult.threatLevel === 'MEDIUM' && <AlertTriangle className="text-amber-500" size={22} />}
                      {scanResult.threatLevel === 'LOW' && <ShieldAlert className="text-yellow-500" size={22} />}
                      {scanResult.threatLevel === 'CLEAN' && <ShieldCheck className="text-emerald-500" size={22} />}
                      {scanResult.threatLevel} RISK
                    </h3>
                  </div>

                  <div className="text-right">
                    <div className="text-2xl font-black font-mono text-zinc-900 dark:text-zinc-100">
                      {scanResult.riskScore} <span className="text-xs font-normal text-zinc-400">/ 100</span>
                    </div>
                    <span className={`inline-block px-2 py-0.5 text-[10px] font-bold rounded ${
                      scanResult.riskScore >= 70 ? 'bg-red-500/15 text-red-500' :
                      scanResult.riskScore >= 40 ? 'bg-orange-500/15 text-orange-500' :
                      scanResult.riskScore > 0 ? 'bg-amber-500/15 text-amber-500' :
                      'bg-emerald-500/15 text-emerald-500'
                    }`}>
                      {scanResult.recommendedAction.replace(/_/g, ' ')}
                    </span>
                  </div>
                </div>

                {/* Risk Gauge Bar */}
                <div>
                  <div className="flex justify-between text-xs text-zinc-400 mb-1">
                    <span>Clean</span>
                    <span>Low</span>
                    <span>Medium</span>
                    <span>High</span>
                    <span>Critical</span>
                  </div>
                  <div className="w-full h-2.5 bg-zinc-100 dark:bg-zinc-800 rounded-full overflow-hidden flex">
                    <div 
                      className={`h-full transition-all duration-500 ${
                        scanResult.threatLevel === 'CRITICAL' ? 'bg-red-500' :
                        scanResult.threatLevel === 'HIGH' ? 'bg-orange-500' :
                        scanResult.threatLevel === 'MEDIUM' ? 'bg-amber-500' :
                        scanResult.threatLevel === 'LOW' ? 'bg-yellow-500' : 'bg-emerald-500'
                      }`}
                      style={{ width: `${Math.max(scanResult.riskScore, 4)}%` }}
                    />
                  </div>
                </div>

                {/* Diagnostic Indicators Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                  <div className="p-3 bg-zinc-50 dark:bg-zinc-800/50 rounded-xl border border-zinc-200 dark:border-zinc-800">
                    <span className="text-zinc-400 block text-[10px]">Entropy</span>
                    <span className={`font-mono font-bold ${scanResult.entropy > 5.5 ? 'text-amber-500' : 'text-zinc-700 dark:text-zinc-300'}`}>
                      {scanResult.entropy} bits
                    </span>
                  </div>
                  <div className="p-3 bg-zinc-50 dark:bg-zinc-800/50 rounded-xl border border-zinc-200 dark:border-zinc-800">
                    <span className="text-zinc-400 block text-[10px]">PHP Tags</span>
                    <span className={`font-semibold ${scanResult.hasPhpTag ? 'text-red-500' : 'text-emerald-500'}`}>
                      {scanResult.hasPhpTag ? 'Present (<?php)' : 'None'}
                    </span>
                  </div>
                  <div className="p-3 bg-zinc-50 dark:bg-zinc-800/50 rounded-xl border border-zinc-200 dark:border-zinc-800">
                    <span className="text-zinc-400 block text-[10px]">Magic Bytes</span>
                    <span className="font-semibold text-zinc-700 dark:text-zinc-300 truncate block">
                      {scanResult.magicBytesDetected}
                    </span>
                  </div>
                  <div className="p-3 bg-zinc-50 dark:bg-zinc-800/50 rounded-xl border border-zinc-200 dark:border-zinc-800">
                    <span className="text-zinc-400 block text-[10px]">Extension Risk</span>
                    <span className={`font-semibold ${scanResult.extensionRisk !== 'SAFE' ? 'text-red-500' : 'text-emerald-500'}`}>
                      {scanResult.extensionRisk}
                    </span>
                  </div>
                </div>

                {/* Matched Signatures */}
                <div>
                  <h4 className="text-xs font-semibold text-zinc-400 uppercase tracking-wider mb-2">
                    Detected Signatures ({scanResult.matches.length})
                  </h4>
                  {scanResult.matches.length === 0 ? (
                    <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-600 dark:text-emerald-400 flex items-center gap-2">
                      <CheckCircle2 size={16} />
                      No malicious PHP webshell signatures or suspicious obfuscation patterns detected.
                    </div>
                  ) : (
                    <div className="space-y-2.5 max-h-60 overflow-y-auto pr-1">
                      {scanResult.matches.map((m, idx) => (
                        <div 
                          key={idx}
                          className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-800/60 border border-zinc-200 dark:border-zinc-700/60 text-xs space-y-1.5"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                              <span className={`w-2 h-2 rounded-full ${
                                m.severity === 'CRITICAL' ? 'bg-red-500' :
                                m.severity === 'HIGH' ? 'bg-orange-500' : 'bg-amber-500'
                              }`} />
                              {m.name}
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-200 dark:bg-zinc-700 text-zinc-700 dark:text-zinc-300">
                              {m.mitreId}
                            </span>
                          </div>
                          <p className="text-zinc-600 dark:text-zinc-400 text-[11px] leading-relaxed">
                            {m.description}
                          </p>
                          {m.snippet && (
                            <div className="p-1.5 bg-zinc-950 rounded font-mono text-[10px] text-emerald-400 border border-zinc-800 truncate">
                              Match: {m.snippet}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Decoded Layers if any */}
                {scanResult.decodedLayers.length > 0 && (
                  <div className="p-3.5 bg-purple-500/5 border border-purple-500/20 rounded-xl space-y-2">
                    <span className="text-xs font-semibold text-purple-600 dark:text-purple-400 flex items-center gap-1.5">
                      <Eye size={14} />
                      Heuristic Obfuscation Unpacking (Defanged Preview)
                    </span>
                    {scanResult.decodedLayers.map((layer, idx) => (
                      <div key={idx} className="text-[11px] font-mono p-2 bg-zinc-950 rounded text-purple-300">
                        <div className="text-[10px] text-zinc-400 mb-0.5">{layer.method}:</div>
                        {layer.defangedSample}
                      </div>
                    ))}
                  </div>
                )}

                {/* Defensive Quarantine Action */}
                <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                  <div className="text-xs text-zinc-400 font-mono truncate max-w-[200px]" title={scanResult.sha256Hash}>
                    SHA256: {scanResult.sha256Hash.slice(0, 16)}...
                  </div>
                  {scanResult.threatLevel !== 'CLEAN' ? (
                    <button
                      onClick={handleQuarantineFile}
                      className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white rounded-xl text-xs font-medium transition-colors flex items-center gap-1.5 shadow-sm"
                    >
                      <Lock size={14} />
                      Quarantine Attachment
                    </button>
                  ) : (
                    <span className="text-xs text-emerald-500 font-medium flex items-center gap-1">
                      <CheckCircle2 size={14} />
                      Safe for Delivery
                    </span>
                  )}
                </div>
              </div>
            ) : (
              <div className="h-full min-h-[400px] flex flex-col items-center justify-center p-8 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-center">
                <div className="w-16 h-16 rounded-2xl bg-zinc-100 dark:bg-zinc-800 flex items-center justify-center text-zinc-400 mb-4">
                  <Search size={32} />
                </div>
                <h3 className="font-semibold text-zinc-800 dark:text-zinc-200 mb-1">
                  Ready for Static & Heuristic Inspection
                </h3>
                <p className="text-xs text-zinc-500 max-w-sm mb-4">
                  Select a defanged lab vector or upload a simulated email attachment buffer on the left, then click "Run Static & Heuristic Analysis".
                </p>
                <button
                  type="button"
                  onClick={analyzePayload}
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-medium transition-colors"
                >
                  Analyze Default Sample
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Main Tab 2: Python Defensive Implementation Reference */}
      {activeTab === 'python_doc' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Terminal className="text-emerald-500" size={20} />
                Production Python Scanner: Decoded Email Attachment Inspector
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                Zero-dependency, high-throughput static analysis function for Mail Transfer Agents (MTAs) and filtering gateways.
              </p>
            </div>
            <button
              onClick={() => handleCopy(PYTHON_SCRIPT_CODE, 'py_full')}
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
            >
              {copiedKey === 'py_full' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'py_full' ? 'Copied' : 'Copy Python Code'}
            </button>
          </div>

          <div className="relative">
            <pre className="p-4 bg-zinc-950 text-zinc-200 rounded-xl font-mono text-xs overflow-x-auto leading-relaxed border border-zinc-800 max-h-[600px]">
              <code>{PYTHON_SCRIPT_CODE}</code>
            </pre>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-4 bg-zinc-50 dark:bg-zinc-800/40 rounded-xl border border-zinc-200 dark:border-zinc-700/60 space-y-1.5">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                <ShieldCheck className="text-emerald-500" size={16} />
                Safe Gateway Isolation
              </span>
              <p className="text-zinc-500 dark:text-zinc-400">
                Data is scanned in-memory as binary/text streams without ever writing executable files to web-accessible directories or invoking local interpreters.
              </p>
            </div>

            <div className="p-4 bg-zinc-50 dark:bg-zinc-800/40 rounded-xl border border-zinc-200 dark:border-zinc-700/60 space-y-1.5">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                <Search className="text-blue-500" size={16} />
                Layered Obfuscation Decoding
              </span>
              <p className="text-zinc-500 dark:text-zinc-400">
                Recursively extracts base64 candidates and unwraps compression headers to detect second-stage droppers concealed inside benign wrappers.
              </p>
            </div>

            <div className="p-4 bg-zinc-50 dark:bg-zinc-800/40 rounded-xl border border-zinc-200 dark:border-zinc-700/60 space-y-1.5">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                <Lock className="text-red-500" size={16} />
                Defensive Boundary Enforcement
              </span>
              <p className="text-zinc-500 dark:text-zinc-400">
                Strict Blue Team paradigm: only detection logic, defanged test hashes, and quarantine procedures are produced.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Main Tab 3: YARA & Regex Catalog */}
      {activeTab === 'rules' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <BookOpen className="text-emerald-500" size={20} />
                Defensive YARA Rules & Regular Expressions Catalog
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                Standardized YARA rules for integration into SpamAssassin, ClamAV, Amavis, or custom Mail Gateway attachment interceptors.
              </p>
            </div>
            <button
              onClick={() => handleCopy(YARA_RULES_CODE, 'yara_full')}
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
            >
              {copiedKey === 'yara_full' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'yara_full' ? 'Copied' : 'Copy YARA Rules'}
            </button>
          </div>

          <pre className="p-4 bg-zinc-950 text-zinc-200 rounded-xl font-mono text-xs overflow-x-auto leading-relaxed border border-zinc-800 max-h-[550px]">
            <code>{YARA_RULES_CODE}</code>
          </pre>
        </div>
      )}

      {/* Main Tab 4: Quarantine Vault */}
      {activeTab === 'quarantine' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Archive className="text-red-500" size={20} />
                Mail Gateway Secure Quarantine Vault
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                Isolated repository for detached malicious email attachments. Files stored with execution bits stripped (0400 read-only).
              </p>
            </div>
            <span className="px-3 py-1 rounded-full text-xs font-medium bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20">
              {quarantinedFiles.length} Quarantined Artifacts
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase font-mono text-[10px]">
                  <th className="py-3 px-4">Quarantine ID</th>
                  <th className="py-3 px-4">Filename</th>
                  <th className="py-3 px-4">Threat Level</th>
                  <th className="py-3 px-4">SHA-256 Digest</th>
                  <th className="py-3 px-4">Timestamp (UTC)</th>
                  <th className="py-3 px-4">Quarantine Handler</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
                {quarantinedFiles.map((q) => (
                  <tr key={q.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                      <Lock size={12} className="text-red-500" />
                      {q.id}
                    </td>
                    <td className="py-3 px-4 text-zinc-800 dark:text-zinc-200 font-medium">
                      {q.filename}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-500/15 text-red-500">
                        {q.threatLevel}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-zinc-400 truncate max-w-[160px]" title={q.hash}>
                      {q.hash.slice(0, 16)}...
                    </td>
                    <td className="py-3 px-4 text-zinc-400">
                      {q.timestamp}
                    </td>
                    <td className="py-3 px-4 text-zinc-400 text-[11px] font-sans">
                      {q.quarantinedBy}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="p-4 bg-zinc-50 dark:bg-zinc-800/40 rounded-xl border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-500 space-y-1">
            <div className="font-semibold text-zinc-700 dark:text-zinc-300">
              Gateway Policy Enforcement Note:
            </div>
            <div>
              When an attachment is quarantined, the Mail Gateway delivers the original email to the recipient with the malicious file stripped and replaces it with an RFC 3464 DSN notice (e.g. <code>X-Gateway-Quarantine: Dropped Attachment [ID]</code>).
            </div>
          </div>
        </div>
      )}

      {/* Main Tab 5: Dangerous Functions Summary Panel (Recharts) */}
      {activeTab === 'summary' && (
        <DangerousFunctionsSummary
          scannedFiles={scannedFilesHistory}
          onLoadFileToScanner={(loadedFilename, payload) => {
            setFilename(loadedFilename);
            if (payload) {
              setInputPayload(payload);
            }
            setSelectedPreset('custom');
            setActiveTab('scanner');
          }}
          onResetTelemetry={() => {
            setScannedFilesHistory(INITIAL_SCANNED_FILES);
          }}
          onScanAnother={() => {
            setActiveTab('scanner');
          }}
        />
      )}

      {/* Main Tab 6: Active Vulnerability Scanner & WAF Tester */}
      {activeTab === 'vuln_scanner' && (
        <VulnerabilityScanner />
      )}
    </div>
  );
}

// Full Python Implementation Template for Threat Detection Engine
const PYTHON_SCRIPT_CODE = `#!/usr/bin/env python3
"""
Mail Gateway Threat Detection: PHP Webshell & Obfuscation Scanner
Author: Blue Team Threat Detection & Malware Analysis Unit
Purpose: Static heuristic & regex analysis of decoded email attachment payloads.
License: Defensive Security Infrastructure Only (White-box / Perimeter Gateway)
"""

import re
import math
import hashlib
import base64
from typing import Dict, List, Any, Optional


class PhpWebshellAttachmentScanner:
    """
    Analyzes decoded email attachment buffers for malicious PHP webshells,
    dangerous remote code execution (RCE) primitives, and evasive obfuscation.
    """

    # Compiled regex patterns for high-throughput static scanning
    SIGNATURE_PATTERNS = {
        # 1. Base64 nested evaluation stagers
        "EVAL_BASE64_STAGER": re.compile(
            rb"(?:eval|assert)\s*\(\s*(?:(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*)?base64_decode\s*\(",
            re.IGNORECASE
        ),
        
        # 2. Compression wrappers commonly hiding webshell code
        "GZIP_DECOMPRESS_WRAPPER": re.compile(
            rb"(?:gzinflate|gzuncompress|gzdecode)\s*\(",
            re.IGNORECASE
        ),
        
        # 3. String rotation and hex/binary pack evasions
        "ROT13_OR_HEX_EVASION": re.compile(
            rb"(?:str_rot13|hex2bin)\s*\(|pack\s*\(\s*['\"]H\*['\"]",
            re.IGNORECASE
        ),
        
        # 4. Dynamic variable functions ($fn($_POST['x']))
        "DYNAMIC_VARIABLE_FUNCTION": re.compile(
            rb"\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[",
            re.IGNORECASE
        ),
        
        # 5. Concatenated function primitives ('sys'.'tem', 'shell_'.'exec')
        "CONCATENATED_FUNCTION_SINK": re.compile(
            rb"['\"](?:sys|shell_|pass|proc_|popen)['\"]\s*\.\s*['\"](?:tem|exec|thru|open)['\"]",
            re.IGNORECASE
        ),
        
        # 6. Backtick shell execution operator with superglobals or dynamic variables
        "BACKTICK_DYNAMIC_EXECUTION": re.compile(
            rb"\\x60\\s*(?:\\$[a-zA-Z0-9_]+|\\$_(?:GET|POST|REQUEST))\\s*\\[?.*?\\x60",
            re.IGNORECASE
        ),
        
        # 7. OS Command execution APIs invoked with unsanitized request superglobals
        "COMMAND_EXEC_SUPERGLOBAL": re.compile(
            rb"\b(?:system|exec|shell_exec|passthru|proc_open|popen)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
            re.IGNORECASE
        ),
        
        # 8. Deprecated preg_replace /e evaluation sink
        "PREG_REPLACE_EVAL_MODIFIER": re.compile(
            rb"preg_replace\s*\(\s*['\"][^'\"]*\/e['\"]",
            re.IGNORECASE
        ),
        
        # 9. Excessive ASCII / Char concatenation chains (e.g. chr(101).chr(118)...)
        "CHR_CONCATENATION_CHAIN": re.compile(
            rb"(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){4,}",
            re.IGNORECASE
        ),
        
        # 10. Presence of PHP opening tags
        "PHP_SCRIPT_TAG": re.compile(
            rb"<\?(?:php|=)|<script\s+language=[\"']php[\"']",
            re.IGNORECASE
        ),
    }

    # Known polyglot image header magic bytes
    IMAGE_MAGIC_HEADERS = [
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"\\xFF\\xD8\\xFF", "image/jpeg"),
        (b"\\x89PNG\\r\\n\\x1a\\n", "image/png"),
        (b"PK\\x03\\x04", "application/zip"),
    ]

    # Secondary extension spoofing regex
    DOUBLE_EXT_PATTERN = re.compile(
        r"\\.(?:php|phtml|php3|php4|php5|php7|phar)\\.(?:jpg|jpeg|png|gif|pdf|docx|txt|log|csv)$",
        re.IGNORECASE
    )

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculates Shannon Entropy to measure randomness/packing density."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 3)

    def scan_attachment(self, payload: bytes, filename: str = "attachment.dat") -> Dict[str, Any]:
        """
        Inspects decoded attachment byte buffer for webshell signatures and obfuscation.
        
        :param payload: Decoded attachment byte sequence (e.g. from email.message attachment)
        :param filename: Filename extracted from Content-Disposition / Content-Type headers
        :return: Structured forensic findings dictionary
        """
        sha256_digest = hashlib.sha256(payload).hexdigest()
        entropy_score = self.calculate_entropy(payload)
        matches: List[Dict[str, str]] = []
        risk_score = 0

        # Check for PHP script tags
        has_php_tag = bool(self.SIGNATURE_PATTERNS["PHP_SCRIPT_TAG"].search(payload))

        # Check for Image / Polyglot header mismatch
        is_polyglot = False
        detected_magic = "Raw / Binary"
        for magic, mime in self.IMAGE_MAGIC_HEADERS:
            if payload.startswith(magic):
                detected_magic = mime
                if has_php_tag:
                    is_polyglot = True
                    matches.append({
                        "rule": "POLYGLOT_IMAGE_WITH_PHP",
                        "severity": "CRITICAL",
                        "description": f"Polyglot evasion: File begins with {mime} header but embeds PHP code tags.",
                    })
                    risk_score += 45
                break

        # Check for Extension spoofing
        is_double_ext = bool(self.DOUBLE_EXT_PATTERN.search(filename))
        if is_double_ext:
            matches.append({
                "rule": "DOUBLE_EXTENSION_BYPASS",
                "severity": "CRITICAL",
                "description": f"Double extension spoofing detected in '{filename}'.",
            })
            risk_score += 40

        # Run static signature scans
        for rule_name, pattern in self.SIGNATURE_PATTERNS.items():
            if rule_name == "PHP_SCRIPT_TAG":
                continue  # Evaluated above
            hit = pattern.search(payload)
            if hit:
                # Defang snippet for logging
                snippet = hit.group(0)[:60].decode("latin-1", errors="replace")
                severity = "CRITICAL" if "EVAL" in rule_name or "EXEC" in rule_name or "DYNAMIC" in rule_name else "HIGH"
                weight = 35 if severity == "CRITICAL" else 20
                risk_score += weight
                matches.append({
                    "rule": rule_name,
                    "severity": severity,
                    "description": f"Signature pattern matched: {rule_name}",
                    "sample": snippet,
                })

        # High Entropy heuristic check (> 5.8 indicates encrypted or packed string blob)
        if entropy_score > 5.8 and len(payload) > 120:
            matches.append({
                "rule": "HIGH_ENTROPY_PACKED_PAYLOAD",
                "severity": "MEDIUM",
                "description": f"High Shannon entropy ({entropy_score}), indicative of encrypted or compressed webshell stager.",
            })
            risk_score += 15

        # Cap risk score
        risk_score = min(risk_score, 100)

        # Determine threat level and policy disposition
        if risk_score >= 70:
            threat_level = "CRITICAL"
            disposition = "BLOCK_AND_QUARANTINE"
        elif risk_score >= 40:
            threat_level = "HIGH"
            disposition = "QUARANTINE_ATTACHMENT"
        elif risk_score >= 20:
            threat_level = "MEDIUM"
            disposition = "STRIP_AND_FLAG"
        elif risk_score > 0:
            threat_level = "LOW"
            disposition = "MONITOR_LOG"
        else:
            threat_level = "CLEAN"
            disposition = "DELIVER"

        return {
            "filename": filename,
            "sha256": sha256_digest,
            "size_bytes": len(payload),
            "entropy": entropy_score,
            "has_php_tags": has_php_tag,
            "is_polyglot": is_polyglot,
            "magic_type": detected_magic,
            "risk_score": risk_score,
            "threat_level": threat_level,
            "recommended_disposition": disposition,
            "matched_signatures": matches,
        }


# Example Mail Gateway Integration Usage:
if __name__ == "__main__":
    scanner = PhpWebshellAttachmentScanner()
    
    # Non-functional defanged test buffer
    sample_defanged_buffer = (
        b"<?php\\n"
        b"// Defanged test fixture\\n"
        b"$cmd = $_POST['arg'];\\n"
        b"@eval(gzinflate(base64_decode('c3lzdGVtKCdlY2hvIFRFU1QnKTs=')));\\n"
    )
    
    report = scanner.scan_attachment(sample_defanged_buffer, filename="invoice_2026.php.pdf")
    print(f"File: {report['filename']}")
    print(f"Threat Level: {report['threat_level']} (Score: {report['risk_score']}/100)")
    print(f"Action: {report['recommended_disposition']}")
    print("Detections:")
    for match in report["matched_signatures"]:
        print(f"  - [{match['severity']}] {match['rule']}")
`;

// Standardized YARA Rules Catalog
const YARA_RULES_CODE = `/*
  YARA Rules: Mail Gateway PHP Webshell Detection Catalog
  Threat Focus: PHP Webshell Stagers, Obfuscation, and Polyglots (Blue Team)
  Reference: MITRE ATT&CK T1505.003, T1027
*/

rule MailGateway_PHP_Webshell_Obfuscation_EvalBase64
{
    meta:
        description = "Detects dynamic code evaluation combined with base64 decoding and decompression"
        author = "Blue Team Threat Intelligence"
        severity = "CRITICAL"
        date = "2026-10-29"

    strings:
        // PHP Tag
        $php_tag = "<?php" nocase
        $php_short = "<?"
        
        // Dynamic evaluation primitives
        $eval = "eval" nocase
        $assert = "assert" nocase
        
        // Decoding / Unpacking primitives
        $b64 = "base64_decode" nocase
        $gz1 = "gzinflate" nocase
        $gz2 = "gzuncompress" nocase
        $rot = "str_rot13" nocase

    condition:
        ($php_tag or $php_short) and
        (($eval or $assert) and $b64) and
        ($gz1 or $gz2 or $rot)
}

rule MailGateway_PHP_Polyglot_Image_Webshell
{
    meta:
        description = "Identifies image headers (GIF89a/JPEG) masking embedded PHP execution scripts"
        author = "Blue Team Threat Intelligence"
        severity = "CRITICAL"

    strings:
        $gif_magic1 = "GIF89a"
        $gif_magic2 = "GIF87a"
        $jpeg_magic = { FF D8 FF }
        
        $php_open1 = "<?php" nocase
        $php_open2 = "<?="
        $php_open3 = "<script language=\\"php\\">" nocase

    condition:
        ($gif_magic1 at 0 or $gif_magic2 at 0 or $jpeg_magic at 0) and
        ($php_open1 or $php_open2 or $php_open3)
}

rule MailGateway_PHP_Dynamic_Superglobal_Call
{
    meta:
        description = "Identifies variable functions invoking superglobals directly"
        author = "Blue Team Threat Intelligence"
        severity = "HIGH"

    strings:
        $re_var_func = /\\$[a-zA-Z_\\x7f-\\xff][a-zA-Z0-9_\\x7f-\\xff]*\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\s*\\[/ nocase
        $backtick = /\\x60\\s*\\$_(?:GET|POST|REQUEST)\\s*\\[/ nocase

    condition:
        $re_var_func or $backtick
}
`;
