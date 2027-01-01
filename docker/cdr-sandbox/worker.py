#!/usr/bin/env python3
"""
Hardened Self-Hosted Docker CDR & Static Malware Sandbox Worker.

Defensive static analysis & Content Disarm and Reconstruction (CDR) service:
- NEVER executes uploaded files or spawns shell subprocesses.
- Inspects raw bytes in-memory: magic-byte detection, extension spoofing,
  Shannon entropy, PE/ELF/PDF/Office/ZIP structural triage, YARA rule evaluation,
  IOC extraction (URLs/IPs/suspicious APIs), and real CDR disarmament.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import re
import time
import zipfile
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

try:
    import yara  # type: ignore
    YARA_LIB_AVAILABLE = True
except Exception:
    yara = None
    YARA_LIB_AVAILABLE = False

PORT = int(os.environ.get("CDR_WORKER_PORT", "8090"))
MAX_FILE_BYTES = int(os.environ.get("CDR_MAX_FILE_BYTES", str(50 * 1024 * 1024)))
YARA_RULES_PATH = os.environ.get("YARA_RULES_PATH", "/app/rules/core_malware.yar")
EICAR_SIG = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

COMPILED_YARA = None
if YARA_LIB_AVAILABLE and os.path.isfile(YARA_RULES_PATH):
    try:
        COMPILED_YARA = yara.compile(filepath=YARA_RULES_PATH)
    except Exception:
        COMPILED_YARA = None


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def calc_chunked_entropy(data: bytes, max_chunks: int = 8) -> List[Dict[str, Any]]:
    if not data:
        return []
    chunk_size = max(256, math.ceil(len(data) / max_chunks))
    chunks: List[Dict[str, Any]] = []
    for idx in range(0, len(data), chunk_size):
        slice_bytes = data[idx : idx + chunk_size]
        chunks.append({
            "offset": idx,
            "length": len(slice_bytes),
            "entropy": calc_entropy(slice_bytes),
        })
        if len(chunks) >= max_chunks:
            break
    return chunks


def detect_magic(data: bytes) -> Tuple[str, str]:
    if data.startswith(b"MZ"):
        return ("PE Executable (Windows MZ)", "exe")
    if data.startswith(b"\x7fELF"):
        return ("ELF Executable (Linux/Unix)", "elf")
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return ("Mach-O Executable (macOS)", "macho")
    if data.startswith(b"%PDF-"):
        return ("PDF Document", "pdf")
    if data.startswith(b"PK\x03\x04"):
        return ("ZIP / OOXML Container", "zip")
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return ("OLE2 Compound Document (Legacy Office)", "ole")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("PNG Image", "png")
    if data.startswith(b"\xff\xd8\xff"):
        return ("JPEG Image", "jpg")
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return ("GIF Image", "gif")
    if data.lstrip().lower().startswith(b"<svg"):
        return ("SVG Vector Document", "svg")
    if data.lstrip().lower().startswith((b"<!doctype html", b"<html", b"<?php")):
        return ("HTML / Web Script", "html")
    if data.startswith(b"#!"):
        return ("Unix Script (Shebang)", "sh")
    try:
        data[:2048].decode("utf-8")
        return ("Plain Text / Script", "txt")
    except UnicodeDecodeError:
        return ("Opaque Binary Data", "bin")


def check_extension_mismatch(filename: str, magic_ext: str) -> bool:
    ext = os.path.splitext(filename.lower())[1].lstrip(".")
    if not ext:
        return False
    compatible = {
        "exe": {"exe", "dll", "sys", "scr", "ocx", "cpl", "bin"},
        "elf": {"elf", "so", "bin", "out"},
        "macho": {"dylib", "bin", "macho"},
        "pdf": {"pdf"},
        "zip": {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt", "ods"},
        "ole": {"doc", "xls", "ppt", "msi", "msg"},
        "png": {"png"},
        "jpg": {"jpg", "jpeg"},
        "gif": {"gif"},
        "svg": {"svg", "xml"},
        "html": {"html", "htm", "php", "phtml", "jsp", "asp", "aspx"},
        "sh": {"sh", "bash", "zsh", "py", "pl", "rb", "txt"},
        "txt": {"txt", "csv", "json", "xml", "js", "ts", "ps1", "bat", "cmd", "vbs", "py", "sh", "php", "html", "htm", "svg", "md", "log", "yml", "yaml", "conf", "ini", "doc", "pdf"},
    }
    allowed = compatible.get(magic_ext)
    if not allowed:
        return False
    return ext not in allowed


def fallback_yara_scan(data: bytes, text: str) -> List[Dict[str, Any]]:
    matches: List[Dict[str, Any]] = []
    if EICAR_SIG in data:
        matches.append({
            "rule": "EICAR_Standard_AV_Test",
            "category": "Test Signature",
            "severity": "high",
            "mitre": ["T1204.002"],
            "author": "Docker CDR Worker",
        })
    if re.search(r"\b(AutoOpen|AutoExec|Document_Open|Workbook_Open)\b", text, re.I) and re.search(
        r"(WScript\.Shell|CreateObject|Shell\(|URLDownloadToFile)", text, re.I
    ):
        matches.append({
            "rule": "Office_VBA_AutoExec_Dropper",
            "category": "Macro Threat",
            "severity": "critical",
            "mitre": ["T1566.001", "T1059.005"],
            "author": "Docker CDR Worker",
        })
    if data.startswith(b"%PDF-") and re.search(r"/(JavaScript|JS|Launch|OpenAction)\b", text, re.I):
        matches.append({
            "rule": "PDF_Embedded_JavaScript_Action",
            "category": "Active Document",
            "severity": "high",
            "mitre": ["T1204.002"],
            "author": "Docker CDR Worker",
        })
    ps_hits = sum(
        1
        for pat in [
            r"-EncodedCommand",
            r"FromBase64String",
            r"Invoke-Expression",
            r"IEX\s*\(",
            r"DownloadString",
            r"DownloadFile",
            r"Invoke-WebRequest",
            r"-ExecutionPolicy\s+Bypass",
        ]
        if re.search(pat, text, re.I)
    )
    if ps_hits >= 2:
        matches.append({
            "rule": "PowerShell_Obfuscated_Downloader",
            "category": "Execution / Script",
            "severity": "critical",
            "mitre": ["T1059.001", "T1027"],
            "author": "Docker CDR Worker",
        })
    if re.search(r"<\?php", text, re.I) and re.search(
        r"(eval\s*\(\s*\$_(POST|GET|REQUEST)|eval\s*\(\s*base64_decode|shell_exec\s*\(\s*\$_|system\s*\(\s*\$_|passthru\s*\(\s*\$_)",
        text,
        re.I,
    ):
        matches.append({
            "rule": "Webshell_Suspicious_Eval_Exec",
            "category": "Webshell",
            "severity": "critical",
            "mitre": ["T1505.003"],
            "author": "Docker CDR Worker",
        })
    if re.search(r"(/dev/tcp/|nc\s+-e\s+/bin/|socket\.socket\(socket\.AF_INET|pty\.spawn\([\"']/bin/)", text, re.I):
        matches.append({
            "rule": "Reverse_Shell_Payload_Indicator",
            "category": "Command & Control",
            "severity": "critical",
            "mitre": ["T1059.004"],
            "author": "Docker CDR Worker",
        })
    if data.startswith(b"MZ"):
        has_upx = b"UPX0" in data and b"UPX1" in data
        inj_count = sum(1 for tok in (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread") if tok in data)
        if has_upx or inj_count >= 2:
            matches.append({
                "rule": "Packed_PE_UPX_Or_Suspicious_Import",
                "category": "Binary / Packer",
                "severity": "medium",
                "mitre": ["T1027.002", "T1055"],
                "author": "Docker CDR Worker",
            })
    if re.search(r"<(svg|html)\b", text, re.I) and re.search(r"(<script\b|onload\s*=|URL\.createObjectURL)", text, re.I):
        matches.append({
            "rule": "HTML_SVG_Script_Smuggling",
            "category": "Active Content",
            "severity": "high",
            "mitre": ["T1027.006"],
            "author": "Docker CDR Worker",
        })
    return matches


def inspect_archive(data: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "isArchive": False,
        "entryCount": 0,
        "hasVbaProjectBin": False,
        "hasEncryptedEntries": False,
        "suspiciousEntries": [],
    }
    if not data.startswith(b"PK\x03\x04"):
        return info
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            info["isArchive"] = True
            info["entryCount"] = len(infos)
            for item in infos[:200]:
                name_low = item.filename.lower()
                if item.flag_bits & 0x1:
                    info["hasEncryptedEntries"] = True
                if "vbaproject.bin" in name_low:
                    info["hasVbaProjectBin"] = True
                    info["suspiciousEntries"].append(item.filename)
                elif name_low.endswith((".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".hta")):
                    info["suspiciousEntries"].append(item.filename)
    except Exception:
        pass
    return info


def disarm_content(data: bytes, text: str, enable_cdr: bool) -> Tuple[List[str], int, str | None]:
    if not enable_cdr:
        return (["CDR disarmament disabled by request profile."], 0, None)

    actions: List[str] = []
    removed = 0
    sanitized = text

    if EICAR_SIG in data:
        removed += 1
        actions.append("Stripped EICAR antivirus test signature sequence.")
        sanitized = sanitized.replace(EICAR_SIG.decode("ascii"), "[CDR-DISARMED: EICAR-TEST-SIGNATURE-REMOVED]")

    if re.search(r"\b(AutoOpen|AutoExec|Document_Open|Workbook_Open)\b", sanitized, re.I):
        removed += 1
        actions.append("Removed Office VBA AutoExec macro routines and shell invocation calls.")
        sanitized = re.sub(
            r"Sub\s+(AutoOpen|AutoExec|Document_Open|Workbook_Open)[\s\S]*?End\s+Sub",
            "[CDR-DISARMED: VBA-MACRO-REMOVED]",
            sanitized,
            flags=re.I,
        )
        sanitized = re.sub(r"(WScript\.Shell|CreateObject\s*\(|URLDownloadToFile)", "[CDR-DISARMED]", sanitized, flags=re.I)

    if data.startswith(b"%PDF-") and re.search(r"/(JavaScript|JS|Launch|OpenAction)\b", sanitized, re.I):
        removed += 1
        actions.append("Neutralized PDF /JavaScript, /JS, /Launch, and /OpenAction stream triggers.")
        sanitized = re.sub(r"/(JavaScript|JS|Launch|OpenAction)\b", r"/CDR_Disarmed_\1", sanitized, flags=re.I)

    if re.search(r"<script[\s\S]*?</script>|on\w+\s*=", sanitized, re.I):
        removed += 1
        actions.append("Stripped embedded <script> blocks and inline event handlers from HTML/SVG.")
        sanitized = re.sub(r"<script[\s\S]*?</script>", "<!-- CDR-DISARMED: SCRIPT REMOVED -->", sanitized, flags=re.I)
        sanitized = re.sub(r"\bon\w+\s*=\s*(['\"])[\s\S]*?\1", 'data-cdr-stripped="true"', sanitized, flags=re.I)

    if re.search(r"(-EncodedCommand|FromBase64String|Invoke-Expression|eval\s*\(\s*\$_(POST|GET))", sanitized, re.I):
        removed += 1
        actions.append("Neutralized active script execution and encoded payload loaders.")
        sanitized = re.sub(
            r"(-EncodedCommand|FromBase64String|Invoke-Expression|shell_exec|passthru|eval\s*\()",
            "[CDR-DISARMED]",
            sanitized,
            flags=re.I,
        )

    if not actions:
        actions.append("Verified file structure; no active embedded scripts, macros, or signatures required stripping.")
        return (actions, 0, None)

    return (actions, removed, sanitized[:200_000])


def analyze_sample(filename: str, data: bytes, enable_cdr: bool = True) -> Dict[str, Any]:
    started = time.monotonic()
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    entropy = calc_entropy(data)
    chunk_entropy = calc_chunked_entropy(data)
    magic_type, magic_ext = detect_magic(data)
    ext_mismatch = check_extension_mismatch(filename, magic_ext)
    archive_info = inspect_archive(data)

    text_preview = data[:512_000].decode("latin-1", errors="ignore")

    yara_hits: List[Dict[str, Any]] = []
    yara_engine = "builtin-static"
    if COMPILED_YARA is not None:
        yara_engine = "yara-python"
        try:
            for m in COMPILED_YARA.match(data=data):
                mitre_raw = m.meta.get("mitre", "")
                mitre_list = [tok.strip() for tok in str(mitre_raw).split(",") if tok.strip()]
                yara_hits.append({
                    "rule": m.rule,
                    "category": str(m.meta.get("category", "Malware Rule")),
                    "severity": str(m.meta.get("severity", "high")),
                    "mitre": mitre_list,
                    "author": "Docker YARA Worker",
                })
        except Exception:
            yara_hits = fallback_yara_scan(data, text_preview)
            yara_engine = "builtin-static-fallback"
    else:
        yara_hits = fallback_yara_scan(data, text_preview)

    urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}", text_preview)))[:25]
    ips = sorted(set(re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", text_preview)))[:25]

    suspicious_apis = [
        api
        for api in [
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "NtUnmapViewOfSection",
            "LoadLibraryA",
            "URLDownloadToFile",
            "WScript.Shell",
            "Invoke-Expression",
            "FromBase64String",
            "cmd.exe /c",
            "powershell.exe",
            "/dev/tcp/",
            "eval($_POST",
            "shell_exec(",
        ]
        if api.lower() in text_preview.lower()
    ]

    cdr_actions, removed_count, sanitized_text = disarm_content(data, text_preview, enable_cdr)

    score = 0
    for hit in yara_hits:
        sev = hit.get("severity", "medium")
        if sev == "critical":
            score = max(score, 92)
        elif sev == "high":
            score = max(score, 80)
        else:
            score = max(score, 55)
    if archive_info["hasVbaProjectBin"]:
        score = max(score, 84)
    if archive_info["suspiciousEntries"]:
        score = max(score, 72)
    if ext_mismatch:
        score = max(score, 60)
    if entropy >= 7.2 and len(data) >= 1024:
        score = max(score, 48)
    if suspicious_apis:
        score = max(score, min(85, 35 + len(suspicious_apis) * 12))

    verdict = "Clean"
    if score >= 75:
        verdict = "Malicious"
    elif score >= 40:
        verdict = "Suspicious"

    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "workerVersion": "1.0.0",
        "yaraEngine": yara_engine,
        "fileName": filename,
        "fileSize": len(data),
        "sha256": sha256,
        "md5": md5,
        "magicType": magic_type,
        "extensionMismatch": ext_mismatch,
        "entropy": entropy,
        "highEntropyPacked": entropy >= 7.2 and len(data) >= 1024,
        "chunkEntropy": chunk_entropy,
        "archive": archive_info,
        "yaraMatches": yara_hits,
        "suspiciousStrings": suspicious_apis,
        "extractedUrls": urls,
        "extractedIps": ips,
        "verdict": verdict,
        "threatScore": score,
        "cdr": {
            "enabled": enable_cdr,
            "removedElementsCount": removed_count,
            "actions": cdr_actions,
            "sanitizedPreview": sanitized_text,
        },
        "durationMs": duration_ms,
        "containerSecurity": {
            "nonRootUid": os.getuid(),
            "readOnlyRootfs": not os.access("/app/worker.py", os.W_OK),
            "executedSample": False,
        },
    }


class SandboxHandler(BaseHTTPRequestHandler):
    server_version = "NetSec-CDR-Sandbox/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {
                "status": "ok",
                "service": "cdr-sandbox-worker",
                "yaraEngine": "yara-python" if COMPILED_YARA is not None else "builtin-static",
                "rulesLoaded": os.path.isfile(YARA_RULES_PATH),
                "nonRootUid": os.getuid(),
                "readOnlyRootfs": not os.access("/app/worker.py", os.W_OK),
            })
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/analyze":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return

        if content_length <= 0 or content_length > MAX_FILE_BYTES + 1024 * 1024:
            self._send_json(413, {"error": "Payload size exceeds sandbox limit"})
            return

        raw_body = self.rfile.read(content_length)
        content_type = (self.headers.get("Content-Type") or "").lower()

        if "application/json" in content_type:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
                filename = str(parsed.get("fileName") or "sample.bin")[:255]
                enable_cdr = bool(parsed.get("enableCdr", True))
                b64 = parsed.get("contentBase64")
                if not isinstance(b64, str):
                    self._send_json(400, {"error": "Missing contentBase64"})
                    return
                sample_bytes = base64.b64decode(b64, validate=True)
            except Exception as exc:
                self._send_json(400, {"error": f"Invalid JSON payload: {exc}"})
                return
        else:
            filename = (self.headers.get("X-File-Name") or "sample.bin")[:255]
            enable_cdr = (self.headers.get("X-Enable-CDR") or "true").lower() != "false"
            sample_bytes = raw_body

        if len(sample_bytes) > MAX_FILE_BYTES:
            self._send_json(413, {"error": "Sample exceeds 50MB limit"})
            return

        result = analyze_sample(filename, sample_bytes, enable_cdr=enable_cdr)
        self._send_json(200, result)


if __name__ == "__main__":
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), SandboxHandler)
    print(f"[CDR-Sandbox-Worker] Listening on 0.0.0.0:{PORT} (uid={os.getuid()})")
    httpd.serve_forever()
