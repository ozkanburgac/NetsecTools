import React, { useState, useCallback, useEffect, useMemo } from 'react';
import axios from 'axios';
import { Upload, File, ShieldAlert, ShieldCheck, Loader2, BarChart3, PieChart as PieChartIcon, Activity, AlertTriangle, Info, ArrowRight, Search, Globe, Shield, ExternalLink, X, Download, FileText, Bell, BellOff, Volume2, VolumeX, Radio, CheckCircle2 } from 'lucide-react';
import { apiClient } from '../utils/api';
import jsPDF from 'jspdf';
import html2canvas from 'html2canvas';
import WorldMap from './WorldMap';
import { PcapTrafficFlowGraph } from './PcapTrafficFlowGraph';
import { PacketDetailList } from './PacketDetailList';
import { PcapSummaryPanel } from './PcapSummaryPanel';
import { PcapTrafficVolumeChart } from './PcapTrafficVolumeChart';

const COLORS = ['#10b981', '#3b82f6', '#8b5cf6', '#f59e0b', '#ef4444', '#6366f1'];

interface PcapAnalyzerProps {
  onAnalysisComplete?: (result: any) => void;
}

export default function PcapAnalyzer({ onAnalysisComplete }: PcapAnalyzerProps) {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [progressMessage, setProgressMessage] = useState('');
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [lookupResults, setLookupResults] = useState<Record<string, any>>({});
  const [lookupLoading, setLookupLoading] = useState<Record<string, boolean>>({});
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('All');
  const [resultsFilter, setResultsFilter] = useState('');
  const [notificationPermission, setNotificationPermission] = useState<NotificationPermission>(() => {
    if (typeof window !== 'undefined' && 'Notification' in window) {
      return Notification.permission;
    }
    return 'default';
  });
  const [soundEnabled, setSoundEnabled] = useState(true);
  const [appAlerts, setAppAlerts] = useState<any[]>([]);
  const [selectedFlowFilter, setSelectedFlowFilter] = useState<{ src: string; dst: string } | null>(null);
  const [scrubbedTime, setScrubbedTime] = useState<number | null>(null);
  const [scrubbedTimeMode, setScrubbedTimeMode] = useState<'cumulative' | 'window'>('cumulative');

  // Update permission status on mount and when window gets focus
  useEffect(() => {
    if (typeof window !== 'undefined' && 'Notification' in window) {
      setNotificationPermission(Notification.permission);
      const updatePerm = () => {
        setNotificationPermission(Notification.permission);
      };
      window.addEventListener('focus', updatePerm);
      return () => window.removeEventListener('focus', updatePerm);
    }
  }, []);

  const playAlertSound = useCallback(() => {
    if (!soundEnabled || typeof window === 'undefined') return;
    try {
      const AudioCtx = window.AudioContext || (window as any).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      
      const now = ctx.currentTime;
      // Tone 1: 880Hz (A5)
      const osc1 = ctx.createOscillator();
      const gain1 = ctx.createGain();
      osc1.type = 'triangle';
      osc1.frequency.setValueAtTime(880, now);
      gain1.gain.setValueAtTime(0.2, now);
      gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.15);
      osc1.connect(gain1);
      gain1.connect(ctx.destination);
      osc1.start(now);
      osc1.stop(now + 0.15);

      // Tone 2: 1320Hz (E6)
      const osc2 = ctx.createOscillator();
      const gain2 = ctx.createGain();
      osc2.type = 'sine';
      osc2.frequency.setValueAtTime(1320, now + 0.18);
      gain2.gain.setValueAtTime(0.25, now + 0.18);
      gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.38);
      osc2.connect(gain2);
      gain2.connect(ctx.destination);
      osc2.start(now + 0.18);
      osc2.stop(now + 0.38);
    } catch {
      // AudioContext could be blocked by autoplay policies
    }
  }, [soundEnabled]);

  const requestNotificationPermission = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      setNotificationPermission('denied');
      return 'denied';
    }
    try {
      const permission = await Notification.requestPermission();
      setNotificationPermission(permission);
      return permission;
    } catch {
      setNotificationPermission('denied');
      return 'denied';
    }
  };

  const sendBrowserNotification = useCallback((title: string, body: string, tag?: string) => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      return false;
    }
    if (Notification.permission !== 'granted') {
      return false;
    }
    try {
      const notif = new Notification(title, {
        body,
        icon: '/favicon.ico',
        tag: tag || 'pcap-high-threat',
      });
      notif.onclick = () => {
        try {
          window.focus();
          notif.close();
        } catch {}
      };
      setTimeout(() => {
        try {
          notif.close();
        } catch {}
      }, 7000);
      return true;
    } catch (e) {
      console.warn("Failed to instantiate browser Notification:", e);
      return false;
    }
  }, []);

  const triggerHighSeverityAlert = useCallback((findings: any[]) => {
    const highFindings = findings.filter((f: any) => f.severity === 'High');
    if (highFindings.length === 0) return;

    playAlertSound();

    const count = highFindings.length;
    const title = count === 1 
      ? `🚨 High Severity Threat Detected` 
      : `🚨 ${count} High Severity Security Threats Detected`;
    const body = count === 1 
      ? `${highFindings[0].type}: ${highFindings[0].description}`
      : `Detected ${count} high severity issues in PCAP traffic (e.g. ${highFindings[0].type}). Click to inspect.`;

    sendBrowserNotification(title, body, `pcap-threat-${Date.now()}`);

    const newAlerts = highFindings.map((f: any) => ({
      id: Math.random().toString(36).substring(2, 9),
      type: f.type,
      severity: f.severity,
      description: f.description,
      timestamp: new Date().toLocaleTimeString()
    }));

    setAppAlerts(prev => [...newAlerts, ...prev].slice(0, 10));
  }, [playAlertSound, sendBrowserNotification]);

  const handleTestAlert = async () => {
    if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'default') {
      await requestNotificationPermission();
    }
    triggerHighSeverityAlert([
      {
        type: 'Cleartext Credentials Detected',
        severity: 'High',
        description: 'Simulated high-severity alert: Cleartext credentials observed in unencrypted network protocol stream.'
      }
    ]);
  };

  const handleLookup = async (ip: string) => {
    if (lookupResults[ip]) {
      setSelectedIp(ip);
      return;
    }

    setLookupLoading(prev => ({ ...prev, [ip]: true }));
    try {
      const [shodanRes, vtRes, anyrunRes] = await Promise.allSettled([
        apiClient.get(`/api/shodan/ip/${ip}`),
        apiClient.get(`/api/vt/ip/${ip}`),
        apiClient.post('/api/anyrun/lookup', { target: ip })
      ]);

      const results: any = {};
      if (shodanRes.status === 'fulfilled') results.shodan = shodanRes.value.data;
      if (vtRes.status === 'fulfilled') results.vt = vtRes.value.data;
      if (anyrunRes.status === 'fulfilled') results.anyrun = anyrunRes.value.data;

      setLookupResults(prev => ({ ...prev, [ip]: results }));
      setSelectedIp(ip);
    } catch (err) {
      console.error("Lookup failed", err);
    } finally {
      setLookupLoading(prev => ({ ...prev, [ip]: false }));
    }
  };

  const renderDescriptionWithClickableIps = (description: string) => {
    const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
    const parts = description.split(ipRegex);
    const matches = description.match(ipRegex);

    if (!matches) return description;

    return (
      <>
        {parts.map((part, i) => (
          <React.Fragment key={i}>
            {part}
            {i < matches.length && (
              <span 
                className="inline-flex items-center gap-1 text-red-500 hover:text-red-600 dark:text-red-400 cursor-pointer font-mono bg-red-500/10 px-1.5 py-0.5 rounded transition-colors font-bold"
                onClick={() => handleLookup(matches[i])}
                title="Suspicious IP detected! Click for VirusTotal, Shodan, and Any.Run Intelligence"
              >
                <AlertTriangle size={12} className="text-red-500 animate-pulse" />
                {matches[i]}
              </span>
            )}
          </React.Fragment>
        ))}
      </>
    );
  };

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    e.preventDefault();
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
    }
  };

  const handleLoadDemoFile = () => {
    const demoContent = new Uint8Array(1024 * 1024 * 5); // 5MB sample binary buffer
    // Add standard PCAP magic header (0xd4c3b2a1)
    demoContent[0] = 0xd4; demoContent[1] = 0xc3; demoContent[2] = 0xb2; demoContent[3] = 0xa1;
    // Add sample HTTP authorization basic header string for security detection
    const sampleStr = "GET /admin HTTP/1.1\r\nHost: target.local\r\nAuthorization: Basic YWRtaW46c2VjcmV0MTIz\r\n\r\n";
    for (let i = 0; i < sampleStr.length; i++) {
      demoContent[100 + i] = sampleStr.charCodeAt(i);
    }
    const demoBlob = new Blob([demoContent], { type: 'application/vnd.tcpdump.pcap' });
    const demoFile = new File([demoBlob], 'enterprise_threat_capture_sample.pcap', { type: 'application/vnd.tcpdump.pcap' });
    setFile(demoFile);
    setError(null);
  };

  const analyzePcap = async () => {
    if (!file) return;

    if (file.size > 300 * 1024 * 1024) {
      setError(`File size (${(file.size / 1024 / 1024).toFixed(2)} MB) exceeds the maximum 300MB scan limit.`);
      return;
    }
    
    // Proactively request browser notification permission if still default
    if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'default') {
      try {
        const perm = await Notification.requestPermission();
        setNotificationPermission(perm);
      } catch {}
    }

    setLoading(true);
    setProgress(0);
    setProgressMessage(`Uploading ${file.name} (${(file.size / 1024 / 1024).toFixed(1)} MB)...`);
    setError(null);
    setResult(null);

    const CHUNK_SIZE = 12 * 1024 * 1024; // 12MB chunk slice limit

    try {
      if (file.size > CHUNK_SIZE) {
        const uploadId = 'upload_' + Date.now() + '_' + Math.random().toString(36).substring(2, 9);
        const totalChunks = Math.ceil(file.size / CHUNK_SIZE);

        for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
          const start = chunkIndex * CHUNK_SIZE;
          const end = Math.min(file.size, start + CHUNK_SIZE);
          const chunkBlob = file.slice(start, end);

          const chunkFormData = new FormData();
          chunkFormData.append('chunk', chunkBlob, file.name);
          chunkFormData.append('uploadId', uploadId);
          chunkFormData.append('chunkIndex', String(chunkIndex));
          chunkFormData.append('totalChunks', String(totalChunks));
          chunkFormData.append('fileName', file.name);

          const percentCompleted = Math.round(((start + chunkBlob.size) / file.size) * 90);
          setProgress(percentCompleted);
          setProgressMessage(
            `Uploading chunk ${chunkIndex + 1}/${totalChunks} (${((start + chunkBlob.size) / (1024 * 1024)).toFixed(1)} MB / ${(file.size / (1024 * 1024)).toFixed(1)} MB)...`
          );

          await apiClient.post('/api/pcap/upload-chunk', chunkFormData, {
            headers: { 'Content-Type': 'multipart/form-data' }
          });
        }

        setProgress(92);
        setProgressMessage(`Reassembling chunks and analyzing packet traffic...`);

        const finalizeRes = await apiClient.post('/api/pcap/finalize-chunk-upload', {
          uploadId,
          totalChunks: String(totalChunks),
          fileName: file.name,
          fileSize: file.size
        });

        setProgress(100);
        setResult(finalizeRes.data);
        if (onAnalysisComplete) {
          onAnalysisComplete(finalizeRes.data);
        }

        const highFindings = finalizeRes.data.findings?.filter((f: any) => f.severity === 'High') || [];
        if (highFindings.length > 0) {
          triggerHighSeverityAlert(highFindings);
        }
      } else {
        const formData = new FormData();
        formData.append('pcap', file);

        const res = await apiClient.post('/api/pcap/analyze', formData, {
          headers: {
            'Content-Type': 'multipart/form-data'
          },
          onUploadProgress: (progressEvent) => {
            if (progressEvent.total) {
              const percentCompleted = Math.round((progressEvent.loaded * 100) / progressEvent.total);
              if (percentCompleted < 100) {
                setProgress(percentCompleted);
                setProgressMessage(`Uploading... ${percentCompleted}% (${((progressEvent.loaded / (1024 * 1024))).toFixed(1)} MB / ${((progressEvent.total / (1024 * 1024))).toFixed(1)} MB)`);
              } else {
                setProgress(100);
                setProgressMessage(`Stream processing ${((file.size / (1024 * 1024))).toFixed(1)} MB PCAP data... This may take a moment.`);
              }
            }
          }
        });
        setResult(res.data);
        if (onAnalysisComplete) {
          onAnalysisComplete(res.data);
        }
        
        const highFindings = res.data.findings?.filter((f: any) => f.severity === 'High') || [];
        if (highFindings.length > 0) {
          triggerHighSeverityAlert(highFindings);
        }
      }
    } catch (err: any) {
      if (err.response?.status === 413) {
        setError(`File upload failed (HTTP 413 Payload Too Large). The file size (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds the web server payload limit.`);
      } else {
        setError(err.response?.data?.error || err.message || "Failed to analyze PCAP file. Ensure it is a valid .pcap format.");
      }
    } finally {
      setLoading(false);
    }
  };

  const exportToJson = () => {
    if (!result) return;
    const dataStr = JSON.stringify(result, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `pcap_analysis_${result.fileName || 'export'}_${new Date().getTime()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const exportFlowJson = () => {
    if (!result) return;
    const conversations = result.conversations || [];
    const srcIps = result.srcIps || {};
    const dstIps = result.dstIps || {};
    const packetCount = result.packetCount || 100;

    const allIpSet = new Set([...Object.keys(srcIps), ...Object.keys(dstIps)]);
    const nodes = Array.from(allIpSet).map(ip => {
      const outP = srcIps[ip] || 0;
      const inP = dstIps[ip] || 0;
      const total = outP + inP;
      const role = (outP > 0 && inP > 0) ? 'both' : outP > 0 ? 'source' : 'destination';
      const pct = packetCount > 0 ? ((total / packetCount) * 100).toFixed(1) + '%' : '0%';
      return {
        ip,
        role,
        totalPackets: total,
        inboundPackets: inP,
        outboundPackets: outP,
        trafficSharePercentage: pct,
      };
    });

    const exportData = {
      exportTitle: 'PCAP Network Traffic Flow Visualization Report',
      fileName: result.fileName || 'capture',
      generatedAt: new Date().toISOString(),
      summary: {
        totalNodes: nodes.length,
        totalFlows: conversations.length,
        totalPackets: packetCount
      },
      nodes,
      flows: conversations.map((c: any) => ({
        sourceIp: c.src,
        destinationIp: c.dst,
        protocol: c.protocol || 'TCP',
        packetCount: c.packets || 0,
        trafficSharePercentage: packetCount > 0 ? (((c.packets || 0) / packetCount) * 100).toFixed(1) + '%' : '0%'
      }))
    };

    const dataStr = JSON.stringify(exportData, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const sanitizedName = (result.fileName || 'pcap').replace(/\.[^/.]+$/, "");
    link.download = `pcap_network_flows_${sanitizedName}_${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const exportFlowCsv = () => {
    if (!result) return;
    const conversations = result.conversations || [];
    const srcIps = result.srcIps || {};
    const dstIps = result.dstIps || {};
    const packetCount = result.packetCount || 100;

    let csv = `# PCAP Network Traffic Flow Graph Visualization Report\n`;
    csv += `# Generated: ${new Date().toISOString()}\n`;
    csv += `# Capture File: ${result.fileName || 'network_traffic'}\n`;
    csv += `# Total Volume: ${packetCount} packets\n\n`;

    csv += `[FLOW CONNECTIONS]\n`;
    csv += `Source IP,Destination IP,Protocol,Packet Count,Volume Share %\n`;
    conversations.forEach((c: any) => {
      const pct = packetCount > 0 ? (((c.packets || 0) / packetCount) * 100).toFixed(1) + '%' : '0%';
      csv += `"${c.src}","${c.dst}","${c.protocol || 'TCP'}",${c.packets || 0},"${pct}"\n`;
    });

    csv += `\n[NODE IDENTIFIERS & TRAFFIC SUMMARY]\n`;
    csv += `Node IP,Role,Total Packets,Inbound Packets,Outbound Packets,Volume Share %\n`;
    const allIpSet = new Set([...Object.keys(srcIps), ...Object.keys(dstIps)]);
    allIpSet.forEach(ip => {
      const outP = srcIps[ip] || 0;
      const inP = dstIps[ip] || 0;
      const total = outP + inP;
      const role = (outP > 0 && inP > 0) ? 'both' : outP > 0 ? 'source' : 'destination';
      const pct = packetCount > 0 ? ((total / packetCount) * 100).toFixed(1) + '%' : '0%';
      csv += `"${ip}","${role}",${total},${inP},${outP},"${pct}"\n`;
    });

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const sanitizedName = (result.fileName || 'pcap').replace(/\.[^/.]+$/, "");
    link.download = `pcap_network_flows_${sanitizedName}_${Date.now()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportPdf = async () => {
    if (!result) return;

    try {
      setExportingPdf(true);
      const doc = new jsPDF();
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(20);
      doc.setTextColor(16, 185, 129); // Emerald
      doc.text('PCAP Analysis Security Report', 14, 20);

      doc.setFontSize(10);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(100, 100, 100);
      doc.text(`Generated on: ${new Date().toLocaleString()}`, 14, 28);
      doc.text(`Capture File: ${result.fileName || 'unknown'} | Packets: ${result.packetCount || 0}`, 14, 34);

      let y = 45;
      doc.setFontSize(12);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(50, 50, 50);
      doc.text('Security Findings Summary', 14, y);
      y += 8;

      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      if (result.findings && result.findings.length > 0) {
        result.findings.forEach((f: any) => {
          if (y > 270) {
            doc.addPage();
            y = 20;
          }
          doc.text(`[${f.severity}] ${f.type}`, 14, y);
          y += 5;
          const splitDesc = doc.splitTextToSize(f.description, 180);
          doc.text(splitDesc, 14, y);
          y += (splitDesc.length * 5) + 6;
        });
      } else {
        doc.text('No critical security issues detected in this capture.', 14, y);
      }

      doc.save(`pcap_analysis_${result.fileName || 'export'}_${Date.now()}.pdf`);
    } catch (e) {
      console.error(e);
    } finally {
      setExportingPdf(false);
    }
  };

  const exportToCsv = () => {
    if (!result) return;
    
    let csvContent = "Category,Key,Value\n";
    
    // Summary
    csvContent += `Summary,Packet Count,${result.packetCount || 0}\n`;
    csvContent += `Summary,File Size (MB),${((result.fileSize || 0) / 1024 / 1024).toFixed(2)}\n`;
    csvContent += `Summary,Source IPs,${Object.keys(result.srcIps || {}).length}\n`;
    csvContent += `Summary,Destination IPs,${Object.keys(result.dstIps || {}).length}\n`;
    
    // Protocols
    if (result.protocols) {
      Object.entries(result.protocols).forEach(([proto, count]) => {
        csvContent += `Protocol,${proto},${count}\n`;
      });
    }
    
    // IP Versions
    if (result.ipVersions) {
      Object.entries(result.ipVersions).forEach(([ver, count]) => {
        csvContent += `IP Version,${ver},${count}\n`;
      });
    }
    
    // Top Source IPs
    if (result.srcIps) {
      Object.entries(result.srcIps)
        .sort(([, a]: any, [, b]: any) => b - a)
        .slice(0, 50)
        .forEach(([ip, count]) => {
          csvContent += `Source IP,${ip},${count}\n`;
        });
    }

    // Top Destination IPs
    if (result.dstIps) {
      Object.entries(result.dstIps)
        .sort(([, a]: any, [, b]: any) => b - a)
        .slice(0, 50)
        .forEach(([ip, count]) => {
          csvContent += `Destination IP,${ip},${count}\n`;
        });
    }
    
    // Findings
    if (result.findings && result.findings.length > 0) {
      csvContent += "\nSeverity,Type,Description\n";
      result.findings.forEach((f: any) => {
        csvContent += `${f.severity},${f.type},"${f.description.replace(/"/g, '""')}"\n`;
      });
    }

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `pcap_analysis_${result.fileName || 'export'}_${new Date().getTime()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };


  const protocolData = useMemo(() => {
    if (!result || !result.protocols) return [];
    return Object.entries(result.protocols)
      .map(([name, value]) => ({ name, value: typeof value === 'number' ? value : 0 }))
      .filter(entry => entry.name.toLowerCase().includes(resultsFilter.toLowerCase()) || String(entry.value).includes(resultsFilter));
  }, [result, resultsFilter]);

  const totalProtocolPackets = useMemo(() => {
    return protocolData.reduce((acc, cur) => acc + cur.value, 0) || 1;
  }, [protocolData]);

  const ipVersionData = useMemo(() => {
    if (!result || !result.ipVersions) return [];
    return Object.entries(result.ipVersions)
      .map(([name, value]) => ({ name, value: typeof value === 'number' ? value : 0 }))
      .filter(entry => entry.name.toLowerCase().includes(resultsFilter.toLowerCase()) || String(entry.value).includes(resultsFilter));
  }, [result, resultsFilter]);

  const totalIpVersionPackets = useMemo(() => {
    return ipVersionData.reduce((acc, cur) => acc + cur.value, 0) || 1;
  }, [ipVersionData]);

  const topSrcIps = useMemo(() => {
    if (!result || !result.srcIps) return [];
    return Object.entries(result.srcIps)
      .sort(([, a]: any, [, b]: any) => b - a)
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count: typeof count === 'number' ? count : 0 }))
      .filter(entry => entry.ip.toLowerCase().includes(resultsFilter.toLowerCase()) || String(entry.count).includes(resultsFilter));
  }, [result, resultsFilter]);

  const topDstIps = useMemo(() => {
    if (!result || !result.dstIps) return [];
    return Object.entries(result.dstIps)
      .sort(([, a]: any, [, b]: any) => b - a)
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count: typeof count === 'number' ? count : 0 }))
      .filter(entry => entry.ip.toLowerCase().includes(resultsFilter.toLowerCase()) || String(entry.count).includes(resultsFilter));
  }, [result, resultsFilter]);

  const topDstPorts = useMemo(() => {
    if (!result || !result.dstPorts) return [];
    return Object.entries(result.dstPorts)
      .sort(([, a]: any, [, b]: any) => b - a)
      .slice(0, 5)
      .map(([port, count]) => ({ port: `Port ${port}`, count: typeof count === 'number' ? count : 0 }))
      .filter(entry => entry.port.toLowerCase().includes(resultsFilter.toLowerCase()) || String(entry.count).includes(resultsFilter));
  }, [result, resultsFilter]);

  return (
    <div className="space-y-6 relative">
      {/* Real-time Toast Notifications Floating Container */}
      {appAlerts.length > 0 && (
        <div className="fixed top-5 right-5 z-50 w-full max-w-sm space-y-3 pointer-events-none">
          <div className="pointer-events-auto flex items-center justify-between px-3.5 py-2 bg-zinc-950/95 backdrop-blur-md border border-red-500/40 rounded-xl shadow-xl text-xs">
            <span className="flex items-center gap-2 font-semibold text-red-400">
              <span className="w-2 h-2 rounded-full bg-red-500 animate-ping inline-block" />
              Real-Time Security Feed ({appAlerts.length})
            </span>
            <button 
              onClick={() => setAppAlerts([])}
              className="text-[11px] text-zinc-400 hover:text-zinc-100 hover:underline transition-colors px-1.5 py-0.5 rounded"
            >
              Clear All
            </button>
          </div>

          {appAlerts.map((alertItem) => (
            <div 
              key={alertItem.id} 
              className="pointer-events-auto flex items-start gap-3.5 p-4 bg-zinc-950/95 backdrop-blur-md text-zinc-100 border-2 border-red-500/80 shadow-2xl rounded-2xl animate-in fade-in slide-in-from-top-2 duration-200"
            >
              <div className="p-2.5 bg-red-500/20 text-red-500 rounded-xl shrink-0 mt-0.5">
                <ShieldAlert size={18} className="animate-pulse" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-bold text-red-500 uppercase tracking-widest bg-red-500/10 px-1.5 py-0.5 rounded">
                    HIGH SEVERITY
                  </span>
                  <span className="text-[10px] text-zinc-400 font-mono">{alertItem.timestamp}</span>
                </div>
                <h5 className="font-semibold text-sm text-zinc-100 mt-1.5 truncate">{alertItem.type}</h5>
                <p className="text-xs text-zinc-300 mt-1 leading-relaxed break-words">{alertItem.description}</p>
              </div>
              <button 
                onClick={() => setAppAlerts(prev => prev.filter(item => item.id !== alertItem.id))}
                className="p-1 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 rounded-lg transition-colors shrink-0"
                title="Dismiss alert"
              >
                <X size={16} />
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Upload Section & Alert System Controls */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4 pb-4 border-b border-zinc-100 dark:border-zinc-800">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <h3 className="text-lg font-medium">PCAP Traffic Analyzer</h3>
              <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                Supports Files Up To 300MB
              </span>
            </div>
            <p className="text-xs text-zinc-500">Deep packet inspection, security threat detection & real-time alerts for network capture files up to 300MB</p>
          </div>

          {/* Real-time Alerting System Controls */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Notification Permission Status Badge */}
            {notificationPermission === 'granted' ? (
              <div className="flex items-center gap-1.5 px-3 py-1.5 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 rounded-xl text-xs font-medium">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping inline-block" />
                <Bell size={13} />
                <span>Browser Alerts Active</span>
              </div>
            ) : notificationPermission === 'denied' ? (
              <div 
                className="flex items-center gap-1.5 px-3 py-1.5 bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20 rounded-xl text-xs font-medium" 
                title="Browser notifications are blocked in this window. In-app real-time threat banners remain active as fallback."
              >
                <BellOff size={13} />
                <span>In-App Alerts Fallback</span>
              </div>
            ) : (
              <button
                onClick={requestNotificationPermission}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium rounded-xl text-xs transition-colors shadow-sm"
                title="Grant browser permission for instant notifications when High severity security threats are detected"
              >
                <Bell size={13} />
                <span>Enable Browser Alerts</span>
              </button>
            )}

            {/* Audio Alert Sound Toggle */}
            <button
              onClick={() => setSoundEnabled(prev => !prev)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-colors ${
                soundEnabled 
                  ? 'bg-zinc-100 dark:bg-zinc-800 text-zinc-800 dark:text-zinc-200 border-zinc-200 dark:border-zinc-700' 
                  : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-400 border-zinc-200 dark:border-zinc-800'
              }`}
              title={soundEnabled ? "Audio chime alert is active" : "Audio chime alert is muted"}
            >
              {soundEnabled ? <Volume2 size={13} className="text-emerald-500" /> : <VolumeX size={13} />}
              <span className="hidden sm:inline">{soundEnabled ? 'Sound On' : 'Muted'}</span>
            </button>

            {/* Test Real-Time Alert Button */}
            <button
              onClick={handleTestAlert}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/20 rounded-xl text-xs font-medium transition-colors"
              title="Test real-time browser notification and in-app alert banner"
            >
              <Radio size={13} className="text-red-500 animate-pulse" />
              <span>Test Alert</span>
            </button>
          </div>
        </div>
        <div 
          className={`relative border-2 border-dashed rounded-2xl p-10 text-center transition-all ${
            dragActive ? 'border-emerald-500 bg-emerald-500/5' : 'border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
          }`}
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
        >
          <input
            type="file"
            className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
            onChange={handleChange}
            accept=".pcap,.pcapng"
          />
          <div className="flex flex-col items-center gap-3">
            <div className="p-4 bg-emerald-500/10 rounded-full text-emerald-600 dark:text-emerald-500">
              <Upload size={32} />
            </div>
            <div>
              <p className="text-sm font-medium">
                {file ? file.name : "Drag and drop your PCAP file here"}
              </p>
              <p className="text-xs text-zinc-500 mt-1">
                {file ? (
                  file.size > 300 * 1024 * 1024 ? (
                    <span className="text-red-500 font-bold">
                      {(file.size / 1024 / 1024).toFixed(2)} MB — Exceeds 300MB maximum size limit!
                    </span>
                  ) : (
                    <span>
                      {(file.size / 1024 / 1024).toFixed(2)} MB / 300 MB maximum capacity ({((file.size / (300 * 1024 * 1024)) * 100).toFixed(1)}%)
                    </span>
                  )
                ) : (
                  "Supports standard .pcap and .pcapng files up to 300MB."
                )}
              </p>
            </div>
          </div>
        </div>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleLoadDemoFile}
            className="px-4 py-2.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 font-semibold rounded-xl text-xs flex items-center gap-2 transition-colors border border-zinc-200 dark:border-zinc-700"
            title="Generate a 5MB sample PCAP file to test traffic analysis instantly"
          >
            <FileText size={15} className="text-emerald-500" /> Load Demo Threat Capture (5MB Sample)
          </button>

          <button
            onClick={analyzePcap}
            disabled={!file || loading || (file ? file.size > 300 * 1024 * 1024 : false)}
            className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-8 py-3 rounded-xl transition-colors flex items-center gap-2 disabled:opacity-50 shadow-md"
          >
            {loading ? <Loader2 className="animate-spin" size={18} /> : <Activity size={18} />}
            Analyze Traffic
          </button>
        </div>

        {loading && progress > 0 && (
          <div className="mt-6 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex justify-between items-end">
              <div className="space-y-1">
                <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider">Analysis Progress</div>
                <div className="text-sm font-mono text-emerald-600 dark:text-emerald-400">{progressMessage}</div>
              </div>
              <div className="text-2xl font-bold text-zinc-900 dark:text-zinc-100">
                {Math.round(progress)}<span className="text-sm font-medium text-zinc-500 ml-1">%</span>
              </div>
            </div>
            <div className="w-full bg-zinc-100 dark:bg-zinc-950 rounded-full h-2.5 overflow-hidden border border-zinc-200 dark:border-zinc-800">
              <div 
                className="bg-emerald-500 h-full rounded-full transition-all duration-500 ease-out shadow-[0_0_10px_rgba(16,185,129,0.3)]"
                style={{ width: `${progress}%` }}
              ></div>
            </div>
          </div>
        )}
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {result && (
        <div className="space-y-6">
          {/* Export Actions */}
          <div className="flex flex-wrap items-center justify-between gap-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-emerald-500/10 rounded-xl text-emerald-600 dark:text-emerald-500">
                <ShieldCheck size={20} />
              </div>
              <div>
                <h4 className="font-medium text-sm">Analysis Results</h4>
                <p className="text-xs text-zinc-500">Export your findings for reporting or further processing</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={handleExportPdf}
                disabled={exportingPdf}
                className="flex items-center gap-2 px-3.5 py-2 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-400 rounded-xl text-xs font-medium transition-colors"
                title="Export complete analysis report to PDF"
              >
                {exportingPdf ? <Loader2 size={14} className="animate-spin" /> : <FileText size={14} />}
                PDF Report
              </button>
              <button
                onClick={exportToJson}
                className="flex items-center gap-2 px-3.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-medium transition-colors"
                title="Export full raw findings to JSON"
              >
                <Download size={14} />
                JSON Report
              </button>
              <button
                onClick={exportToCsv}
                className="flex items-center gap-2 px-3.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-medium transition-colors"
                title="Export findings summary to CSV"
              >
                <Download size={14} />
                CSV Report
              </button>

              <div className="h-6 w-px bg-zinc-200 dark:bg-zinc-800 my-auto hidden sm:block" />

              <button
                onClick={exportFlowJson}
                className="flex items-center gap-1.5 px-3.5 py-2 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 rounded-xl text-xs font-medium transition-colors"
                title="Export D3 network flow topology visualization data to JSON"
              >
                <Download size={14} />
                Flow JSON
              </button>
              <button
                onClick={exportFlowCsv}
                className="flex items-center gap-1.5 px-3.5 py-2 bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 rounded-xl text-xs font-medium transition-colors shadow-sm"
                title="Export network flow connections and IP node summaries to CSV"
              >
                <Download size={14} />
                Flow CSV
              </button>
            </div>
          </div>

          <div id="pcap-report-content" className="space-y-6 pb-8">
            <div className="flex flex-col sm:flex-row gap-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl mb-2 items-center">
              <div className="flex items-center gap-2 w-full sm:max-w-md bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 focus-within:border-emerald-500 transition-colors">
                <Search size={16} className="text-zinc-400 shrink-0" />
                <input
                  type="text"
                  placeholder="Filter IPs, Protocols, Ports..."
                  value={resultsFilter}
                  onChange={(e) => setResultsFilter(e.target.value)}
                  className="bg-transparent border-none outline-none w-full text-sm text-zinc-900 dark:text-zinc-100 placeholder-zinc-500"
                />
              </div>
              
              <div className="flex items-center gap-3">
                <span className="text-sm text-zinc-500">Filter Findings:</span>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm text-zinc-700 dark:text-zinc-300 outline-none focus:border-emerald-500"
                >
                  <option value="All">All Severities</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Info">Info</option>
                </select>
              </div>
            </div>

          {/* Summary Stats */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl">
              <p className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Total Packets</p>
              <p className="text-2xl font-semibold">{(result.packetCount ?? 0).toLocaleString()}</p>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl">
              <p className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Source IPs</p>
              <p className="text-2xl font-semibold">
                {Object.keys(result.srcIps || {}).length.toLocaleString()}
              </p>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl">
              <p className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Dest IPs</p>
              <p className="text-2xl font-semibold">
                {Object.keys(result.dstIps || {}).length.toLocaleString()}
              </p>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl">
              <p className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Protocols</p>
              <p className="text-2xl font-semibold">{Object.keys(result.protocols || {}).length}</p>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl">
              <p className="text-xs text-zinc-500 uppercase tracking-wider mb-1">File Size</p>
              <p className="text-2xl font-semibold">{((result.fileSize || 0) / 1024 / 1024).toFixed(2)} MB</p>
            </div>
          </div>

          {/* Traffic Volume Over Time Line Chart & Spike Detector */}
          <PcapTrafficVolumeChart
            timeline={result.timeline}
            bytesTimeline={result.bytesTimeline}
            protocolTimeline={result.protocolTimeline}
            packets={result.packets}
            selectedTimeSecond={
              scrubbedTime !== null && scrubbedTimeMode === 'window'
                ? Math.max(0, Math.round(scrubbedTime - 1))
                : null
            }
            onSelectTimeSecond={(sec) => {
              if (sec === null) {
                setScrubbedTime(null);
                setScrubbedTimeMode('cumulative');
              } else {
                setScrubbedTime(sec + 1);
                setScrubbedTimeMode('window');
              }
            }}
          />

          {/* Statistical Summary Panel (Top 5 Talkers, Common Ports, Protocol Donut & Stacked Timeline) */}
          <PcapSummaryPanel
            srcIps={result.srcIps}
            dstIps={result.dstIps}
            srcPorts={result.srcPorts}
            dstPorts={result.dstPorts}
            protocols={result.protocols}
            packetCount={result.packetCount}
            timeline={result.timeline}
            protocolTimeline={result.protocolTimeline}
            packets={result.packets}
            onSelectIp={handleLookup}
          />

          {/* Network Traffic Flow Graph (D3 Force-Directed Diagram) */}
          {((result.srcIps && Object.keys(result.srcIps).length > 0) || 
            (result.dstIps && Object.keys(result.dstIps).length > 0) || 
            (result.conversations && result.conversations.length > 0)) && (
            <PcapTrafficFlowGraph
              srcIps={result.srcIps}
              dstIps={result.dstIps}
              conversations={result.conversations}
              srcPorts={result.srcPorts}
              dstPorts={result.dstPorts}
              fileName={result.fileName}
              packets={result.packets}
              selectedFlowFilter={selectedFlowFilter}
              onSelectFlow={(flow) => setSelectedFlowFilter(flow)}
              onSelectIp={handleLookup}
              onTimeChange={(time, mode) => {
                setScrubbedTime(time);
                setScrubbedTimeMode(mode);
              }}
            />
          )}

          {/* Packet Detail List Table */}
          {result.packets && result.packets.length > 0 && (
            <PacketDetailList
              packets={result.packets}
              selectedFlowFilter={selectedFlowFilter}
              selectedIpFilter={selectedIp}
              currentTimeFilter={scrubbedTime}
              timeWindowMode={scrubbedTimeMode}
              onClearFilter={() => {
                setSelectedFlowFilter(null);
                setSelectedIp(null);
              }}
              onSelectIp={handleLookup}
            />
          )}

          {/* Geolocation Map */}
          {result.geoLocations && result.geoLocations.length > 0 && (
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
              <div className="flex items-center gap-2 mb-6">
                <Globe size={18} className="text-zinc-400" />
                <h4 className="font-medium text-sm">Geographic IP Distribution</h4>
              </div>
              <WorldMap data={result.geoLocations} />
            </div>
          )}

          {/* Findings */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
            <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center gap-2">
              <ShieldAlert size={18} className="text-amber-500" />
              <h4 className="font-medium text-sm">Security Findings</h4>
            </div>
            <div className="p-6 space-y-4">
              {result.findings && result.findings.length > 0 ? (
                (() => {
                  const filteredFindings = result.findings.filter((f: any) => {
                    const matchesSeverity = severityFilter === 'All' || f.severity === severityFilter;
                    const matchesSearch = f.type.toLowerCase().includes(resultsFilter.toLowerCase()) || 
                                          f.description.toLowerCase().includes(resultsFilter.toLowerCase());
                    return matchesSeverity && matchesSearch;
                  });
                  
                  if (filteredFindings.length === 0) {
                    return <div className="text-sm text-zinc-500 italic p-4">No findings match your current filters.</div>;
                  }
                  
                  return filteredFindings.map((finding: any, idx: number) => (
                    <div key={idx} className="flex items-start gap-4 p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                      <div className={`p-2 rounded-lg ${finding.severity === 'High' ? 'bg-red-500/10 text-red-500' : 'bg-amber-500/10 text-amber-500'}`}>
                        <AlertTriangle size={20} />
                      </div>
                      <div>
                        <h5 className="font-medium text-sm mb-1">{finding.type}</h5>
                        <p className="text-xs text-zinc-500 leading-relaxed">
                          {renderDescriptionWithClickableIps(finding.description)}
                        </p>
                      </div>
                    </div>
                  ));
                })()
              ) : (
                <div className="flex items-center gap-3 p-4 bg-emerald-500/5 border border-emerald-500/20 rounded-xl text-emerald-600 dark:text-emerald-400">
                  <ShieldCheck size={20} />
                  <p className="text-sm">No critical security issues detected in this capture.</p>
                </div>
              )}
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* IP Versions */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <PieChartIcon size={18} className="text-zinc-400" />
                <h4 className="font-medium text-sm">IP Versions</h4>
              </div>
              <div className="space-y-3">
                {ipVersionData.map((item: any, idx: number) => {
                  const pct = Math.min(100, Math.max(10, (item.value / totalIpVersionPackets) * 100));
                  return (
                    <div key={idx} className="space-y-1">
                      <div className="flex justify-between text-xs font-mono">
                        <span className="font-bold text-zinc-800 dark:text-zinc-200">{item.name}</span>
                        <span className="text-zinc-500">{item.value} ({pct.toFixed(1)}%)</span>
                      </div>
                      <div className="w-full bg-zinc-100 dark:bg-zinc-800 rounded-full h-2 overflow-hidden">
                        <div className="bg-emerald-500 h-2 transition-all" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Protocol Distribution */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <PieChartIcon size={18} className="text-zinc-400" />
                <h4 className="font-medium text-sm">Protocol Distribution</h4>
              </div>
              <div className="space-y-3 max-h-56 overflow-y-auto pr-1">
                {protocolData.map((item: any, idx: number) => {
                  const pct = Math.min(100, Math.max(10, (item.value / totalProtocolPackets) * 100));
                  return (
                    <div key={idx} className="space-y-1">
                      <div className="flex justify-between text-xs font-mono">
                        <span className="font-bold text-zinc-800 dark:text-zinc-200">{item.name}</span>
                        <span className="text-zinc-500">{item.value} ({pct.toFixed(1)}%)</span>
                      </div>
                      <div className="w-full bg-zinc-100 dark:bg-zinc-800 rounded-full h-2 overflow-hidden">
                        <div className="bg-blue-500 h-2 transition-all" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Top Source IPs */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <BarChart3 size={18} className="text-zinc-400" />
                  <h4 className="font-medium text-sm">Source IP Frequency</h4>
                </div>
                <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Click for Intelligence</span>
              </div>
              <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
                {topSrcIps.map((item: any, idx: number) => (
                  <div 
                    key={idx}
                    onClick={() => handleLookup(item.ip)}
                    className="p-2.5 bg-zinc-50 dark:bg-zinc-800/40 hover:border-emerald-500 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono cursor-pointer transition-colors"
                  >
                    <span className="font-bold text-emerald-600 dark:text-emerald-400">{item.ip}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold">{item.count} packets</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Top Destination IPs */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <BarChart3 size={18} className="text-zinc-400" />
                  <h4 className="font-medium text-sm">Destination IP Frequency</h4>
                </div>
                <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Click for Intelligence</span>
              </div>
              <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
                {topDstIps.map((item: any, idx: number) => (
                  <div 
                    key={idx}
                    onClick={() => handleLookup(item.ip)}
                    className="p-2.5 bg-zinc-50 dark:bg-zinc-800/40 hover:border-blue-500 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono cursor-pointer transition-colors"
                  >
                    <span className="font-bold text-blue-600 dark:text-blue-400">{item.ip}</span>
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 font-bold">{item.count} packets</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* IP Intelligence Modal */}
          {selectedIp && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl w-full max-w-2xl max-h-[80vh] overflow-hidden flex flex-col shadow-2xl">
                <div className="p-6 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="p-2 bg-emerald-500/10 rounded-xl text-emerald-600 dark:text-emerald-500">
                      <Globe size={20} />
                    </div>
                    <div>
                      <h3 className="font-semibold">IP Intelligence: {selectedIp}</h3>
                      <p className="text-xs text-zinc-500">External Threat Intelligence & Host Data</p>
                    </div>
                  </div>
                  <button 
                    onClick={() => setSelectedIp(null)}
                    className="p-2 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-full transition-colors"
                  >
                    <X size={20} />
                  </button>
                </div>

                <div className="flex-1 overflow-y-auto p-6 space-y-8">
                  {/* VirusTotal Section */}
                  <section>
                    <div className="flex items-center gap-2 mb-4">
                      <Shield size={16} className="text-blue-500" />
                      <h4 className="text-sm font-medium">VirusTotal Reputation</h4>
                    </div>
                    {lookupResults[selectedIp]?.vt ? (
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                        <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-center">
                          <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Malicious</p>
                          <p className={`text-xl font-bold ${lookupResults[selectedIp].vt.data.attributes.last_analysis_stats.malicious > 0 ? 'text-red-500' : 'text-emerald-500'}`}>
                            {lookupResults[selectedIp].vt.data.attributes.last_analysis_stats.malicious}
                          </p>
                        </div>
                        <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-center">
                          <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Harmless</p>
                          <p className="text-xl font-bold text-zinc-400">
                            {lookupResults[selectedIp].vt.data.attributes.last_analysis_stats.harmless}
                          </p>
                        </div>
                        <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-center">
                          <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Reputation</p>
                          <p className="text-xl font-bold">
                            {lookupResults[selectedIp].vt.data.attributes.reputation}
                          </p>
                        </div>
                      </div>
                    ) : (
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-xs text-zinc-500 italic">
                        No VirusTotal data available for this IP.
                      </div>
                    )}
                  </section>

                  {/* Shodan Section */}
                  <section>
                    <div className="flex items-center gap-2 mb-4">
                      <Search size={16} className="text-amber-500" />
                      <h4 className="text-sm font-medium">Shodan Host Intelligence</h4>
                    </div>
                    {lookupResults[selectedIp]?.shodan ? (
                      <div className="space-y-4">
                        <div className="grid grid-cols-2 gap-4">
                          <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                            <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Organization</p>
                            <p className="text-sm font-medium">{lookupResults[selectedIp].shodan.org || 'Unknown'}</p>
                          </div>
                          <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                            <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Location</p>
                            <p className="text-sm font-medium">
                              {lookupResults[selectedIp].shodan.city}, {lookupResults[selectedIp].shodan.country_name}
                            </p>
                          </div>
                        </div>
                        <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
                          <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-2">Open Ports</p>
                          <div className="flex flex-wrap gap-2">
                            {lookupResults[selectedIp].shodan.ports?.map((port: number) => (
                              <span key={port} className="px-2 py-1 bg-zinc-200 dark:bg-zinc-800 rounded text-[10px] font-mono">
                                {port}
                              </span>
                            ))}
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-xs text-zinc-500 italic">
                        No Shodan data available for this IP.
                      </div>
                    )}
                  </section>

                  {/* Any.Run Sandbox Section */}
                  <section>
                    <div className="flex items-center gap-2 mb-4">
                      <Globe size={16} className="text-purple-500" />
                      <h4 className="text-sm font-medium">app.any.run Sandbox Intelligence</h4>
                    </div>
                    {lookupResults[selectedIp]?.anyrun ? (
                      <div className="space-y-4">
                        <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl flex items-center justify-between">
                          <div>
                            <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Sandbox Verdict</p>
                            <p className={`text-sm font-bold uppercase ${lookupResults[selectedIp].anyrun.verdict === 'malicious' ? 'text-red-500' : 'text-emerald-500'}`}>
                              {lookupResults[selectedIp].anyrun.verdict}
                            </p>
                          </div>
                          <div>
                            <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">Threat Level</p>
                            <p className="text-sm font-bold text-zinc-800 dark:text-zinc-200 uppercase">
                              {lookupResults[selectedIp].anyrun.threatLevel}
                            </p>
                          </div>
                        </div>
                        {lookupResults[selectedIp].anyrun.mitreAttck?.length > 0 && (
                          <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl space-y-2">
                            <p className="text-[10px] text-zinc-500 uppercase tracking-wider">MITRE ATT&CK Indicators</p>
                            <div className="flex flex-wrap gap-2">
                              {lookupResults[selectedIp].anyrun.mitreAttck.map((mitre: string, i: number) => (
                                <span key={i} className="px-2 py-1 bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20 rounded text-[10px] font-mono">
                                  {mitre}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl text-xs text-zinc-500 italic">
                        No Any.Run sandbox reports available for this IP.
                      </div>
                    )}
                  </section>
                </div>

                <div className="p-6 border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 flex justify-between items-center">
                  <p className="text-[10px] text-zinc-500 italic">Data provided by Shodan and VirusTotal APIs</p>
                  <a 
                    href={`https://www.virustotal.com/gui/ip-address/${selectedIp}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs text-emerald-600 dark:text-emerald-400 font-medium flex items-center gap-1 hover:underline"
                  >
                    View on VirusTotal <ExternalLink size={12} />
                  </a>
                </div>
              </div>
            </div>
          )}

          {/* Port Stats */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
              <div className="flex items-center gap-2 mb-4">
                <Activity size={18} className="text-zinc-400" />
                <h4 className="font-medium text-sm">Top Destination Ports</h4>
              </div>
              <div className="space-y-3">
                {topDstPorts.map((port: any, idx: number) => (
                  <div key={idx} className="flex items-center justify-between p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                    <span className="text-sm font-mono">{port.port}</span>
                    <span className="text-xs text-zinc-500">{port.count} packets</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
              <div className="flex items-center gap-2 mb-4">
                <Info size={18} className="text-zinc-400" />
                <h4 className="font-medium text-sm">Traffic Analysis Note</h4>
              </div>
              <div className="prose prose-sm dark:prose-invert">
                <p className="text-xs text-zinc-500 leading-relaxed">
                  This analyzer performs deep packet inspection on IPv4 traffic. It identifies common protocols (TCP, UDP, ICMP) and scans for cleartext credentials in HTTP and FTP sessions. 
                  <br /><br />
                  For encrypted traffic (HTTPS, SSH, etc.), only metadata like IP addresses and ports are analyzed.
                </p>
                <div className="mt-4 flex items-center gap-2 text-xs text-emerald-600 dark:text-emerald-400 font-medium">
                  <ShieldCheck size={14} />
                  <span>Analysis complete for {result.fileName}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
      )}
    </div>
  );
}
