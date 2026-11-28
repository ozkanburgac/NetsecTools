import React, { useState, useEffect } from 'react';
import { Terminal, Loader2, Play, Settings2, Activity, Globe, Zap, Info, Search, Mail } from 'lucide-react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { apiClient, getApiUrl } from '../utils/api';

function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

export default function NetworkTools() {
  const [activeCategory, setActiveCategory] = useState('connectivity');
  const [target, setTarget] = useState('example.com');
  const [tool, setTool] = useState('traceroute');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [progress, setProgress] = useState(0);
  const [progressMessage, setProgressMessage] = useState('');

  // Iperf specific options
  const [iperfPort, setIperfPort] = useState(5201);
  const [iperfProtocol, setIperfProtocol] = useState('TCP');
  const [iperfDuration, setIperfDuration] = useState(10);
  const [iperfStreams, setIperfStreams] = useState(1);

  // Packet Sender specific options
  const [authUsername, setAuthUsername] = useState(() => localStorage.getItem('packetSenderUsername') || '');
  const [authPassword, setAuthPassword] = useState(() => localStorage.getItem('packetSenderPassword') || '');
  const [packetContent, setPacketContent] = useState(() => localStorage.getItem('packetSenderContent') || 'HELO example.com\n');
  const [transmissionInterval, setTransmissionInterval] = useState(() => Number(localStorage.getItem('packetSenderInterval')) || 1000);
  const [transmissionCount, setTransmissionCount] = useState(() => Number(localStorage.getItem('packetSenderCount')) || 3);

  // We need to set the target URL from localStorage if the tool is packet_sender
  // But target is shared across tools. We can initialize it, or handle it in a useEffect.
  useEffect(() => {
    if (tool === 'packet_sender') {
      const savedUrl = localStorage.getItem('packetSenderUrl');
      if (savedUrl) setTarget(savedUrl);
    }
  }, [tool]);

  const categories = [
    { id: 'connectivity', name: 'Connectivity', icon: Activity, tools: [
      { id: 'traceroute', name: 'Traceroute', desc: 'Trace the path packets take to a destination.' },
      { id: 'telnet', name: 'Telnet (Port 80)', desc: 'Test basic TCP connectivity to port 80.' },
    ]},
    { id: 'web', name: 'Web Diagnostics', icon: Globe, tools: [
      { id: 'curl', name: 'Curl (HTTP)', desc: 'Get HTTP headers and response data.' },
      { id: 'options', name: 'HTTP Options', desc: 'Discover supported HTTP methods for a URL.' },
    ]},
    { id: 'performance', name: 'Performance', icon: Zap, tools: [
      { id: 'iperf', name: 'Iperf (v2)', desc: 'Network bandwidth measurement tool.' },
      { id: 'iperf3', name: 'Iperf3', desc: 'Modern network bandwidth measurement tool.' },
    ]},
    { id: 'lookup', name: 'Info & Lookup', icon: Search, tools: [
      { id: 'whois', name: 'Whois', desc: 'Lookup domain or IP address ownership information.' },
      { id: 'dns_lookup', name: 'DNS Lookup', desc: 'Quick DNS record retrieval.' },
    ]},
    { id: 'mail', name: 'Email & Packets', icon: Mail, tools: [
      { id: 'packet_sender', name: 'Packet / SMTP Sender', desc: 'Send custom packets or emails at intervals with auth.' },
    ]},
  ];

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setResult(null);

    try {
      if (tool === 'iperf' || tool === 'iperf3' || tool === 'packet_sender') {
        setResult({ tool, target, output: '' });
        
        let endpoint = '/api/iperf';
        let bodyPayload: any = { 
          target, 
          version: tool,
          port: iperfPort,
          protocol: iperfProtocol,
          duration: iperfDuration,
          streams: iperfStreams
        };

        let progressInterval: NodeJS.Timeout | null = null;
        if (tool === 'iperf' || tool === 'iperf3') {
          setProgress(0);
          setProgressMessage('Connecting to server...');
          let elapsed = 0;
          progressInterval = setInterval(() => {
            elapsed += 1;
            const p = Math.min((elapsed / iperfDuration) * 100, 99);
            setProgress(p);
            setProgressMessage(`Running test... ${elapsed}s / ${iperfDuration}s`);
          }, 1000);
        } else if (tool === 'packet_sender') {
          endpoint = '/api/packet_sender';
          bodyPayload = {
            url: target,
            username: authUsername,
            password: authPassword,
            content: packetContent,
            interval: transmissionInterval,
            count: transmissionCount
          };
          setProgress(0);
          setProgressMessage('Sending packets...');
          let sent = 0;
          progressInterval = setInterval(() => {
            sent += 1;
            const p = Math.min((sent / transmissionCount) * 100, 99);
            setProgress(p);
            setProgressMessage(`Sent ${sent} / ${transmissionCount} packets`);
          }, transmissionInterval);
        }

        try {
          const response = await fetch(getApiUrl(endpoint), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyPayload)
          });

          if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(errData.error || `Server error: ${response.status}`);
          }

          const reader = response.body?.getReader();
          if (!reader) throw new Error("Stream not supported");

          const decoder = new TextDecoder();
          let buffer = '';

          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            buffer = lines.pop() || '';
            
            for (const line of lines) {
              if (!line.trim()) continue;
              try {
                const data = JSON.parse(line);
                if (data.type === 'chunk') {
                  setResult((prev: any) => ({
                    ...prev,
                    output: prev.output + data.text
                  }));
                } else if (data.type === 'error') {
                  throw new Error(data.error);
                }
              } catch (e) {
                console.error("Error parsing JSON chunk", e);
              }
            }
          }
          
          setProgress(100);
          setProgressMessage('Complete');
        } finally {
          if (progressInterval) clearInterval(progressInterval);
        }
      } else {
        const res = await apiClient.post('/api/nettools', { target, tool });
        setResult(res.data);
      }
    } catch (err: any) {
      setError(err.response?.data?.error || err.message);
    } finally {
      setLoading(false);
    }
  };

  const isIperf = tool === 'iperf' || tool === 'iperf3';
  const isPacketSender = tool === 'packet_sender';
  const currentCategory = categories.find(c => c.id === activeCategory);

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
        {/* Category Tabs */}
        <div className="flex border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-900/50">
          {categories.map((cat) => {
            const Icon = cat.icon;
            return (
              <button
                key={cat.id}
                onClick={() => {
                  setActiveCategory(cat.id);
                  setTool(cat.tools[0].id);
                }}
                className={cn(
                  "flex-1 flex items-center justify-center gap-2 px-4 py-4 text-sm font-medium transition-all border-b-2",
                  activeCategory === cat.id
                    ? "text-emerald-600 dark:text-emerald-400 border-emerald-500 bg-white dark:bg-zinc-900"
                    : "text-zinc-500 border-transparent hover:text-zinc-700 dark:hover:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                )}
              >
                <Icon size={16} />
                <span className="hidden sm:inline">{cat.name}</span>
              </button>
            );
          })}
        </div>

        <div className="p-6">
          <form onSubmit={handleRun} className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
              <div className="md:col-span-4">
                <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">Select Tool</label>
                <div className="grid grid-cols-1 gap-2">
                  {currentCategory?.tools.map(t => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => {
                        setTool(t.id);
                        if (t.id === 'iperf') setIperfPort(5001);
                        if (t.id === 'iperf3') setIperfPort(5201);
                      }}
                      className={cn(
                        "text-left px-4 py-3 rounded-xl text-sm transition-all border",
                        tool === t.id
                          ? "bg-emerald-500/10 border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
                          : "bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-zinc-300 dark:hover:border-zinc-700"
                      )}
                    >
                      <div className="font-medium">{t.name}</div>
                      <div className="text-[10px] opacity-70 mt-0.5">{t.desc}</div>
                    </button>
                  ))}
                </div>
              </div>

              <div className="md:col-span-8 space-y-4">
                <div>
                  <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">
                    {isPacketSender ? 'URL Definition (e.g., smtp://host:587)' : 'Target Host / IP'}
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={target}
                      onChange={(e) => setTarget(e.target.value)}
                      placeholder={isPacketSender ? "smtp://smtp.example.com:587" : "e.g., example.com or 8.8.8.8"}
                      className="flex-1 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      required
                    />
                    <button
                      type="submit"
                      disabled={loading}
                      className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50 whitespace-nowrap"
                    >
                      {loading ? <Loader2 className="animate-spin" size={18} /> : <Play size={18} />}
                      Run
                    </button>
                  </div>
                </div>

                {isPacketSender && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Auth Username (Optional)</label>
                      <input
                        type="text"
                        value={authUsername}
                        onChange={(e) => setAuthUsername(e.target.value)}
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Auth Password (Optional)</label>
                      <input
                        type="password"
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Packet Content / Email Body</label>
                      <textarea
                        value={packetContent}
                        onChange={(e) => setPacketContent(e.target.value)}
                        rows={3}
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Transmission Interval (ms)</label>
                      <input
                        type="number"
                        value={transmissionInterval}
                        onChange={(e) => setTransmissionInterval(Number(e.target.value))}
                        min="100"
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Transmission Count</label>
                      <input
                        type="number"
                        value={transmissionCount}
                        onChange={(e) => setTransmissionCount(Number(e.target.value))}
                        min="1"
                        max="20"
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                  </div>
                )}

                {isIperf && (
                  <div className="grid grid-cols-2 gap-4 p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Port</label>
                      <input
                        type="number"
                        value={iperfPort}
                        onChange={(e) => setIperfPort(Number(e.target.value))}
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Protocol</label>
                      <select
                        value={iperfProtocol}
                        onChange={(e) => setIperfProtocol(e.target.value)}
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      >
                        <option value="TCP">TCP</option>
                        <option value="UDP">UDP</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Duration (s)</label>
                      <input
                        type="number"
                        value={iperfDuration}
                        onChange={(e) => setIperfDuration(Number(e.target.value))}
                        min="1"
                        max="60"
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-1 uppercase tracking-wider">Parallel Streams</label>
                      <input
                        type="number"
                        value={iperfStreams}
                        onChange={(e) => setIperfStreams(Number(e.target.value))}
                        min="1"
                        max="10"
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                      />
                    </div>
                  </div>
                )}
              </div>
            </div>
          </form>
        </div>
      </div>

      {loading && progress > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
          <div className="flex justify-between items-end">
            <div className="space-y-1">
              <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider">Progress</div>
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

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm">
          {error}
        </div>
      )}

      {result && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
          <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex justify-between items-center">
            <h4 className="font-medium text-sm text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 flex items-center gap-2">
              <Terminal size={16} />
              Output for {result.target} ({result.tool})
            </h4>
          </div>
          
          <div className="p-6 bg-zinc-50 dark:bg-[#0c0c0c] overflow-x-auto">
            <pre className="font-mono text-sm text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap">
              {result.output}
              {loading && (isIperf || isPacketSender) && <span className="animate-pulse">_</span>}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

