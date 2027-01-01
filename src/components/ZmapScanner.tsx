import React, { useState, useEffect } from 'react';
import { Terminal, Loader2, AlertTriangle, Download, History, FileText, Globe } from 'lucide-react';
import { useScanHistory } from '../hooks/useScanHistory';
import { downloadJson } from '../utils/export';

import { getApiUrl } from '../utils/api';
import ReconScannerBar from './ReconScannerBar';

export default function ZmapScanner({
  initialTarget,
  onPivotTool,
}: {
  initialTarget?: string | null;
  onPivotTool?: (toolId: string, target?: string) => void;
}) {
  const [target, setTarget] = useState(initialTarget || '');
  const [port, setPort] = useState('80');
  const [rate, setRate] = useState('');
  const [bandwidth, setBandwidth] = useState('');
  const [maxResults, setMaxResults] = useState('');
  const [customFlags, setCustomFlags] = useState('');

  useEffect(() => {
    if (initialTarget) {
      setTarget(initialTarget);
    }
  }, [initialTarget]);

  const [showHistory, setShowHistory] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  const [progress, setProgress] = useState(0);
  const [progressMessage, setProgressMessage] = useState('');

  const { history, addToHistory, clearHistory } = useScanHistory('zmap');

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    
    if (!target) {
      setError('Target is required (IP, CIDR, or ASN)');
      return;
    }

    setLoading(true);
    setProgress(0);
    setProgressMessage('Initializing ZMap scan...');
    setError('');
    setResult(null);

    try {
      const response = await fetch(getApiUrl('/api/zmap'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          target, 
          port,
          rate,
          bandwidth,
          maxResults,
          customFlags
        })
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
        buffer = lines.pop() || ''; // Keep the last incomplete line in the buffer
        
        for (const line of lines) {
          if (!line.trim()) continue;
          try {
            const data = JSON.parse(line);
            if (data.type === 'progress') {
              setProgress(data.percent);
              setProgressMessage(data.message);
            } else if (data.type === 'result') {
              setProgress(100);
              setProgressMessage('Scan complete');
              const finalResult = { target: data.target, output: data.output, date: new Date().toISOString() };
              setResult(finalResult);
              addToHistory(data.target, finalResult);
            } else if (data.type === 'error') {
              throw new Error(data.error);
            }
          } catch (e) {
            console.error("Error parsing JSON chunk", e);
          }
        }
      }
    } catch (err: any) {
      setError(err.message || "An unknown error occurred during the scan.");
    } finally {
      setLoading(false);
    }
  };

  const loadHistoryItem = (item: any) => {
    setResult(item.result);
    setTarget(item.target);
    setShowHistory(false);
  };

  return (
    <div className="space-y-6">
      <ReconScannerBar activeTool="zmap" target={target} onPivotTool={onPivotTool} />
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-medium">ZMap Scanner</h3>
          <button 
            onClick={() => setShowHistory(!showHistory)}
            className="text-zinc-400 hover:text-emerald-600 transition-colors flex items-center gap-2 text-sm"
          >
            <History size={16} />
            {showHistory ? 'Hide History' : 'Show History'}
          </button>
        </div>

        {showHistory && (
          <div className="mb-6 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
            <div className="flex justify-between items-center mb-3">
              <h4 className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Recent Scans</h4>
              <button onClick={clearHistory} className="text-xs text-red-600 dark:text-red-400 hover:text-red-300">Clear All</button>
            </div>
            {history.length === 0 ? (
              <p className="text-sm text-zinc-500">No scan history yet.</p>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {history.map(item => (
                  <div key={item.id} onClick={() => loadHistoryItem(item)} className="flex justify-between items-center p-2 hover:bg-white dark:bg-zinc-900 rounded-lg cursor-pointer group">
                    <div>
                      <div className="text-sm text-emerald-600 dark:text-emerald-400 font-medium">{item.target}</div>
                      <div className="text-xs text-zinc-500">{new Date(item.date).toLocaleString()}</div>
                    </div>
                    <div className="text-xs text-zinc-400 group-hover:text-zinc-400">View</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <form onSubmit={handleScan} className="flex flex-col gap-4">
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="flex-1">
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="Enter IP, CIDR (e.g., 192.168.1.0/24), or AS (e.g., AS15169)"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Target can be a single IP, a CIDR subnet, or an AS string"
                required
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
              title="Execute the ZMap scan"
            >
              {loading ? <Loader2 className="animate-spin" size={18} /> : <Globe size={18} />}
              Run ZMap
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4">
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">Target Port (-p)</label>
              <input
                type="number"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="80"
                min="1"
                max="65535"
                className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
            
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">Scan Rate (--rate)</label>
              <div className="flex items-center gap-2">
                <input
                  type="number"
                  value={rate}
                  onChange={(e) => setRate(e.target.value)}
                  placeholder="e.g., 10000"
                  min="1"
                  className="flex-1 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                />
                <span className="text-xs text-zinc-500">pps</span>
              </div>
            </div>
            
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">Bandwidth (-B)</label>
              <input
                type="text"
                value={bandwidth}
                onChange={(e) => setBandwidth(e.target.value)}
                placeholder="e.g., 10M"
                className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
            
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <label className="block text-xs font-medium text-zinc-500 uppercase tracking-wider mb-2">Max Results (-n)</label>
              <input
                type="number"
                value={maxResults}
                onChange={(e) => setMaxResults(e.target.value)}
                placeholder="e.g., 1000"
                min="1"
                className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
            <label className="block text-xs text-zinc-500 mb-1">Custom Flags (e.g., --seed=123)</label>
            <input
              type="text"
              value={customFlags}
              onChange={(e) => setCustomFlags(e.target.value)}
              placeholder="--seed=123"
              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-4 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
            />
          </div>
        </form>
      </div>

      {loading && progress > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
          <div className="flex justify-between items-end">
            <div className="space-y-1">
              <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider">Scan Progress</div>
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
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {result && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
          <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex justify-between items-center">
            <h4 className="font-medium text-sm flex items-center gap-2">
              <Globe size={16} />
              ZMap Results for {result.target}
            </h4>
            <div className="flex gap-4 items-center">
              <button 
                onClick={() => downloadJson(result, `zmap-scan-${result.target}`)}
                className="p-2 text-zinc-400 hover:text-emerald-600 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors"
                title="Export as JSON"
              >
                <Download size={18} />
              </button>
            </div>
          </div>
          
          <div className="p-6">
            <div className="bg-zinc-950 rounded-xl p-4 overflow-x-auto border border-zinc-800">
              <pre className="font-mono text-xs text-emerald-400 whitespace-pre-wrap">
                {result.output || "No responsive IPs found."}
              </pre>
            </div>
            
            {result.output && result.output.length > 0 && (
              <div className="mt-4 text-sm text-zinc-500">
                Found {result.output.trim().split('\n').length} responding IPs on port {port}.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
