import React, { useState, useEffect } from 'react';
import { Fingerprint, AlertCircle, CheckCircle2, Loader2, ShieldAlert, Monitor, Globe, Cpu, Hash, Search, Clock, MapPin } from 'lucide-react';
import * as fpjs from '@fingerprintjs/fingerprintjs-pro';
import { getApiUrl } from '../utils/api';

export default function BrowserFingerprint() {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fingerprintData, setFingerprintData] = useState<any | null>(null);
  const [apiKeyMissing, setApiKeyMissing] = useState(false);

  const [lookupVisitorId, setLookupVisitorId] = useState('');
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupData, setLookupData] = useState<any | null>(null);

  useEffect(() => {
    const apiKey = import.meta.env.VITE_FINGERPRINT_PUBLIC_KEY;
    if (!apiKey || apiKey === 'YOUR_FINGERPRINT_PUBLIC_KEY') {
      setApiKeyMissing(true);
    }
  }, []);

  const analyzeFingerprint = async () => {
    setLoading(true);
    setError(null);
    setFingerprintData(null);

    const apiKey = import.meta.env.VITE_FINGERPRINT_PUBLIC_KEY;

    try {
      // Initialize the agent
      const fpPromise = fpjs.load({
        apiKey: apiKey,
        region: 'us' // Default region, can be configured if needed
      });

      const fp = await fpPromise;
      const result = await fp.get({ extendedResult: true });
      
      setFingerprintData(result);
      setLookupVisitorId(result.visitorId); // Auto-fill the lookup field
    } catch (err: any) {
      console.error(err);
      setError(err.message || 'Failed to generate browser fingerprint. Check your API key and network connection.');
    } finally {
      setLoading(false);
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const visitorId = lookupVisitorId.trim();
    if (!visitorId) return;

    // Simple alphanumeric check for visitor ID
    if (!/^[a-zA-Z0-9]+$/.test(visitorId)) {
      setLookupError('Invalid Visitor ID format. Should only contain alphanumeric characters.');
      return;
    }

    setLookupLoading(true);
    setLookupError(null);
    setLookupData(null);

    try {
      const response = await fetch(getApiUrl(`/api/fingerprint/lookup/${encodeURIComponent(lookupVisitorId.trim())}`));
      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'Failed to lookup visitor history');
      }

      setLookupData(data);
    } catch (err: any) {
      console.error(err);
      setLookupError(err.message || 'Failed to lookup visitor history. Check your server configuration.');
    } finally {
      setLookupLoading(false);
    }
  };

  if (apiKeyMissing) {
    return (
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-8">
        <div className="flex items-center gap-4 mb-6">
          <div className="p-3 bg-rose-500/10 rounded-xl text-rose-600 dark:text-rose-400">
            <AlertCircle size={24} />
          </div>
          <div>
            <h2 className="text-xl font-semibold">Fingerprint API Key Required</h2>
            <p className="text-zinc-500 text-sm mt-1">Configure your environment variables to use this tool.</p>
          </div>
        </div>
        <div className="bg-zinc-50 dark:bg-zinc-950 rounded-xl p-6 border border-zinc-200 dark:border-zinc-800">
          <p className="text-sm text-zinc-600 dark:text-zinc-400 mb-4">
            To use the Browser Fingerprint tool, you need a public API key from Fingerprint Pro.
          </p>
          <ol className="list-decimal list-inside space-y-2 text-sm text-zinc-600 dark:text-zinc-400 mb-6">
            <li>Go to <a href="https://dashboard.fingerprint.com" target="_blank" rel="noreferrer" className="text-emerald-600 dark:text-emerald-400 hover:underline">dashboard.fingerprint.com</a> and sign up or log in.</li>
            <li>Navigate to <strong>App Settings</strong> &gt; <strong>API Keys</strong>.</li>
            <li>Copy your <strong>Public API Key</strong>.</li>
            <li>Add it to your <code className="bg-zinc-200 dark:bg-zinc-800 px-1.5 py-0.5 rounded">.env</code> file as <code className="bg-zinc-200 dark:bg-zinc-800 px-1.5 py-0.5 rounded">VITE_FINGERPRINT_PUBLIC_KEY</code>.</li>
            <li>Restart the development server.</li>
          </ol>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-8">
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-emerald-500/10 rounded-xl text-emerald-600 dark:text-emerald-400">
              <Fingerprint size={24} />
            </div>
            <div>
              <h2 className="text-xl font-semibold">Browser Fingerprint</h2>
              <p className="text-zinc-500 text-sm mt-1">Analyze your device identity using Fingerprint Pro.</p>
            </div>
          </div>
          <button
            onClick={analyzeFingerprint}
            disabled={loading}
            className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-700 text-white px-6 py-2.5 rounded-xl font-medium transition-all disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {loading ? <Loader2 size={18} className="animate-spin" /> : <Fingerprint size={18} />}
            {loading ? 'Analyzing...' : 'Analyze My Browser'}
          </button>
        </div>

        {error && (
          <div className="bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/20 rounded-xl p-4 flex items-start gap-3 text-rose-600 dark:text-rose-400 mb-6">
            <AlertCircle size={20} className="shrink-0 mt-0.5" />
            <p className="text-sm">{error}</p>
          </div>
        )}

        {!fingerprintData && !loading && !error && (
          <div className="text-center py-12 bg-zinc-50 dark:bg-zinc-950 rounded-2xl border border-zinc-200 dark:border-zinc-800 border-dashed">
            <Fingerprint size={48} className="mx-auto text-zinc-300 dark:text-zinc-700 mb-4" />
            <p className="text-zinc-500">Click "Analyze My Browser" to generate your unique device fingerprint.</p>
          </div>
        )}

        {fingerprintData && (
          <div className="space-y-6">
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
                <div>
                  <p className="text-sm text-zinc-500 uppercase tracking-wider font-medium mb-1">Visitor ID</p>
                  <div className="flex items-center gap-3">
                    <span className="text-2xl font-mono font-bold text-emerald-600 dark:text-emerald-400">
                      {fingerprintData.visitorId}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-4">
                  <div className="bg-white dark:bg-zinc-900 px-4 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 text-center">
                    <p className="text-xs text-zinc-500 uppercase">Confidence</p>
                    <p className="font-semibold text-zinc-800 dark:text-zinc-200">
                      {(fingerprintData.confidence.score * 100).toFixed(1)}%
                    </p>
                  </div>
                  {fingerprintData.incognito && (
                    <div className="bg-rose-50 dark:bg-rose-500/10 px-4 py-2 rounded-lg border border-rose-200 dark:border-rose-500/20 text-center flex items-center gap-2 text-rose-600 dark:text-rose-400">
                      <ShieldAlert size={16} />
                      <span className="font-semibold text-sm">Incognito</span>
                    </div>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
                  <div className="flex items-center gap-2 text-zinc-500 mb-3">
                    <Globe size={16} />
                    <h3 className="text-sm font-medium uppercase tracking-wider">Network & Location</h3>
                  </div>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-zinc-500">IP Address:</span>
                      <span className="font-mono">{fingerprintData.ip}</span>
                    </div>
                    {fingerprintData.ipLocation && (
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Location:</span>
                        <span className="text-right">
                          {fingerprintData.ipLocation.city?.name}, {fingerprintData.ipLocation.country?.name}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
                  <div className="flex items-center gap-2 text-zinc-500 mb-3">
                    <Monitor size={16} />
                    <h3 className="text-sm font-medium uppercase tracking-wider">Browser Details</h3>
                  </div>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Browser:</span>
                      <span>{fingerprintData.browserName} {fingerprintData.browserVersion}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">OS:</span>
                      <span>{fingerprintData.os} {fingerprintData.osVersion}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Device:</span>
                      <span>{fingerprintData.device || 'Desktop'}</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 overflow-hidden">
              <div className="flex items-center gap-2 text-zinc-500 mb-4">
                <Hash size={16} />
                <h3 className="text-sm font-medium uppercase tracking-wider">Raw Fingerprint Data</h3>
              </div>
              <div className="bg-white dark:bg-zinc-900 rounded-xl border border-zinc-200 dark:border-zinc-800 p-4 overflow-x-auto">
                <pre className="text-xs font-mono text-zinc-600 dark:text-zinc-400">
                  {JSON.stringify(fingerprintData, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-8">
        <div className="flex items-center gap-4 mb-6">
          <div className="p-3 bg-blue-500/10 rounded-xl text-blue-600 dark:text-blue-400">
            <Search size={24} />
          </div>
          <div>
            <h2 className="text-xl font-semibold">Visitor History Lookup</h2>
            <p className="text-zinc-500 text-sm mt-1">Query the Fingerprint Server API for historical visits.</p>
          </div>
        </div>

        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-4 mb-8">
          <input
            type="text"
            value={lookupVisitorId}
            onChange={(e) => setLookupVisitorId(e.target.value)}
            placeholder="Enter Visitor ID..."
            className="flex-1 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-blue-500 transition-colors font-mono"
            required
          />
          <button
            type="submit"
            disabled={lookupLoading || !lookupVisitorId.trim()}
            className="bg-blue-600 hover:bg-blue-700 text-white px-6 py-3 rounded-xl font-medium transition-all disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2"
          >
            {lookupLoading ? <Loader2 size={18} className="animate-spin" /> : <Search size={18} />}
            Lookup History
          </button>
        </form>

        {lookupError && (
          <div className="bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/20 rounded-xl p-4 flex items-start gap-3 text-rose-600 dark:text-rose-400 mb-6">
            <AlertCircle size={20} className="shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p className="text-sm font-medium">Lookup Failed</p>
              <p className="text-sm">{lookupError}</p>
              {lookupError.includes('FINGERPRINT_SECRET_KEY') && (
                <p className="text-xs mt-2 opacity-80">
                  You need to add your Fingerprint Secret API Key to the server's environment variables to use the Server API.
                </p>
              )}
            </div>
          </div>
        )}

        {lookupData && lookupData.visits && (
          <div className="space-y-4">
            <h3 className="text-sm font-medium text-zinc-500 uppercase tracking-wider mb-4">
              Recent Visits ({lookupData.visits.length})
            </h3>
            <div className="space-y-3">
              {lookupData.visits.map((visit: any, idx: number) => (
                <div key={visit.requestId || idx} className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Clock size={14} className="text-zinc-400" />
                      <span className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
                        {new Date(visit.time).toLocaleString()}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-xs text-zinc-500">
                      <span className="font-mono bg-zinc-200 dark:bg-zinc-800 px-1.5 py-0.5 rounded">
                        {visit.ip}
                      </span>
                      {visit.ipLocation && (
                        <span className="flex items-center gap-1">
                          <MapPin size={12} />
                          {visit.ipLocation.city?.name}, {visit.ipLocation.country?.name}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-sm text-zinc-700 dark:text-zinc-300">
                      {visit.browserDetails?.browserName} {visit.browserDetails?.browserVersion}
                    </div>
                    <div className="text-xs text-zinc-500">
                      {visit.browserDetails?.os} {visit.browserDetails?.osVersion}
                    </div>
                  </div>
                </div>
              ))}
            </div>
            
            <div className="mt-6 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 overflow-hidden">
              <div className="flex items-center gap-2 text-zinc-500 mb-3">
                <Hash size={14} />
                <h4 className="text-xs font-medium uppercase tracking-wider">Raw API Response</h4>
              </div>
              <div className="bg-white dark:bg-zinc-900 rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 overflow-x-auto">
                <pre className="text-xs font-mono text-zinc-600 dark:text-zinc-400">
                  {JSON.stringify(lookupData, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
