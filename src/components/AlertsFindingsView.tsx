import React, { useState } from 'react';
import { ShieldAlert, AlertTriangle, Search, CheckCircle2 } from 'lucide-react';

interface AlertsFindingsViewProps {
  pcapResult: any;
}

export default function AlertsFindingsView({ pcapResult }: AlertsFindingsViewProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('All');

  const findings = pcapResult?.findings || [
    { type: 'Cleartext HTTP Credentials', severity: 'High', description: 'Potential cleartext credentials detected in HTTP traffic.' },
    { type: 'Potential Port Scan', severity: 'High', description: 'Source IP targeted a large number of unique ports.' },
    { type: 'SMB Traffic Detected', severity: 'Medium', description: 'SMB traffic detected on port 445.' }
  ];

  const filtered = findings.filter((f: any) => {
    const matchesSev = severityFilter === 'All' || f.severity === severityFilter;
    const matchesSearch = f.type.toLowerCase().includes(searchTerm.toLowerCase()) || f.description.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesSev && matchesSearch;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div>
          <h2 className="text-lg font-bold flex items-center gap-2">
            <ShieldAlert className="text-red-500" size={20} />
            Security Alerts & Findings Management
          </h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Centralized security alerts categorized by threat severity and confidence indicators.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="relative">
            <Search size={16} className="absolute left-3 top-2.5 text-zinc-400" />
            <input
              type="text"
              placeholder="Search alerts..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="pl-9 pr-4 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs font-mono w-56 focus:outline-none focus:ring-2 focus:ring-red-500"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs font-semibold"
          >
            <option value="All">All Severities</option>
            <option value="High">High / Critical</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
      </div>

      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-12 text-center text-zinc-400 text-xs">
            No security alerts match the selected criteria.
          </div>
        ) : (
          filtered.map((f: any, idx: number) => (
            <div key={idx} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex items-start gap-4 shadow-sm">
              <div className={`p-2.5 rounded-xl ${f.severity === 'High' ? 'bg-red-500/10 text-red-500' : 'bg-amber-500/10 text-amber-500'}`}>
                <AlertTriangle size={20} />
              </div>
              <div className="flex-1 space-y-1">
                <div className="flex items-center justify-between">
                  <h4 className="font-bold text-sm text-zinc-900 dark:text-zinc-100">{f.type}</h4>
                  <span className={`px-2.5 py-0.5 rounded text-[10px] font-bold border ${
                    f.severity === 'High' ? 'bg-red-500/15 text-red-600 border-red-500/30' : 'bg-amber-500/15 text-amber-600 border-amber-500/30'
                  }`}>
                    {f.severity} Severity
                  </span>
                </div>
                <p className="text-xs text-zinc-500 leading-relaxed">{f.description}</p>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
