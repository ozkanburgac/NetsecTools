import { useState, useEffect } from 'react';

export interface HistoryItem {
  id: string;
  date: string;
  tool: string;
  target: string;
  result: any;
}

export function useScanHistory(toolName: string) {
  const [history, setHistory] = useState<HistoryItem[]>([]);

  useEffect(() => {
    const saved = localStorage.getItem(`history_${toolName}`);
    if (saved) {
      try {
        setHistory(JSON.parse(saved));
      } catch (e) {
        console.error("Failed to parse history", e);
      }
    }
  }, [toolName]);

  const addToHistory = (target: string, result: any) => {
    const newItem: HistoryItem = {
      id: crypto.randomUUID(),
      date: new Date().toISOString(),
      tool: toolName,
      target,
      result
    };
    
    const updated = [newItem, ...history].slice(0, 50); // Keep last 50
    setHistory(updated);
    localStorage.setItem(`history_${toolName}`, JSON.stringify(updated));
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem(`history_${toolName}`);
  };

  return { history, addToHistory, clearHistory };
}
