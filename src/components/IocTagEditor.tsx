import React, { useState } from 'react';
import { Plus, Tag, X } from 'lucide-react';
import { clsx } from 'clsx';

export type AssignableSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export const ASSIGNABLE_SEVERITIES: readonly AssignableSeverity[] = [
  'Critical',
  'High',
  'Medium',
  'Low',
];

export const DEFAULT_SUGGESTED_TAGS: readonly string[] = [
  'c2',
  'phishing',
  'ransomware',
  'apt',
  'scanner',
  'watchlist',
  'internal-incident',
  'exfiltration',
];

export function normalizeClientTag(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:/ -]/g, '')
    .replace(/\s+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
}

interface SeverityLevelSelectorProps {
  value: string;
  onChange: (severity: AssignableSeverity) => void;
  testIdPrefix: string;
  disabled?: boolean;
}

export function SeverityLevelSelector({
  value,
  onChange,
  testIdPrefix,
  disabled = false,
}: SeverityLevelSelectorProps) {
  const getActiveClasses = (level: AssignableSeverity) => {
    if (level === 'Critical') {
      return 'bg-red-600/15 border-red-500/50 text-red-700 dark:text-red-300 font-semibold';
    }
    if (level === 'High') {
      return 'bg-orange-500/15 border-orange-500/50 text-orange-700 dark:text-orange-300 font-semibold';
    }
    if (level === 'Medium') {
      return 'bg-amber-500/15 border-amber-500/50 text-amber-800 dark:text-amber-300 font-semibold';
    }
    return 'bg-sky-500/15 border-sky-500/50 text-sky-700 dark:text-sky-300 font-semibold';
  };

  return (
    <div
      role="group"
      aria-label="Severity level assignment"
      data-testid={`${testIdPrefix}-severity-group`}
      className="grid grid-cols-4 gap-1.5"
    >
      {ASSIGNABLE_SEVERITIES.map((level) => {
        const active = value === level;
        return (
          <button
            key={level}
            type="button"
            disabled={disabled}
            aria-pressed={active}
            data-testid={`${testIdPrefix}-severity-${level.toLowerCase()}`}
            onClick={() => onChange(level)}
            className={clsx(
              'px-2.5 py-1.5 rounded-lg border text-xs transition-colors whitespace-nowrap text-center',
              active
                ? getActiveClasses(level)
                : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:border-zinc-300 dark:hover:border-zinc-600'
            )}
          >
            {level}
          </button>
        );
      })}
    </div>
  );
}

interface IocTagEditorProps {
  tags: string[];
  onChange: (nextTags: string[]) => void;
  existingPool?: string[];
  testIdPrefix: string;
  disabled?: boolean;
}

export default function IocTagEditor({
  tags,
  onChange,
  existingPool = [],
  testIdPrefix,
  disabled = false,
}: IocTagEditorProps) {
  const [draft, setDraft] = useState('');

  const addTagsFromRaw = (rawValue: string) => {
    const parts = rawValue
      .split(/[,;\n]+/)
      .map(normalizeClientTag)
      .filter(Boolean);
    if (parts.length === 0) return;

    const merged = Array.from(new Set([...tags, ...parts])).slice(0, 20);
    onChange(merged);
    setDraft('');
  };

  const handleRemoveTag = (tagToRemove: string) => {
    onChange(tags.filter((t) => t !== tagToRemove));
  };

  const quickSuggestions = Array.from(
    new Set([...DEFAULT_SUGGESTED_TAGS, ...existingPool.map(normalizeClientTag).filter(Boolean)])
  )
    .filter((t) => !tags.includes(t))
    .slice(0, 10);

  return (
    <div data-testid={`${testIdPrefix}-tag-editor`} className="space-y-2">
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Tag
            size={12}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none"
          />
          <input
            type="text"
            disabled={disabled}
            data-testid={`${testIdPrefix}-tag-input`}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ',') {
                e.preventDefault();
                addTagsFromRaw(draft);
              }
            }}
            placeholder="Add custom tag (e.g. apt-29, finance-phish) and press Enter"
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-emerald-500"
          />
        </div>
        <button
          type="button"
          disabled={disabled || !normalizeClientTag(draft)}
          data-testid={`${testIdPrefix}-add-tag-btn`}
          onClick={() => addTagsFromRaw(draft)}
          className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-45 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-800 dark:text-zinc-200 inline-flex items-center gap-1 transition-colors whitespace-nowrap shrink-0"
        >
          <Plus size={12} />
          Add Tag
        </button>
      </div>

      {/* Assigned Tags */}
      {tags.length > 0 ? (
        <div
          data-testid={`${testIdPrefix}-assigned-tags`}
          className="flex flex-wrap items-center gap-1.5"
        >
          {tags.map((tag) => (
            <span
              key={tag}
              data-testid={`${testIdPrefix}-tag-item-${tag}`}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/30 font-mono text-[11px] text-emerald-700 dark:text-emerald-300"
            >
              <span>#{tag}</span>
              <button
                type="button"
                disabled={disabled}
                aria-label={`Remove tag ${tag}`}
                data-testid={`${testIdPrefix}-remove-tag-${tag}`}
                onClick={() => handleRemoveTag(tag)}
                className="text-emerald-600/70 dark:text-emerald-400/70 hover:text-red-500 transition-colors"
              >
                <X size={11} />
              </button>
            </span>
          ))}
        </div>
      ) : (
        <div className="text-[11px] text-zinc-400">
          No custom tags assigned yet (up to 20 tags per indicator).
        </div>
      )}

      {/* Quick-add Suggestions */}
      {quickSuggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          <span className="text-[10px] font-medium text-zinc-400 whitespace-nowrap">Quick tags:</span>
          {quickSuggestions.map((tag) => (
            <button
              key={tag}
              type="button"
              disabled={disabled || tags.length >= 20}
              data-testid={`${testIdPrefix}-suggest-tag-${tag}`}
              onClick={() => addTagsFromRaw(tag)}
              className="px-2 py-0.5 rounded-md bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-[10px] font-mono text-zinc-600 dark:text-zinc-300 transition-colors whitespace-nowrap"
            >
              + {tag}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
