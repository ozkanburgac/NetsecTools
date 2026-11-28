import axios from 'axios';

// Use VITE_API_URL from environment variables, or fallback to empty string (relative path)
const API_URL = import.meta.env.VITE_API_URL || '';

export const apiClient = axios.create({
  baseURL: API_URL,
});

export const getApiUrl = (path: string) => {
  return `${API_URL}${path}`;
};

export interface SafeJsonResult<T> {
  ok: boolean;
  status: number;
  data: T | null;
  error: string | null;
  isNonJson: boolean;
  aborted?: boolean;
}

export async function fetchApiJson<T = unknown>(
  path: string,
  init?: RequestInit
): Promise<SafeJsonResult<T>> {
  try {
    const headers = new Headers(init?.headers || {});
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json');
    }

    const res = await fetch(getApiUrl(path), {
      cache: 'no-store',
      ...init,
      headers,
    });

    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    const rawText = await res.text();
    const trimmed = rawText.trim();
    const looksLikeHtml =
      trimmed.startsWith('<!doctype') ||
      trimmed.startsWith('<!DOCTYPE') ||
      trimmed.startsWith('<html') ||
      trimmed.startsWith('<HTML') ||
      trimmed.startsWith('<');

    const looksLikeJson =
      contentType.includes('application/json') ||
      contentType.includes('+json') ||
      (!looksLikeHtml && (trimmed.startsWith('{') || trimmed.startsWith('[')));

    if (!looksLikeJson) {
      return {
        ok: false,
        status: res.status,
        data: null,
        error: res.ok
          ? 'API returned a non-JSON response (backend may be restarting).'
          : `HTTP ${res.status}`,
        isNonJson: true,
      };
    }

    let parsed: any = null;
    try {
      parsed = trimmed ? JSON.parse(trimmed) : null;
    } catch {
      return {
        ok: false,
        status: res.status,
        data: null,
        error: 'Invalid JSON payload received from API.',
        isNonJson: true,
      };
    }

    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        data: parsed as T | null,
        error:
          (parsed && typeof parsed.error === 'string' && parsed.error) ||
          `HTTP ${res.status}`,
        isNonJson: false,
      };
    }

    return {
      ok: true,
      status: res.status,
      data: parsed as T,
      error: null,
      isNonJson: false,
    };
  } catch (err: any) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err?.message || 'Network request failed',
      isNonJson: false,
      aborted: err?.name === 'AbortError',
    };
  }
}

