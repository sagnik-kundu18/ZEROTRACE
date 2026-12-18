import type { ApiErrorResponse } from '../types/virustotal.ts';

export class ApiClientError extends Error {
  status: number;
  code?: ApiErrorResponse['code'];
  retryAfterSeconds?: number;

  constructor(
    message: string,
    status: number,
    code?: ApiErrorResponse['code'],
    retryAfterSeconds?: number
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function summarizeNonJsonBody(text: string): string {
  const withoutTags = text.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  if (!withoutTags) return '';
  return withoutTags.length > 160 ? `${withoutTags.slice(0, 157)}...` : withoutTags;
}

export async function safeFetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const endpointPath = url.split('?')[0] || url;
  const res = await fetch(url, init);
  const text = await res.text();

  let parsed: unknown = null;
  if (text.trim().length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      const snippet = summarizeNonJsonBody(text);
      const detail = snippet || res.statusText || 'Non-JSON response received';
      throw new ApiClientError(
        `API endpoint ${endpointPath} returned HTTP ${res.status}: ${detail}`,
        res.status,
        res.status === 404 ? 'NOT_FOUND' : 'UPSTREAM_ERROR'
      );
    }
  }

  if (!res.ok) {
    const apiErr = (parsed && typeof parsed === 'object' ? parsed : {}) as Partial<ApiErrorResponse>;
    throw new ApiClientError(
      apiErr.error || `API endpoint ${endpointPath} returned HTTP ${res.status}.`,
      res.status,
      apiErr.code ?? 'UPSTREAM_ERROR',
      apiErr.retryAfterSeconds
    );
  }

  if (parsed === null) {
    throw new ApiClientError(
      `API endpoint ${endpointPath} returned an empty response (HTTP ${res.status}).`,
      res.status,
      'UPSTREAM_ERROR'
    );
  }

  return parsed as T;
}
