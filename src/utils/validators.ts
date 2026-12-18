import type { VerdictLevel } from '../types/virustotal.ts';

export const MAX_DIRECT_UPLOAD_BYTES = 4 * 1024 * 1024; // 4 MB limit for Vercel compatibility

export function computeVerdict(malicious: number, suspicious: number): VerdictLevel {
  if (malicious > 0) return 'Malicious';
  if (suspicious > 0) return 'Suspicious';
  return 'Clean';
}

export function validateUrlInput(raw: string): { valid: true; normalized: string } | { valid: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'Please enter a URL to scan.' };
  }
  if (trimmed.length > 2048) {
    return { valid: false, error: 'URL exceeds the 2048-character maximum length.' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, error: 'URL cannot contain spaces or whitespace.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Enter a valid URL starting with http:// or https:// (e.g., https://example.com).' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: 'Only http:// and https:// URLs are supported.' };
  }

  if (!parsed.hostname || (!parsed.hostname.includes('.') && !isValidIPv4(parsed.hostname) && !parsed.hostname.startsWith('['))) {
    return { valid: false, error: 'Enter a URL with a valid domain name or IP address.' };
  }

  return { valid: true, normalized: parsed.toString() };
}

export function validateHashInput(
  raw: string
): { valid: true; normalized: string; algorithm: 'MD5' | 'SHA-1' | 'SHA-256' } | { valid: false; error: string } {
  const normalized = raw.trim().toLowerCase();
  if (!normalized) {
    return { valid: false, error: 'Please enter an MD5, SHA-1, or SHA-256 file hash.' };
  }

  if (!/^[a-f0-9]+$/.test(normalized)) {
    return { valid: false, error: 'Hashes must contain only hexadecimal characters (0–9, a–f).' };
  }

  if (normalized.length === 32) {
    return { valid: true, normalized, algorithm: 'MD5' };
  }
  if (normalized.length === 40) {
    return { valid: true, normalized, algorithm: 'SHA-1' };
  }
  if (normalized.length === 64) {
    return { valid: true, normalized, algorithm: 'SHA-256' };
  }

  return {
    valid: false,
    error: `Invalid hash length (${normalized.length} chars). Expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256).`,
  };
}

export function isValidIPv4(input: string): boolean {
  const parts = input.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

export function isValidIPv6(input: string): boolean {
  if (!input || input.length > 45 || !input.includes(':')) return false;
  if (/[^0-9a-fA-F:]/.test(input)) return false;
  const doubleColonParts = input.split('::');
  if (doubleColonParts.length > 2) return false;

  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    if (left.length + right.length >= 8) return false;
    return [...left, ...right].every((group) => /^[0-9a-fA-F]{1,4}$/.test(group));
  }

  const groups = input.split(':');
  if (groups.length !== 8) return false;
  return groups.every((group) => /^[0-9a-fA-F]{1,4}$/.test(group));
}

export function isValidDomain(input: string): boolean {
  if (!input || input.length > 253) return false;
  if (input.startsWith('.') || input.endsWith('.')) return false;
  const labels = input.split('.');
  if (labels.length < 2) return false;

  const tld = labels[labels.length - 1];
  if (!/^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$/.test(tld)) {
    return false;
  }

  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-zA-Z0-9-]+$/.test(label) &&
      !label.startsWith('-') &&
      !label.endsWith('-')
  );
}

export function validateDomainOrIpInput(
  raw: string
): { valid: true; normalized: string; kind: 'domain' | 'ip' } | { valid: false; error: string } {
  const normalized = raw.trim().toLowerCase();
  if (!normalized) {
    return { valid: false, error: 'Please enter a domain name, IPv4, or IPv6 address.' };
  }
  if (normalized.includes('://') || normalized.includes('/') || /\s/.test(normalized)) {
    return {
      valid: false,
      error: 'Enter a bare domain or IP without http:// or paths (e.g., example.com or 8.8.8.8).',
    };
  }

  if (isValidIPv4(normalized) || isValidIPv6(normalized)) {
    return { valid: true, normalized, kind: 'ip' };
  }

  if (isValidDomain(normalized)) {
    return { valid: true, normalized, kind: 'domain' };
  }

  return {
    valid: false,
    error: 'Enter a valid domain (e.g., example.com), IPv4 (e.g., 1.1.1.1), or IPv6 address.',
  };
}

export function encodeUrlToVtId(url: string): string {
  // Base64url without trailing '=' padding as required by VirusTotal v3 /urls/{id}
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(url, 'utf-8').toString('base64url');
  }
  const bytes = new TextEncoder().encode(url);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
