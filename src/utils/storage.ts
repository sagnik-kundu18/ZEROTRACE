import type { RecentScanSummary, ScanReport } from '../types/virustotal.ts';

const STORAGE_KEY = 'zerotrace.recent_scans.v1';
const MAX_RECENT_SCANS = 25;

export function loadRecentScans(): RecentScanSummary[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is RecentScanSummary =>
        Boolean(item) &&
        typeof item.id === 'string' &&
        typeof item.target === 'string' &&
        typeof item.verdict === 'string' &&
        Boolean(item.report)
    );
  } catch {
    return [];
  }
}

export function saveScanToHistory(report: ScanReport): RecentScanSummary[] {
  const existing = loadRecentScans();
  const summary: RecentScanSummary = {
    id: report.id,
    target: report.target,
    scanType: report.scanType,
    resolvedType: report.resolvedType,
    verdict: report.verdict,
    maliciousCount: report.maliciousCount,
    suspiciousCount: report.suspiciousCount,
    totalEngines: report.totalEngines,
    timestamp: report.timestamp,
    report,
  };

  // Deduplicate by target + resolvedType so re-scanning updates the top entry
  const filtered = existing.filter(
    (entry) => !(entry.target === summary.target && entry.resolvedType === summary.resolvedType)
  );
  const next = [summary, ...filtered].slice(0, MAX_RECENT_SCANS);

  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // If localStorage quota is full, trim oldest entries and retry once
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next.slice(0, 8)));
    } catch {
      // Ignore storage errors in private/restricted browsers
    }
  }
  return next;
}

export function clearScanHistory(): RecentScanSummary[] {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
  return [];
}
