import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import type { EngineResult, ScanReport, VerdictLevel } from '../types/virustotal.ts';
import { formatBytes } from '../utils/crypto.ts';

interface ThreatReportViewProps {
  report: ScanReport;
}

type EngineFilter = 'all' | 'malicious' | 'suspicious' | 'harmless' | 'undetected';

const VERDICT_STYLES: Record<
  VerdictLevel,
  {
    badgeClass: string;
    barTextClass: string;
    icon: typeof ShieldCheck;
    summary: string;
  }
> = {
  Clean: {
    badgeClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    barTextClass: 'text-emerald-400',
    icon: ShieldCheck,
    summary: 'No security vendors flagged this target as malicious or suspicious.',
  },
  Suspicious: {
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    barTextClass: 'text-amber-400',
    icon: ShieldAlert,
    summary: 'One or more security vendors marked this target as suspicious.',
  },
  Malicious: {
    badgeClass: 'border-rose-500/45 bg-rose-500/15 text-rose-300',
    barTextClass: 'text-rose-400',
    icon: ShieldX,
    summary: 'Security vendors detected active malware, phishing, or malicious indicators.',
  },
};

function formatAnalysisDate(unixSeconds: number | null): string {
  if (!unixSeconds) return 'Just now';
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getSafeExternalUrl(raw?: string): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function ThreatReportView({ report }: ThreatReportViewProps) {
  const [engineQuery, setEngineQuery] = useState('');
  const [engineFilter, setEngineFilter] = useState<EngineFilter>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const verdictStyle = VERDICT_STYLES[report.verdict];
  const VerdictIcon = verdictStyle.icon;
  const flaggedCount = report.maliciousCount + report.suspiciousCount;
  const total = Math.max(report.totalEngines, 1);

  const malPct = (report.maliciousCount / total) * 100;
  const suspPct = (report.suspiciousCount / total) * 100;
  const harmPct = (report.harmlessCount / total) * 100;
  const undetPct = Math.max(0, 100 - malPct - suspPct - harmPct);

  const filteredEngines = useMemo(() => {
    const q = engineQuery.trim().toLowerCase();
    return report.engines.filter((engine) => {
      if (engineFilter !== 'all' && engine.category !== engineFilter) {
        return false;
      }
      if (!q) return true;
      return (
        engine.engine_name.toLowerCase().includes(q) ||
        (engine.result ?? '').toLowerCase().includes(q) ||
        engine.category.toLowerCase().includes(q)
      );
    });
  }, [report.engines, engineFilter, engineQuery]);

  function handleExportJson() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    const safeSlug = report.target.replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 48);
    anchor.download = `zerotrace-report-${safeSlug || 'scan'}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  async function handleCopy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(label);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard unavailable
    }
  }

  const safePermalink = getSafeExternalUrl(report.vtPermalink);
  const categoryValues = Object.entries(report.categories);

  const filterCounts: { id: EngineFilter; label: string; count: number }[] = [
    { id: 'all', label: 'All Engines', count: report.engines.length },
    { id: 'malicious', label: 'Malicious', count: report.maliciousCount },
    { id: 'suspicious', label: 'Suspicious', count: report.suspiciousCount },
    { id: 'harmless', label: 'Harmless', count: report.harmlessCount },
    { id: 'undetected', label: 'Undetected', count: report.undetectedCount },
  ];

  const metadataRows: { label: string; value: string; mono?: boolean; copyable?: boolean }[] = [
    { label: 'Target', value: report.target, mono: true, copyable: true },
    { label: 'Indicator Type', value: report.resolvedType.toUpperCase() },
    { label: 'Last Analysis', value: formatAnalysisDate(report.lastAnalysisDate), mono: true },
    ...(report.reputation !== null
      ? [{ label: 'Community Reputation', value: String(report.reputation), mono: true }]
      : []),
    ...(report.metadata.finalUrl && report.metadata.finalUrl !== report.target
      ? [{ label: 'Final Destination URL', value: report.metadata.finalUrl, mono: true, copyable: true }]
      : []),
    ...(report.metadata.title ? [{ label: 'Page Title', value: report.metadata.title }] : []),
    ...(report.metadata.fileName
      ? [{ label: 'File Name', value: report.metadata.fileName, mono: true }]
      : []),
    ...(report.metadata.fileSize !== undefined
      ? [{ label: 'File Size', value: formatBytes(report.metadata.fileSize), mono: true }]
      : []),
    ...(report.metadata.fileType ? [{ label: 'File Type', value: report.metadata.fileType }] : []),
    ...(report.metadata.sha256
      ? [{ label: 'SHA-256', value: report.metadata.sha256, mono: true, copyable: true }]
      : []),
    ...(report.metadata.sha1
      ? [{ label: 'SHA-1', value: report.metadata.sha1, mono: true, copyable: true }]
      : []),
    ...(report.metadata.md5
      ? [{ label: 'MD5', value: report.metadata.md5, mono: true, copyable: true }]
      : []),
    ...(report.metadata.registrar ? [{ label: 'Registrar', value: report.metadata.registrar }] : []),
    ...(report.metadata.asOwner
      ? [
          {
            label: 'Network / ASN',
            value: report.metadata.asn
              ? `AS${report.metadata.asn} · ${report.metadata.asOwner}`
              : report.metadata.asOwner,
          },
        ]
      : []),
    ...(report.metadata.network
      ? [{ label: 'CIDR Block', value: report.metadata.network, mono: true }]
      : []),
    ...(report.metadata.country ? [{ label: 'Country', value: report.metadata.country }] : []),
  ];

  return (
    <section
      aria-label="Threat Report"
      className="rounded-xl border border-slate-800/80 bg-[#0b111b]/85 p-5 backdrop-blur-md sm:p-7"
    >
      {/* Top Verdict Summary */}
      <div className="flex flex-col gap-5 border-b border-slate-800/75 pb-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0 space-y-2.5">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-semibold ${verdictStyle.badgeClass}`}
            >
              <VerdictIcon className="h-4 w-4" aria-hidden="true" />
              <span>{report.verdict}</span>
            </span>

            <span className="font-mono text-sm font-semibold text-slate-100 tabular-nums">
              {flaggedCount} / {report.totalEngines} engines flagged
            </span>
          </div>

          <h2 className="break-all font-mono text-base font-medium text-slate-100 sm:text-lg">
            {report.target}
          </h2>
          <p className="text-sm text-slate-400">{verdictStyle.summary}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {safePermalink && (
            <a
              href={safePermalink}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-lg border border-slate-700/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800/80"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              <span>VirusTotal Report</span>
            </a>
          )}
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-2 whitespace-nowrap rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Visual Breakdown Bar + 4-Column Tabular Metrics */}
      <div className="space-y-4 border-b border-slate-800/75 py-6">
        <div
          aria-label="Detection breakdown distribution"
          className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-900"
        >
          {malPct > 0 && (
            <div
              style={{ width: `${malPct}%` }}
              className="bg-rose-500"
              title={`Malicious: ${report.maliciousCount}`}
            />
          )}
          {suspPct > 0 && (
            <div
              style={{ width: `${suspPct}%` }}
              className="bg-amber-400"
              title={`Suspicious: ${report.suspiciousCount}`}
            />
          )}
          {harmPct > 0 && (
            <div
              style={{ width: `${harmPct}%` }}
              className="bg-emerald-500"
              title={`Harmless: ${report.harmlessCount}`}
            />
          )}
          {undetPct > 0 && (
            <div
              style={{ width: `${undetPct}%` }}
              className="bg-slate-700"
              title={`Undetected: ${report.undetectedCount}`}
            />
          )}
        </div>

        <div className="grid grid-cols-2 divide-y divide-slate-800/70 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <div className="py-2 sm:pr-4">
            <span className="block text-xs text-slate-400">Malicious</span>
            <span className="mt-1 block font-mono text-2xl font-semibold text-rose-400 tabular-nums">
              {report.maliciousCount}
            </span>
          </div>
          <div className="py-2 sm:px-4">
            <span className="block text-xs text-slate-400">Suspicious</span>
            <span className="mt-1 block font-mono text-2xl font-semibold text-amber-400 tabular-nums">
              {report.suspiciousCount}
            </span>
          </div>
          <div className="py-2 sm:px-4">
            <span className="block text-xs text-slate-400">Harmless</span>
            <span className="mt-1 block font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
              {report.harmlessCount}
            </span>
          </div>
          <div className="py-2 sm:pl-4">
            <span className="block text-xs text-slate-400">Undetected</span>
            <span className="mt-1 block font-mono text-2xl font-semibold text-slate-300 tabular-nums">
              {report.undetectedCount}
            </span>
          </div>
        </div>
      </div>

      {/* Target Metadata */}
      <div className="border-b border-slate-800/75 py-6">
        <h3 className="text-sm font-semibold text-slate-100">Target Metadata</h3>
        <dl className="mt-4 grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2">
          {metadataRows.map((row) => (
            <div key={row.label} className="min-w-0 border-b border-slate-800/40 pb-2.5">
              <dt className="text-xs text-slate-400">{row.label}</dt>
              <dd className="mt-1 flex items-center justify-between gap-2">
                <span
                  className={`truncate text-sm text-slate-100 ${
                    row.mono ? 'font-mono tabular-nums' : ''
                  }`}
                  title={row.value}
                >
                  {row.value}
                </span>
                {row.copyable && (
                  <button
                    type="button"
                    onClick={() => handleCopy(row.label, row.value)}
                    aria-label={`Copy ${row.label}`}
                    className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                  >
                    {copiedKey === row.label ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                  </button>
                )}
              </dd>
            </div>
          ))}
        </dl>

        {(categoryValues.length > 0 || report.tags.length > 0) && (
          <div className="mt-4 flex flex-wrap gap-x-8 gap-y-2 text-xs text-slate-400">
            {categoryValues.length > 0 && (
              <div>
                <span className="font-medium text-slate-300">Categories: </span>
                <span>
                  {categoryValues
                    .slice(0, 5)
                    .map(([vendor, cat]) => `${vendor}: ${cat}`)
                    .join(' · ')}
                </span>
              </div>
            )}
            {report.tags.length > 0 && (
              <div>
                <span className="font-medium text-slate-300">Tags: </span>
                <span className="font-mono">{report.tags.join(' · ')}</span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Vendor Verdict Table */}
      <div className="pt-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Security Vendor Verdicts
            </h3>
            <p className="text-xs text-slate-400">
              Showing {filteredEngines.length} of {report.engines.length} engines
            </p>
          </div>

          <div className="relative w-full sm:w-64">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={engineQuery}
              onChange={(e) => setEngineQuery(e.target.value)}
              placeholder="Filter vendor or detection..."
              aria-label="Filter security vendors"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950/80 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none"
            />
          </div>
        </div>

        {/* Category Filter Buttons */}
        <div className="mt-4 flex flex-wrap items-center gap-1.5">
          {filterCounts.map((item) => {
            const active = engineFilter === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setEngineFilter(item.id)}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35'
                    : 'bg-slate-900/70 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <span>{item.label}</span>
                <span className="font-mono tabular-nums text-[11px] opacity-80">
                  {item.count}
                </span>
              </button>
            );
          })}
        </div>

        {/* Table */}
        {filteredEngines.length === 0 ? (
          <div className="mt-4 rounded-lg border border-slate-800/70 bg-slate-950/40 px-4 py-8 text-center">
            <p className="text-sm text-slate-300">No vendor verdicts match your filter.</p>
            <button
              type="button"
              onClick={() => {
                setEngineFilter('all');
                setEngineQuery('');
              }}
              className="mt-3 rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="mt-4 max-h-[460px] overflow-auto rounded-lg border border-slate-800/80">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 z-10 bg-slate-950/95 text-slate-400 backdrop-blur-sm">
                <tr className="border-b border-slate-800">
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Vendor Engine
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Verdict
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Detection Label
                  </th>
                  <th scope="col" className="hidden px-4 py-2.5 text-right font-medium sm:table-cell">
                    Method
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 bg-slate-950/35">
                {filteredEngines.map((engine) => (
                  <EngineRow key={engine.engine_name} engine={engine} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

function EngineRow({ engine }: { engine: EngineResult }) {
  const isMalicious = engine.category === 'malicious';
  const isSuspicious = engine.category === 'suspicious';
  const isHarmless = engine.category === 'harmless';

  const statusColor = isMalicious
    ? 'text-rose-400'
    : isSuspicious
      ? 'text-amber-400'
      : isHarmless
        ? 'text-emerald-400'
        : 'text-slate-400';

  const VerdictCellIcon = isMalicious
    ? ShieldX
    : isSuspicious
      ? ShieldAlert
      : ShieldCheck;

  const formattedCategory =
    engine.category.charAt(0).toUpperCase() + engine.category.slice(1).replace(/-/g, ' ');

  return (
    <tr className="h-10 transition-colors hover:bg-slate-900/50">
      <td className="px-4 py-2 font-medium text-slate-200 whitespace-nowrap">
        {engine.engine_name}
      </td>
      <td className="px-4 py-2 whitespace-nowrap">
        <span className={`inline-flex items-center gap-1.5 font-medium ${statusColor}`}>
          {(isMalicious || isSuspicious || isHarmless) && (
            <VerdictCellIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          )}
          <span>{formattedCategory}</span>
        </span>
      </td>
      <td className="px-4 py-2 font-mono text-slate-300">
        {engine.result ? engine.result : <span className="text-slate-500">—</span>}
      </td>
      <td className="hidden px-4 py-2 text-right font-mono text-slate-400 sm:table-cell">
        {engine.method || '—'}
      </td>
    </tr>
  );
}
