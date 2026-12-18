import { useState } from 'react';
import { History, ShieldAlert, ShieldCheck, ShieldX, Trash2 } from 'lucide-react';
import type { RecentScanSummary, VerdictLevel } from '../types/virustotal.ts';

interface RecentScansPanelProps {
  scans: RecentScanSummary[];
  activeReportId: string | null;
  onSelectScan: (scan: RecentScanSummary) => void;
  onClearHistory: () => void;
}

function getVerdictMeta(verdict: VerdictLevel) {
  switch (verdict) {
    case 'Malicious':
      return { icon: ShieldX, textClass: 'text-rose-400' };
    case 'Suspicious':
      return { icon: ShieldAlert, textClass: 'text-amber-400' };
    default:
      return { icon: ShieldCheck, textClass: 'text-emerald-400' };
  }
}

function formatTimestamp(ts: number): string {
  return new Date(ts).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function RecentScansPanel({
  scans,
  activeReportId,
  onSelectScan,
  onClearHistory,
}: RecentScansPanelProps) {
  const [confirmingClear, setConfirmingClear] = useState(false);

  return (
    <aside
      id="recent-scans"
      aria-label="Recent Scans"
      className="rounded-xl border border-slate-800/80 bg-[#0b111b]/80 p-5 backdrop-blur-md"
    >
      <div className="flex items-center justify-between gap-3 border-b border-slate-800/75 pb-3.5">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-slate-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">Recent Scans</h2>
          <span className="font-mono text-xs text-slate-500 tabular-nums">({scans.length})</span>
        </div>

        {scans.length > 0 && !confirmingClear && (
          <button
            type="button"
            onClick={() => setConfirmingClear(true)}
            className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-slate-400 transition-colors hover:bg-slate-800/80 hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>
        )}

        {confirmingClear && (
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                onClearHistory();
                setConfirmingClear(false);
              }}
              className="rounded bg-rose-500/20 px-2 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/30"
            >
              Confirm
            </button>
            <button
              type="button"
              onClick={() => setConfirmingClear(false)}
              className="rounded px-2 py-1 text-xs text-slate-400 hover:bg-slate-800"
            >
              Cancel
            </button>
          </div>
        )}
      </div>

      {scans.length === 0 ? (
        <div className="py-10 text-center">
          <p className="text-sm font-medium text-slate-300">No scans recorded yet</p>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-500">
            Completed URL, file, hash, domain, and IP reports are stored locally in your browser
            for instant re-view.
          </p>
        </div>
      ) : (
        <ul className="mt-3 max-h-[540px] divide-y divide-slate-800/60 overflow-y-auto">
          {scans.map((scan) => {
            const { icon: Icon, textClass } = getVerdictMeta(scan.verdict);
            const isSelected = scan.id === activeReportId;
            const flagged = scan.maliciousCount + scan.suspiciousCount;

            return (
              <li key={scan.id}>
                <button
                  type="button"
                  onClick={() => onSelectScan(scan)}
                  className={`w-full rounded-lg px-3 py-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    isSelected
                      ? 'bg-emerald-500/10 ring-1 ring-inset ring-emerald-500/30'
                      : 'hover:bg-slate-900/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${textClass}`}>
                      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>{scan.verdict}</span>
                    </span>
                    <span className="font-mono text-xs text-slate-300 tabular-nums">
                      {flagged}/{scan.totalEngines}
                    </span>
                  </div>

                  <p
                    className="mt-1.5 truncate font-mono text-xs text-slate-200"
                    title={scan.target}
                  >
                    {scan.target}
                  </p>

                  <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-500">
                    <span>{scan.resolvedType.toUpperCase()}</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">{formatTimestamp(scan.timestamp)}</span>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
