import { useRef, useState } from 'react';
import { CyberBackground } from './components/CyberBackground.tsx';
import { RecentScansPanel } from './components/RecentScansPanel.tsx';
import { ScannerPanel } from './components/ScannerPanel.tsx';
import { ThreatReportView } from './components/ThreatReportView.tsx';
import type { RecentScanSummary, ScanReport } from './types/virustotal.ts';
import { clearScanHistory, loadRecentScans, saveScanToHistory } from './utils/storage.ts';

export default function App() {
  const [recentScans, setRecentScans] = useState<RecentScanSummary[]>(() => loadRecentScans());
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [focusSignal, setFocusSignal] = useState(0);
  const reportAnchorRef = useRef<HTMLDivElement | null>(null);

  function handleReportReady(report: ScanReport) {
    setActiveReport(report);
    const updated = saveScanToHistory(report);
    setRecentScans(updated);
    window.requestAnimationFrame(() => {
      reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }

  function handleSelectRecent(scan: RecentScanSummary) {
    setActiveReport(scan.report);
    window.requestAnimationFrame(() => {
      reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }

  function handleClearHistory() {
    setRecentScans(clearScanHistory());
  }

  function handleNewScan() {
    setFocusSignal((n) => n + 1);
    document.getElementById('scanner')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  return (
    <div className="relative min-h-screen text-slate-100">
      <CyberBackground />

      {/* 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#060a10]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1280px] items-center justify-between gap-8 px-4 py-3.5 sm:px-6 lg:px-8">
          {/* Zone 1: Single-element brand wordmark */}
          <a
            href="#scanner"
            className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0"
          >
            ZeroTrace
          </a>

          {/* Zone 2: 4 concise single-line navigation links */}
          <nav
            aria-label="Primary"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400"
          >
            <a
              href="#scanner"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 hover:underline hover:underline-offset-4"
            >
              Scanner
            </a>
            <a
              href="#recent-scans"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 hover:underline hover:underline-offset-4"
            >
              Recent Scans
            </a>
            <a
              href="#coverage"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 hover:underline hover:underline-offset-4"
            >
              Coverage
            </a>
            <a
              href="#api-guide"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 hover:underline hover:underline-offset-4"
            >
              API Guide
            </a>
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={handleNewScan}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 whitespace-nowrap shrink-0 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              New Scan
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1280px] space-y-12 px-4 py-8 sm:px-6 sm:py-12 lg:px-8">
        {/* Hero Headline */}
        <section className="max-w-3xl space-y-3">
          <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50 [text-wrap:balance] sm:text-4xl lg:text-[2.75rem] lg:leading-[1.12]">
            Multi-engine threat inspection with zero friction
          </h1>
          <p className="text-sm leading-relaxed text-slate-400 sm:text-base">
            Analyze suspicious URLs, files, cryptographic hashes, domains, and IP addresses through
            VirusTotal API v3 with browser-side SHA-256 hashing and local scan history.
          </p>
        </section>

        {/* Primary Workspace Grid */}
        <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1fr)_340px]">
          <div className="min-w-0 space-y-6">
            <ScannerPanel onReportReady={handleReportReady} focusSignal={focusSignal} />

            <div ref={reportAnchorRef}>
              {activeReport ? (
                <ThreatReportView report={activeReport} />
              ) : (
                <section
                  aria-label="Report Placeholder"
                  className="rounded-xl border border-slate-800/70 bg-[#0b111b]/60 p-8 text-center backdrop-blur-md"
                >
                  <h2 className="text-base font-semibold text-slate-200">
                    Ready for threat analysis
                  </h2>
                  <p className="mx-auto mt-2 max-w-lg text-sm leading-relaxed text-slate-400">
                    Submit a URL, drop a file, paste a hash, or inspect a domain or IP above to
                    generate a multi-engine security verdict and vendor breakdown.
                  </p>
                </section>
              )}
            </div>
          </div>

          <RecentScansPanel
            scans={recentScans}
            activeReportId={activeReport?.id ?? null}
            onSelectScan={handleSelectRecent}
            onClearHistory={handleClearHistory}
          />
        </div>

        {/* Coverage Section */}
        <section
          id="coverage"
          className="border-t border-slate-800/80 pt-10"
          aria-labelledby="coverage-heading"
        >
          <div className="max-w-2xl space-y-2">
            <h2 id="coverage-heading" className="text-xl font-semibold text-slate-100">
              How ZeroTrace handles each indicator
            </h2>
            <p className="text-sm text-slate-400">
              Inputs are validated strictly on both client and server before querying VirusTotal.
            </p>
          </div>

          <div className="mt-6 grid grid-cols-1 divide-y divide-slate-800/70 rounded-xl border border-slate-800/80 bg-[#0b111b]/75 backdrop-blur-md md:grid-cols-3 md:divide-x md:divide-y-0">
            <div className="p-6">
              <h3 className="text-sm font-semibold text-slate-100">
                Browser-First File Hashing
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                Selected files are hashed locally with the Web Crypto API before any upload. Known
                files resolve instantly by SHA-256 without transmitting file bytes.
              </p>
            </div>
            <div className="p-6">
              <h3 className="text-sm font-semibold text-slate-100">
                URL &amp; Analysis Polling
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                URL lookups check existing intelligence first. New submissions return an analysis ID
                and poll automatically at controlled intervals until all engines report.
              </p>
            </div>
            <div className="p-6">
              <h3 className="text-sm font-semibold text-slate-100">
                Local Browser History
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                No account or database is required. Completed threat reports stay in your browser&apos;s
                local storage for instant re-inspection and JSON export.
              </p>
            </div>
          </div>
        </section>

        {/* Server API & Configuration Guide */}
        <section
          id="api-guide"
          className="border-t border-slate-800/80 pt-10"
          aria-labelledby="api-guide-heading"
        >
          <div className="rounded-xl border border-slate-800/80 bg-[#0b111b]/75 p-6 backdrop-blur-md sm:p-7">
            <h2 id="api-guide-heading" className="text-lg font-semibold text-slate-100">
              VirusTotal API v3 Server Configuration
            </h2>
            <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-400">
              All VirusTotal requests run exclusively through server-side API endpoints so your{' '}
              <code className="font-mono text-slate-200">VIRUSTOTAL_API_KEY</code> never reaches the
              browser. Public free-tier keys allow 4 requests per minute and 500 lookups per day.
            </p>
            <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-slate-800/70 pt-4 font-mono text-xs text-slate-300">
              <span>POST /api/scan/url</span>
              <span>POST /api/scan/file</span>
              <span>POST /api/scan/lookup</span>
              <span>GET /api/analysis/:id</span>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-6">
        <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-4 px-4 text-xs text-slate-500 sm:px-6 lg:px-8">
          <span>ZeroTrace Threat Scanner</span>
          <a href="#scanner" className="text-slate-400 hover:text-slate-200">
            Back to top
          </a>
        </div>
      </footer>
    </div>
  );
}
