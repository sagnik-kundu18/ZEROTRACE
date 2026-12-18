import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  FileUp,
  Globe,
  Hash,
  Link2,
  Loader2,
  Search,
  Shield,
  X,
} from 'lucide-react';
import type { ApiErrorResponse, ScanApiResponse, ScanReport, ScanType } from '../types/virustotal.ts';
import { computeFileSha256, formatBytes } from '../utils/crypto.ts';
import {
  MAX_DIRECT_UPLOAD_BYTES,
  validateDomainOrIpInput,
  validateHashInput,
  validateUrlInput,
} from '../utils/validators.ts';

interface ScannerPanelProps {
  onReportReady: (report: ScanReport) => void;
  focusSignal: number;
}

interface SelectedFileState {
  file: File;
  sha256: string | null;
  hashing: boolean;
  hashError: string | null;
}

const TABS: { id: ScanType; label: string; icon: typeof Link2 }[] = [
  { id: 'url', label: 'URL', icon: Link2 },
  { id: 'file', label: 'File', icon: FileUp },
  { id: 'hash', label: 'Hash', icon: Hash },
  { id: 'domain_ip', label: 'Domain / IP', icon: Globe },
];

const POLL_INTERVAL_MS = 3200;
const MAX_POLL_ATTEMPTS = 30;

export function ScannerPanel({ onReportReady, focusSignal }: ScannerPanelProps) {
  const [activeTab, setActiveTab] = useState<ScanType>('url');
  const [urlInput, setUrlInput] = useState('');
  const [forceRescan, setForceRescan] = useState(false);
  const [hashInput, setHashInput] = useState('');
  const [domainIpInput, setDomainIpInput] = useState('');
  const [selectedFile, setSelectedFile] = useState<SelectedFileState | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<ApiErrorResponse['code'] | null>(null);
  const [scanning, setScanning] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const textInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (focusSignal > 0 && activeTab !== 'file') {
      textInputRef.current?.focus();
    }
  }, [focusSignal, activeTab]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  function switchTab(tab: ScanType) {
    if (scanning) return;
    setActiveTab(tab);
    setErrorMessage(null);
    setErrorCode(null);
  }

  async function processPickedFile(file: File) {
    setErrorMessage(null);
    setErrorCode(null);
    setSelectedFile({ file, sha256: null, hashing: true, hashError: null });

    try {
      const sha256 = await computeFileSha256(file);
      setSelectedFile((prev) =>
        prev && prev.file === file ? { ...prev, sha256, hashing: false } : prev
      );
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to compute SHA-256 hash in browser.';
      setSelectedFile((prev) =>
        prev && prev.file === file
          ? { ...prev, hashing: false, hashError: message }
          : prev
      );
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) {
      void processPickedFile(file);
    }
    e.target.value = '';
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    if (scanning) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processPickedFile(file);
    }
  }

  function cancelScan() {
    abortRef.current?.abort();
    abortRef.current = null;
    setScanning(false);
    setStatusMessage(null);
  }

  async function pollAnalysis(
    analysisId: string,
    target: string,
    scanType: ScanType,
    resolvedType: string,
    controller: AbortController
  ): Promise<ScanReport> {
    for (let attempt = 1; attempt <= MAX_POLL_ATTEMPTS; attempt++) {
      if (controller.signal.aborted) {
        throw new DOMException('Scan cancelled', 'AbortError');
      }

      setStatusMessage(`Analysis ${attempt === 1 ? 'queued' : 'in progress'} — polling engine verdicts (check ${attempt}/${MAX_POLL_ATTEMPTS})...`);

      await new Promise<void>((resolve, reject) => {
        const timer = window.setTimeout(() => resolve(), POLL_INTERVAL_MS);
        controller.signal.addEventListener(
          'abort',
          () => {
            window.clearTimeout(timer);
            reject(new DOMException('Scan cancelled', 'AbortError'));
          },
          { once: true }
        );
      });

      const params = new URLSearchParams({
        target,
        scanType,
        resolvedType,
      });
      const res = await fetch(`/api/analysis/${encodeURIComponent(analysisId)}?${params.toString()}`, {
        signal: controller.signal,
      });

      const data = (await res.json()) as ScanApiResponse | ApiErrorResponse;
      if (!res.ok) {
        const apiErr = data as ApiErrorResponse;
        const err = new Error(apiErr.error || 'Analysis polling failed.');
        (err as Error & { code?: ApiErrorResponse['code'] }).code = apiErr.code;
        throw err;
      }

      const payload = data as ScanApiResponse;
      if (payload.status === 'completed') {
        return payload.report;
      }
    }

    throw new Error(
      'VirusTotal analysis is still queued after 90 seconds. Try looking up the target again shortly.'
    );
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setErrorMessage(null);
    setErrorCode(null);

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      if (activeTab === 'url') {
        const check = validateUrlInput(urlInput);
        if (!check.valid) {
          setErrorMessage(check.error);
          setErrorCode('VALIDATION_ERROR');
          return;
        }

        setScanning(true);
        setStatusMessage(
          forceRescan
            ? 'Submitting URL to VirusTotal for fresh analysis...'
            : 'Checking VirusTotal URL intelligence...'
        );

        const res = await fetch('/api/scan/url', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url: check.normalized, forceRescan }),
          signal: controller.signal,
        });

        const data = (await res.json()) as ScanApiResponse | ApiErrorResponse;
        if (!res.ok) {
          const apiErr = data as ApiErrorResponse;
          setErrorMessage(apiErr.error);
          setErrorCode(apiErr.code ?? 'UPSTREAM_ERROR');
          return;
        }

        const payload = data as ScanApiResponse;
        const report =
          payload.status === 'completed'
            ? payload.report
            : await pollAnalysis(
                payload.analysisId,
                payload.target,
                payload.scanType,
                payload.resolvedType,
                controller
              );

        onReportReady(report);
        return;
      }

      if (activeTab === 'hash') {
        const check = validateHashInput(hashInput);
        if (!check.valid) {
          setErrorMessage(check.error);
          setErrorCode('VALIDATION_ERROR');
          return;
        }

        setScanning(true);
        setStatusMessage(`Looking up ${check.algorithm} hash on VirusTotal...`);

        const res = await fetch('/api/scan/lookup', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ type: 'hash', target: check.normalized }),
          signal: controller.signal,
        });

        const data = (await res.json()) as ScanApiResponse | ApiErrorResponse;
        if (!res.ok) {
          const apiErr = data as ApiErrorResponse;
          setErrorMessage(apiErr.error);
          setErrorCode(apiErr.code ?? 'UPSTREAM_ERROR');
          return;
        }

        const payload = data as ScanApiResponse;
        if (payload.status === 'completed') {
          onReportReady(payload.report);
        }
        return;
      }

      if (activeTab === 'domain_ip') {
        const check = validateDomainOrIpInput(domainIpInput);
        if (!check.valid) {
          setErrorMessage(check.error);
          setErrorCode('VALIDATION_ERROR');
          return;
        }

        setScanning(true);
        setStatusMessage(
          `Querying VirusTotal ${check.kind === 'domain' ? 'domain' : 'IP address'} intelligence...`
        );

        const res = await fetch('/api/scan/lookup', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ type: 'domain_ip', target: check.normalized }),
          signal: controller.signal,
        });

        const data = (await res.json()) as ScanApiResponse | ApiErrorResponse;
        if (!res.ok) {
          const apiErr = data as ApiErrorResponse;
          setErrorMessage(apiErr.error);
          setErrorCode(apiErr.code ?? 'UPSTREAM_ERROR');
          return;
        }

        const payload = data as ScanApiResponse;
        if (payload.status === 'completed') {
          onReportReady(payload.report);
        }
        return;
      }

      if (activeTab === 'file') {
        if (!selectedFile) {
          setErrorMessage('Select or drop a file to scan.');
          setErrorCode('VALIDATION_ERROR');
          return;
        }
        if (selectedFile.hashing) {
          setErrorMessage('Wait a moment for the SHA-256 fingerprint to finish computing.');
          return;
        }

        const sha256 = selectedFile.sha256 || (await computeFileSha256(selectedFile.file));
        setScanning(true);
        setStatusMessage('Checking existing VirusTotal report by SHA-256...');

        // Step 1: Always check hash lookup first so known files return instantly without uploading
        const hashLookupRes = await fetch('/api/scan/lookup', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            type: 'hash',
            target: sha256,
            fileName: selectedFile.file.name,
            fileSize: selectedFile.file.size,
          }),
          signal: controller.signal,
        });

        if (hashLookupRes.ok) {
          const hashPayload = (await hashLookupRes.json()) as ScanApiResponse;
          if (hashPayload.status === 'completed') {
            onReportReady(hashPayload.report);
            return;
          }
        } else {
          const hashErr = (await hashLookupRes.json()) as ApiErrorResponse;
          if (hashErr.code !== 'NOT_FOUND') {
            setErrorMessage(hashErr.error);
            setErrorCode(hashErr.code ?? 'UPSTREAM_ERROR');
            return;
          }
        }

        // Step 2: If hash is unknown and file >= 4 MB, block upload cleanly
        if (selectedFile.file.size >= MAX_DIRECT_UPLOAD_BYTES) {
          setErrorMessage(
            `No existing VirusTotal report was found for SHA-256 ${sha256.slice(0, 16)}…, and this file (${formatBytes(selectedFile.file.size)}) exceeds the 4 MB direct-upload limit.`
          );
          setErrorCode('FILE_TOO_LARGE');
          return;
        }

        // Step 3: Upload file (< 4 MB) to /api/scan/file
        setStatusMessage('Hash not indexed yet — uploading file (< 4 MB) for multi-engine analysis...');
        const formData = new FormData();
        formData.append('file', selectedFile.file);

        const uploadRes = await fetch('/api/scan/file', {
          method: 'POST',
          body: formData,
          signal: controller.signal,
        });

        const uploadData = (await uploadRes.json()) as ScanApiResponse | ApiErrorResponse;
        if (!uploadRes.ok) {
          const apiErr = uploadData as ApiErrorResponse;
          setErrorMessage(apiErr.error);
          setErrorCode(apiErr.code ?? 'UPSTREAM_ERROR');
          return;
        }

        const payload = uploadData as ScanApiResponse;
        const report =
          payload.status === 'completed'
            ? payload.report
            : await pollAnalysis(
                payload.analysisId,
                payload.target,
                payload.scanType,
                payload.resolvedType,
                controller
              );

        onReportReady(report);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      const typedErr = err as Error & { code?: ApiErrorResponse['code'] };
      setErrorMessage(typedErr.message || 'Unable to complete the scan request.');
      setErrorCode(typedErr.code ?? 'UPSTREAM_ERROR');
    } finally {
      setScanning(false);
      setStatusMessage(null);
    }
  }

  const hashInfo = activeTab === 'hash' && hashInput.trim() ? validateHashInput(hashInput) : null;
  const domainIpInfo =
    activeTab === 'domain_ip' && domainIpInput.trim()
      ? validateDomainOrIpInput(domainIpInput)
      : null;

  return (
    <section
      id="scanner"
      aria-label="Threat Scanner"
      className="rounded-xl border border-slate-800/80 bg-[#0b111b]/80 p-5 backdrop-blur-md sm:p-7"
    >
      {/* Tab Selector */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/70 pb-4">
        <div
          role="tablist"
          aria-label="Scan target type"
          className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-800/80 bg-slate-950/70 p-1"
        >
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                disabled={scanning}
                onClick={() => switchTab(tab.id)}
                className={`inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-md px-3.5 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                  isActive
                    ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                } disabled:opacity-50`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <span className="text-xs text-slate-400">
          VirusTotal API v3 <span aria-hidden="true">·</span> Server-proxied
        </span>
      </div>

      {/* Form Body */}
      <form onSubmit={handleSubmit} className="mt-5 space-y-4">
        {activeTab === 'url' && (
          <div className="space-y-3">
            <label htmlFor="zt-url-input" className="block text-sm font-medium text-slate-200">
              Inspect a URL for phishing, malware distribution, or redirects
            </label>
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Link2
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  ref={textInputRef}
                  id="zt-url-input"
                  type="url"
                  inputMode="url"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={scanning}
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  placeholder="https://example.com/login"
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950/90 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none focus:ring-2 focus:ring-emerald-500/25 disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {scanning ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Search className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{scanning ? 'Scanning' : 'Scan URL'}</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-slate-400">
              <label className="inline-flex cursor-pointer items-center gap-2 select-none">
                <input
                  type="checkbox"
                  checked={forceRescan}
                  disabled={scanning}
                  onChange={(e) => setForceRescan(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-emerald-500 focus:ring-emerald-500/40"
                />
                <span>Force fresh analysis (bypass cached URL report)</span>
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <span className="text-slate-500">Examples:</span>
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => setUrlInput('https://www.wikipedia.org')}
                  className="font-mono text-slate-300 underline decoration-slate-700 underline-offset-4 hover:text-emerald-300 hover:decoration-emerald-400/60"
                >
                  wikipedia.org
                </button>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => setUrlInput('https://testsafebrowsing.appspot.com/s/malware.html')}
                  className="font-mono text-slate-300 underline decoration-slate-700 underline-offset-4 hover:text-emerald-300 hover:decoration-emerald-400/60"
                >
                  test malware URL
                </button>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'file' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="text-sm font-medium text-slate-200">
                Compute SHA-256 locally in browser, then query or upload (&lt; 4 MB)
              </span>
              <span className="text-xs text-slate-400">
                Direct upload limit: 4 MB <span aria-hidden="true">·</span> Large files use hash lookup
              </span>
            </div>

            <div
              onDragOver={(e) => {
                e.preventDefault();
                if (!scanning) setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              className={`rounded-lg border border-dashed p-6 text-center transition-colors ${
                isDragging
                  ? 'border-emerald-400 bg-emerald-500/10'
                  : 'border-slate-700/80 bg-slate-950/60 hover:border-slate-600'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleFileChange}
                className="sr-only"
                id="zt-file-input"
                disabled={scanning}
              />
              {!selectedFile ? (
                <div className="space-y-2.5">
                  <FileUp className="mx-auto h-7 w-7 text-slate-400" aria-hidden="true" />
                  <p className="text-sm text-slate-300">
                    Drag and drop any file here, or{' '}
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() => fileInputRef.current?.click()}
                      className="font-semibold text-emerald-400 underline decoration-emerald-500/40 underline-offset-4 hover:text-emerald-300"
                    >
                      browse from device
                    </button>
                  </p>
                  <p className="text-xs text-slate-500">
                    Files never leave your browser if an existing VirusTotal SHA-256 report matches.
                  </p>
                </div>
              ) : (
                <div className="space-y-3 text-left">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-1">
                      <p className="truncate text-sm font-semibold text-slate-100">
                        {selectedFile.file.name}
                      </p>
                      <p className="font-mono text-xs text-slate-400 tabular-nums">
                        {formatBytes(selectedFile.file.size)}
                        <span className="mx-2 text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        {selectedFile.file.size < MAX_DIRECT_UPLOAD_BYTES
                          ? 'Eligible for hash lookup + upload (< 4 MB)'
                          : 'Hash-only check (≥ 4 MB)'}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() => setSelectedFile(null)}
                      aria-label="Remove selected file"
                      className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200 disabled:opacity-50"
                    >
                      <X className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>

                  <div className="border-t border-slate-800/80 pt-3">
                    {selectedFile.hashing ? (
                      <p className="inline-flex items-center gap-2 font-mono text-xs text-cyan-300">
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        <span>Computing SHA-256 fingerprint locally...</span>
                      </p>
                    ) : selectedFile.hashError ? (
                      <p className="text-xs text-rose-400">{selectedFile.hashError}</p>
                    ) : (
                      <div className="space-y-1">
                        <span className="block text-xs text-slate-500">
                          Browser-computed SHA-256
                        </span>
                        <p className="break-all font-mono text-xs text-emerald-300">
                          {selectedFile.sha256}
                        </p>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-end gap-3">
              {selectedFile && (
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => fileInputRef.current?.click()}
                  className="rounded-lg border border-slate-700/80 px-4 py-2 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800/70 disabled:opacity-50"
                >
                  Choose Another File
                </button>
              )}
              <button
                type="submit"
                disabled={scanning || !selectedFile || selectedFile.hashing}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {scanning ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Shield className="h-4 w-4" aria-hidden="true" />
                )}
                <span>
                  {scanning
                    ? 'Scanning'
                    : selectedFile && selectedFile.file.size >= MAX_DIRECT_UPLOAD_BYTES
                      ? 'Check File Hash'
                      : 'Scan File'}
                </span>
              </button>
            </div>
          </div>
        )}

        {activeTab === 'hash' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <label htmlFor="zt-hash-input" className="text-sm font-medium text-slate-200">
                Look up an MD5, SHA-1, or SHA-256 file hash
              </label>
              {hashInfo?.valid && (
                <span className="font-mono text-xs text-emerald-300">
                  {hashInfo.algorithm} <span aria-hidden="true">·</span> {hashInfo.normalized.length} chars
                </span>
              )}
            </div>
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Hash
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  ref={textInputRef}
                  id="zt-hash-input"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={scanning}
                  value={hashInput}
                  onChange={(e) => {
                    setHashInput(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  placeholder="Enter 32, 40, or 64 character hex digest"
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950/90 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none focus:ring-2 focus:ring-emerald-500/25 disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {scanning ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Search className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{scanning ? 'Checking' : 'Check Hash'}</span>
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-400">
              <span className="text-slate-500">Example:</span>
              <button
                type="button"
                disabled={scanning}
                onClick={() =>
                  setHashInput('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')
                }
                className="font-mono text-slate-300 underline decoration-slate-700 underline-offset-4 hover:text-emerald-300 hover:decoration-emerald-400/60"
              >
                EICAR test SHA-256
              </button>
            </div>
          </div>
        )}

        {activeTab === 'domain_ip' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <label htmlFor="zt-domain-input" className="text-sm font-medium text-slate-200">
                Inspect a domain name, IPv4, or IPv6 address
              </label>
              {domainIpInfo?.valid && (
                <span className="font-mono text-xs text-emerald-300">
                  Valid {domainIpInfo.kind === 'domain' ? 'Domain' : 'IP Address'}
                </span>
              )}
            </div>
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  ref={textInputRef}
                  id="zt-domain-input"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={scanning}
                  value={domainIpInput}
                  onChange={(e) => {
                    setDomainIpInput(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  placeholder="example.com, 8.8.8.8, or 2001:4860:4860::8888"
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950/90 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none focus:ring-2 focus:ring-emerald-500/25 disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {scanning ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Search className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{scanning ? 'Inspecting' : 'Inspect Target'}</span>
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-400">
              <span className="text-slate-500">Examples:</span>
              <button
                type="button"
                disabled={scanning}
                onClick={() => setDomainIpInput('cloudflare.com')}
                className="font-mono text-slate-300 underline decoration-slate-700 underline-offset-4 hover:text-emerald-300 hover:decoration-emerald-400/60"
              >
                cloudflare.com
              </button>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                disabled={scanning}
                onClick={() => setDomainIpInput('1.1.1.1')}
                className="font-mono text-slate-300 underline decoration-slate-700 underline-offset-4 hover:text-emerald-300 hover:decoration-emerald-400/60"
              >
                1.1.1.1
              </button>
            </div>
          </div>
        )}

        {/* Active Polling / Progress Banner */}
        {scanning && statusMessage && (
          <div
            role="status"
            aria-live="polite"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-4 py-3 text-xs text-cyan-200"
          >
            <div className="flex items-center gap-2.5">
              <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" aria-hidden="true" />
              <span>{statusMessage}</span>
            </div>
            <button
              type="button"
              onClick={cancelScan}
              className="rounded px-2.5 py-1 font-medium text-cyan-200 hover:bg-cyan-900/50 hover:text-white"
            >
              Cancel
            </button>
          </div>
        )}

        {/* Actionable Error Feedback */}
        {errorMessage && (
          <div
            role="alert"
            className="flex items-start gap-3 rounded-lg border border-rose-500/35 bg-rose-950/35 px-4 py-3 text-sm text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <div className="space-y-1">
              <p className="font-medium text-rose-100">{errorMessage}</p>
              {errorCode === 'MISSING_API_KEY' && (
                <p className="text-xs text-rose-200/80">
                  Set <code className="font-mono">VIRUSTOTAL_API_KEY</code> in your server
                  environment or AI Studio Secrets panel, then retry.
                </p>
              )}
              {errorCode === 'RATE_LIMITED' && (
                <p className="text-xs text-rose-200/80">
                  VirusTotal&apos;s free tier permits 4 lookups per minute and 500 per day.
                </p>
              )}
            </div>
          </div>
        )}
      </form>
    </section>
  );
}
