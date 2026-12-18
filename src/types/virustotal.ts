export type ScanType = 'url' | 'file' | 'hash' | 'domain_ip';

export type TargetSubType = 'url' | 'file' | 'hash' | 'domain' | 'ip';

export type VerdictLevel = 'Clean' | 'Suspicious' | 'Malicious';

export interface AnalysisStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout?: number;
  'confirmed-timeout'?: number;
  failure?: number;
  'type-unsupported'?: number;
}

export interface EngineResult {
  engine_name: string;
  category: string;
  result: string | null;
  method?: string;
  engine_version?: string;
  engine_update?: string;
}

export interface TargetMetadata {
  sha256?: string;
  sha1?: string;
  md5?: string;
  fileName?: string;
  fileSize?: number;
  fileType?: string;
  finalUrl?: string;
  title?: string;
  registrar?: string;
  asOwner?: string;
  asn?: number;
  country?: string;
  network?: string;
}

export interface ScanReport {
  id: string;
  target: string;
  scanType: ScanType;
  resolvedType: TargetSubType;
  verdict: VerdictLevel;
  stats: AnalysisStats;
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  totalEngines: number;
  lastAnalysisDate: number | null;
  reputation: number | null;
  categories: Record<string, string>;
  tags: string[];
  metadata: TargetMetadata;
  vtPermalink?: string;
  engines: EngineResult[];
  timestamp: number;
}

export type ScanApiResponse =
  | {
      status: 'completed';
      report: ScanReport;
    }
  | {
      status: 'queued' | 'in-progress';
      analysisId: string;
      target: string;
      scanType: ScanType;
      resolvedType: TargetSubType;
      sha256?: string;
    };

export interface RecentScanSummary {
  id: string;
  target: string;
  scanType: ScanType;
  resolvedType: TargetSubType;
  verdict: VerdictLevel;
  maliciousCount: number;
  suspiciousCount: number;
  totalEngines: number;
  timestamp: number;
  report: ScanReport;
}

export interface ApiErrorResponse {
  error: string;
  code?: 'MISSING_API_KEY' | 'INVALID_API_KEY' | 'RATE_LIMITED' | 'NOT_FOUND' | 'VALIDATION_ERROR' | 'FILE_TOO_LARGE' | 'UPSTREAM_ERROR' | 'TIMEOUT';
  retryAfterSeconds?: number;
}
