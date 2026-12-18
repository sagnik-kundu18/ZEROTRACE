import type {
  AnalysisStats,
  ApiErrorResponse,
  EngineResult,
  ScanReport,
  ScanType,
  TargetMetadata,
  TargetSubType,
} from '../types/virustotal.ts';
import { computeVerdict, encodeUrlToVtId } from '../utils/validators.ts';

const VT_API_BASE = 'https://www.virustotal.com/api/v3';
const VT_TIMEOUT_MS = 15000;

export class VirusTotalError extends Error {
  status: number;
  code: ApiErrorResponse['code'];
  retryAfterSeconds?: number;

  constructor(
    status: number,
    code: ApiErrorResponse['code'],
    message: string,
    retryAfterSeconds?: number
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function getVirusTotalApiKey(): string {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    throw new VirusTotalError(
      503,
      'MISSING_API_KEY',
      'VIRUSTOTAL_API_KEY is not configured on the server. Add your VirusTotal API v3 key to server environment variables to run live scans.'
    );
  }
  return apiKey;
}

export async function vtFetch(
  path: string,
  init: RequestInit = {}
): Promise<unknown> {
  const apiKey = getVirusTotalApiKey();
  const headers = new Headers(init.headers);
  headers.set('x-apikey', apiKey);
  headers.set('accept', 'application/json');

  let response: Response;
  try {
    response = await fetch(`${VT_API_BASE}${path}`, {
      ...init,
      headers,
      signal: AbortSignal.timeout(VT_TIMEOUT_MS),
    });
  } catch (err) {
    if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new VirusTotalError(
        504,
        'TIMEOUT',
        'VirusTotal API request timed out. Please try again in a moment.'
      );
    }
    throw new VirusTotalError(
      502,
      'UPSTREAM_ERROR',
      'Unable to reach the VirusTotal API. Check network connectivity and try again.'
    );
  }

  if (response.ok) {
    return response.json();
  }

  if (response.status === 401 || response.status === 403) {
    throw new VirusTotalError(
      401,
      'INVALID_API_KEY',
      'VirusTotal rejected the configured API key. Verify that VIRUSTOTAL_API_KEY is valid and active.'
    );
  }

  if (response.status === 429) {
    const retryHeader = response.headers.get('retry-after');
    const retryAfterSeconds = retryHeader ? Number.parseInt(retryHeader, 10) : 60;
    throw new VirusTotalError(
      429,
      'RATE_LIMITED',
      'VirusTotal public API rate limit reached (4 requests/min). Wait a few seconds before scanning again.',
      Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : 60
    );
  }

  if (response.status === 404) {
    throw new VirusTotalError(
      404,
      'NOT_FOUND',
      'No threat intelligence record was found in VirusTotal for this indicator.'
    );
  }

  let upstreamMessage = `VirusTotal returned status ${response.status}.`;
  try {
    const body = (await response.json()) as { error?: { message?: string } };
    if (body?.error?.message) {
      upstreamMessage = body.error.message;
    }
  } catch {
    // Ignore unparseable upstream error payloads
  }

  throw new VirusTotalError(
    response.status >= 500 ? 502 : response.status,
    'UPSTREAM_ERROR',
    upstreamMessage
  );
}

interface VtResourcePayload {
  data?: {
    id?: string;
    type?: string;
    attributes?: Record<string, unknown>;
  };
  meta?: {
    file_info?: {
      sha256?: string;
      sha1?: string;
      md5?: string;
      size?: number;
    };
    url_info?: {
      id?: string;
      url?: string;
    };
  };
}

function normalizeStats(rawStats: unknown): AnalysisStats {
  const s = (rawStats && typeof rawStats === 'object' ? rawStats : {}) as Record<string, unknown>;
  return {
    malicious: Number(s.malicious ?? 0),
    suspicious: Number(s.suspicious ?? 0),
    harmless: Number(s.harmless ?? 0),
    undetected: Number(s.undetected ?? 0),
    timeout: Number(s.timeout ?? 0),
    'confirmed-timeout': Number(s['confirmed-timeout'] ?? 0),
    failure: Number(s.failure ?? 0),
    'type-unsupported': Number(s['type-unsupported'] ?? 0),
  };
}

function normalizeEngines(rawResults: unknown): EngineResult[] {
  if (!rawResults || typeof rawResults !== 'object') return [];
  const entries = Object.entries(rawResults as Record<string, Record<string, unknown>>);
  const categoryOrder: Record<string, number> = {
    malicious: 0,
    suspicious: 1,
    harmless: 2,
    undetected: 3,
    timeout: 4,
    'confirmed-timeout': 5,
    failure: 6,
    'type-unsupported': 7,
  };

  return entries
    .map(([engineKey, item]) => ({
      engine_name: String(item?.engine_name ?? engineKey),
      category: String(item?.category ?? 'undetected'),
      result: item?.result ? String(item.result) : null,
      method: item?.method ? String(item.method) : undefined,
      engine_version: item?.engine_version ? String(item.engine_version) : undefined,
      engine_update: item?.engine_update ? String(item.engine_update) : undefined,
    }))
    .sort((a, b) => {
      const rankA = categoryOrder[a.category] ?? 99;
      const rankB = categoryOrder[b.category] ?? 99;
      if (rankA !== rankB) return rankA - rankB;
      return a.engine_name.localeCompare(b.engine_name);
    });
}

function buildPermalink(resolvedType: TargetSubType, id: string, sha256?: string): string | undefined {
  if (!id && !sha256) return undefined;
  switch (resolvedType) {
    case 'file':
    case 'hash':
      return `https://www.virustotal.com/gui/file/${encodeURIComponent(sha256 || id)}`;
    case 'url':
      return `https://www.virustotal.com/gui/url/${encodeURIComponent(id)}`;
    case 'domain':
      return `https://www.virustotal.com/gui/domain/${encodeURIComponent(id)}`;
    case 'ip':
      return `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(id)}`;
    default:
      return undefined;
  }
}

export function normalizeVtResourceToReport(
  payload: unknown,
  options: {
    target: string;
    scanType: ScanType;
    resolvedType: TargetSubType;
    fallbackFileName?: string;
    fallbackFileSize?: number;
  }
): ScanReport {
  const parsed = (payload ?? {}) as VtResourcePayload;
  const data = parsed.data ?? {};
  const attrs = (data.attributes ?? {}) as Record<string, unknown>;
  const isAnalysisObject = data.type === 'analysis';

  const stats = normalizeStats(isAnalysisObject ? attrs.stats : attrs.last_analysis_stats);
  const engines = normalizeEngines(isAnalysisObject ? attrs.results : attrs.last_analysis_results);

  const totalEngines =
    stats.malicious +
    stats.suspicious +
    stats.harmless +
    stats.undetected ||
    engines.length;

  const rawCategories =
    attrs.categories && typeof attrs.categories === 'object'
      ? (attrs.categories as Record<string, string>)
      : {};

  const tags = Array.isArray(attrs.tags) ? attrs.tags.map((t) => String(t)) : [];

  const fileInfo = parsed.meta?.file_info;
  const urlInfo = parsed.meta?.url_info;

  const sha256 =
    typeof attrs.sha256 === 'string'
      ? attrs.sha256
      : fileInfo?.sha256;

  const metadata: TargetMetadata = {
    sha256,
    sha1: typeof attrs.sha1 === 'string' ? attrs.sha1 : fileInfo?.sha1,
    md5: typeof attrs.md5 === 'string' ? attrs.md5 : fileInfo?.md5,
    fileName:
      typeof attrs.meaningful_name === 'string'
        ? attrs.meaningful_name
        : Array.isArray(attrs.names) && attrs.names.length > 0
          ? String(attrs.names[0])
          : options.fallbackFileName,
    fileSize:
      typeof attrs.size === 'number'
        ? attrs.size
        : typeof fileInfo?.size === 'number'
          ? fileInfo.size
          : options.fallbackFileSize,
    fileType: typeof attrs.type_description === 'string' ? attrs.type_description : undefined,
    finalUrl:
      typeof attrs.last_final_url === 'string'
        ? attrs.last_final_url
        : typeof attrs.url === 'string'
          ? attrs.url
          : urlInfo?.url,
    title: typeof attrs.title === 'string' ? attrs.title : undefined,
    registrar: typeof attrs.registrar === 'string' ? attrs.registrar : undefined,
    asOwner: typeof attrs.as_owner === 'string' ? attrs.as_owner : undefined,
    asn: typeof attrs.asn === 'number' ? attrs.asn : undefined,
    country: typeof attrs.country === 'string' ? attrs.country : undefined,
    network: typeof attrs.network === 'string' ? attrs.network : undefined,
  };

  const lastAnalysisDate = isAnalysisObject
    ? typeof attrs.date === 'number'
      ? attrs.date
      : null
    : typeof attrs.last_analysis_date === 'number'
      ? attrs.last_analysis_date
      : null;

  const resourceId =
    data.id ||
    (options.resolvedType === 'url' ? encodeUrlToVtId(options.target) : options.target);

  return {
    id: `${options.resolvedType}:${resourceId}:${Date.now()}`,
    target: options.target,
    scanType: options.scanType,
    resolvedType: options.resolvedType,
    verdict: computeVerdict(stats.malicious, stats.suspicious),
    stats,
    maliciousCount: stats.malicious,
    suspiciousCount: stats.suspicious,
    harmlessCount: stats.harmless,
    undetectedCount: stats.undetected,
    totalEngines,
    lastAnalysisDate,
    reputation: typeof attrs.reputation === 'number' ? attrs.reputation : null,
    categories: rawCategories,
    tags,
    metadata,
    vtPermalink: buildPermalink(
      options.resolvedType,
      options.resolvedType === 'url' ? encodeUrlToVtId(metadata.finalUrl || options.target) : resourceId,
      sha256
    ),
    engines,
    timestamp: Date.now(),
  };
}
