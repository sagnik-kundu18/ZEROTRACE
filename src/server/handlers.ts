import crypto from 'node:crypto';
import multer from 'multer';
import {
  normalizeVtResourceToReport,
  VirusTotalError,
  vtFetch,
} from './virustotal.ts';
import type {
  ApiErrorResponse,
  ScanApiResponse,
  ScanType,
  TargetSubType,
} from '../types/virustotal.ts';
import {
  encodeUrlToVtId,
  MAX_DIRECT_UPLOAD_BYTES,
  validateDomainOrIpInput,
  validateHashInput,
  validateUrlInput,
} from '../utils/validators.ts';

export interface HandlerResult<T = unknown> {
  status: number;
  body: T;
}

export function createUploadMiddleware() {
  return multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_DIRECT_UPLOAD_BYTES,
      files: 1,
    },
  });
}

export function toErrorResult(err: unknown): HandlerResult<ApiErrorResponse> {
  if (err instanceof VirusTotalError) {
    return {
      status: err.status,
      body: {
        error: err.message,
        code: err.code,
        ...(err.retryAfterSeconds !== undefined
          ? { retryAfterSeconds: err.retryAfterSeconds }
          : {}),
      },
    };
  }

  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    return {
      status: 413,
      body: {
        error:
          'File exceeds the 4 MB direct-upload limit. Use the client-side SHA-256 hash lookup instead.',
        code: 'FILE_TOO_LARGE',
      },
    };
  }

  return {
    status: 500,
    body: {
      error: 'An unexpected server error occurred while contacting VirusTotal.',
      code: 'UPSTREAM_ERROR',
    },
  };
}

export function handleHealth(): HandlerResult<{ ok: true; apiKeyConfigured: boolean }> {
  return {
    status: 200,
    body: {
      ok: true,
      apiKeyConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    },
  };
}

export async function handleScanUrl(body: Record<string, unknown>): Promise<HandlerResult<ScanApiResponse | ApiErrorResponse>> {
  const rawUrl = typeof body?.url === 'string' ? body.url : '';
  const forceRescan = Boolean(body?.forceRescan);
  const validation = validateUrlInput(rawUrl);

  if (!validation.valid) {
    return {
      status: 400,
      body: {
        error: validation.error,
        code: 'VALIDATION_ERROR',
      },
    };
  }

  const normalizedUrl = validation.normalized;
  const urlId = encodeUrlToVtId(normalizedUrl);

  if (!forceRescan) {
    try {
      const existing = await vtFetch(`/urls/${encodeURIComponent(urlId)}`);
      const report = normalizeVtResourceToReport(existing, {
        target: normalizedUrl,
        scanType: 'url',
        resolvedType: 'url',
      });
      if (report.totalEngines > 0) {
        return { status: 200, body: { status: 'completed', report } };
      }
    } catch (err) {
      if (!(err instanceof VirusTotalError && err.code === 'NOT_FOUND')) {
        throw err;
      }
    }
  }

  const formBody = new URLSearchParams({ url: normalizedUrl });
  const submission = (await vtFetch('/urls', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formBody.toString(),
  })) as { data?: { id?: string } };

  const analysisId = submission?.data?.id;
  if (!analysisId) {
    throw new VirusTotalError(502, 'UPSTREAM_ERROR', 'VirusTotal did not return an analysis ID.');
  }

  return {
    status: 202,
    body: {
      status: 'queued',
      analysisId,
      target: normalizedUrl,
      scanType: 'url',
      resolvedType: 'url',
    },
  };
}

export async function handleLookup(
  source: Record<string, unknown>
): Promise<HandlerResult<ScanApiResponse | ApiErrorResponse>> {
  const rawType = typeof source?.type === 'string' ? source.type : '';
  const rawTarget = typeof source?.target === 'string' ? source.target : '';
  const fileName =
    typeof source?.fileName === 'string' ? source.fileName.slice(0, 255) : undefined;
  const rawFileSize = source?.fileSize;
  const fileSize =
    typeof rawFileSize === 'number'
      ? rawFileSize
      : typeof rawFileSize === 'string' && /^\d+$/.test(rawFileSize)
        ? Number(rawFileSize)
        : undefined;

  if (rawType === 'hash') {
    const check = validateHashInput(rawTarget);
    if (!check.valid) {
      return {
        status: 400,
        body: { error: check.error, code: 'VALIDATION_ERROR' },
      };
    }

    const vtData = await vtFetch(`/files/${encodeURIComponent(check.normalized)}`);
    const report = normalizeVtResourceToReport(vtData, {
      target: fileName || check.normalized,
      scanType: fileName ? 'file' : 'hash',
      resolvedType: fileName ? 'file' : 'hash',
      fallbackFileName: fileName,
      fallbackFileSize: fileSize,
    });
    return { status: 200, body: { status: 'completed', report } };
  }

  if (rawType === 'domain_ip' || rawType === 'domain' || rawType === 'ip') {
    const check = validateDomainOrIpInput(rawTarget);
    if (!check.valid) {
      return {
        status: 400,
        body: { error: check.error, code: 'VALIDATION_ERROR' },
      };
    }

    const endpoint =
      check.kind === 'domain'
        ? `/domains/${encodeURIComponent(check.normalized)}`
        : `/ip_addresses/${encodeURIComponent(check.normalized)}`;

    const vtData = await vtFetch(endpoint);
    const report = normalizeVtResourceToReport(vtData, {
      target: check.normalized,
      scanType: 'domain_ip',
      resolvedType: check.kind,
    });
    return { status: 200, body: { status: 'completed', report } };
  }

  return {
    status: 400,
    body: {
      error: 'Unsupported lookup type. Expected "hash" or "domain_ip".',
      code: 'VALIDATION_ERROR',
    },
  };
}

export async function handleFileBufferScan(file?: {
  buffer: Buffer;
  originalname?: string;
  mimetype?: string;
  size: number;
}): Promise<HandlerResult<ScanApiResponse | ApiErrorResponse>> {
  if (!file) {
    return {
      status: 400,
      body: {
        error: 'No file attached. Select a file under 4 MB to upload.',
        code: 'VALIDATION_ERROR',
      },
    };
  }

  const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

  try {
    const existing = await vtFetch(`/files/${encodeURIComponent(sha256)}`);
    const report = normalizeVtResourceToReport(existing, {
      target: file.originalname || sha256,
      scanType: 'file',
      resolvedType: 'file',
      fallbackFileName: file.originalname,
      fallbackFileSize: file.size,
    });
    return { status: 200, body: { status: 'completed', report } };
  } catch (err) {
    if (!(err instanceof VirusTotalError && err.code === 'NOT_FOUND')) {
      throw err;
    }
  }

  const formData = new FormData();
  const safeFilename = (file.originalname || 'upload.bin').replace(/[^\w.\-() ]+/g, '_');
  const fileBlob = new Blob([new Uint8Array(file.buffer)], {
    type: file.mimetype || 'application/octet-stream',
  });
  formData.append('file', fileBlob, safeFilename);

  const uploadResponse = (await vtFetch('/files', {
    method: 'POST',
    body: formData,
  })) as { data?: { id?: string } };

  const analysisId = uploadResponse?.data?.id;
  if (!analysisId) {
    throw new VirusTotalError(502, 'UPSTREAM_ERROR', 'VirusTotal did not return an analysis ID.');
  }

  return {
    status: 202,
    body: {
      status: 'queued',
      analysisId,
      target: file.originalname || sha256,
      scanType: 'file',
      resolvedType: 'file',
      sha256,
    },
  };
}

export async function handleAnalysisPoll(
  rawId: string,
  query: Record<string, unknown>
): Promise<HandlerResult<ScanApiResponse | ApiErrorResponse>> {
  const id = rawId.trim();
  if (!/^[a-zA-Z0-9_=.-]{4,256}$/.test(id)) {
    return {
      status: 400,
      body: {
        error: 'Invalid analysis ID format.',
        code: 'VALIDATION_ERROR',
      },
    };
  }

  const target = typeof query.target === 'string' ? query.target : id;
  const scanType = (typeof query.scanType === 'string' ? query.scanType : 'url') as ScanType;
  const resolvedType = (
    typeof query.resolvedType === 'string' ? query.resolvedType : 'url'
  ) as TargetSubType;

  const analysisPayload = (await vtFetch(`/analyses/${encodeURIComponent(id)}`)) as {
    data?: { attributes?: { status?: string } };
    meta?: {
      file_info?: { sha256?: string };
      url_info?: { id?: string; url?: string };
    };
  };

  const status = analysisPayload?.data?.attributes?.status;
  if (status !== 'completed') {
    return {
      status: 200,
      body: {
        status: status === 'in-progress' ? 'in-progress' : 'queued',
        analysisId: id,
        target,
        scanType,
        resolvedType,
      },
    };
  }

  let enrichedPayload: unknown = analysisPayload;
  const fileSha256 = analysisPayload?.meta?.file_info?.sha256;
  const urlId = analysisPayload?.meta?.url_info?.id;

  try {
    if (fileSha256 && /^[a-f0-9]{64}$/i.test(fileSha256)) {
      enrichedPayload = await vtFetch(`/files/${encodeURIComponent(fileSha256)}`);
    } else if (urlId && /^[a-zA-Z0-9_-]{4,256}$/.test(urlId)) {
      enrichedPayload = await vtFetch(`/urls/${encodeURIComponent(urlId)}`);
    }
  } catch {
    enrichedPayload = analysisPayload;
  }

  const report = normalizeVtResourceToReport(enrichedPayload, {
    target,
    scanType,
    resolvedType,
    fallbackFileName: scanType === 'file' ? target : undefined,
  });

  return { status: 200, body: { status: 'completed', report } };
}
