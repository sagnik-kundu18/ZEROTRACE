import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { createServer as createViteServer } from 'vite';
import {
  normalizeVtResourceToReport,
  VirusTotalError,
  vtFetch,
} from './src/server/virustotal.ts';
import type { ApiErrorResponse, ScanApiResponse, ScanType, TargetSubType } from './src/types/virustotal.ts';
import {
  encodeUrlToVtId,
  MAX_DIRECT_UPLOAD_BYTES,
  validateDomainOrIpInput,
  validateHashInput,
  validateUrlInput,
} from './src/utils/validators.ts';

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_DIRECT_UPLOAD_BYTES,
    files: 1,
  },
});

function sendApiError(res: Response, err: unknown) {
  if (err instanceof VirusTotalError) {
    const payload: ApiErrorResponse = {
      error: err.message,
      code: err.code,
      ...(err.retryAfterSeconds !== undefined ? { retryAfterSeconds: err.retryAfterSeconds } : {}),
    };
    res.status(err.status).json(payload);
    return;
  }

  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    const payload: ApiErrorResponse = {
      error: 'File exceeds the 4 MB direct-upload limit. Use the client-side SHA-256 hash lookup instead.',
      code: 'FILE_TOO_LARGE',
    };
    res.status(413).json(payload);
    return;
  }

  const payload: ApiErrorResponse = {
    error: 'An unexpected server error occurred while contacting VirusTotal.',
    code: 'UPSTREAM_ERROR',
  };
  res.status(500).json(payload);
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // POST /api/scan/url — Checks existing URL report or submits URL for analysis
  app.post('/api/scan/url', async (req: Request, res: Response) => {
    try {
      const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
      const forceRescan = Boolean(req.body?.forceRescan);
      const validation = validateUrlInput(rawUrl);

      if (!validation.valid) {
        const errPayload: ApiErrorResponse = {
          error: validation.error,
          code: 'VALIDATION_ERROR',
        };
        res.status(400).json(errPayload);
        return;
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
            const response: ScanApiResponse = { status: 'completed', report };
            res.json(response);
            return;
          }
        } catch (err) {
          // Proceed to active URL submission only when no cached report exists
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

      const response: ScanApiResponse = {
        status: 'queued',
        analysisId,
        target: normalizedUrl,
        scanType: 'url',
        resolvedType: 'url',
      };
      res.status(202).json(response);
    } catch (err) {
      sendApiError(res, err);
    }
  });

  // POST & GET /api/scan/lookup — Direct VirusTotal lookup for Hash, Domain, or IP
  async function handleLookup(req: Request, res: Response) {
    try {
      const source = req.method === 'GET' ? req.query : req.body;
      const rawType = typeof source?.type === 'string' ? source.type : '';
      const rawTarget = typeof source?.target === 'string' ? source.target : '';
      const fileName = typeof source?.fileName === 'string' ? source.fileName.slice(0, 255) : undefined;
      const fileSize = typeof source?.fileSize === 'number' ? source.fileSize : undefined;

      if (rawType === 'hash') {
        const check = validateHashInput(rawTarget);
        if (!check.valid) {
          res.status(400).json({ error: check.error, code: 'VALIDATION_ERROR' } satisfies ApiErrorResponse);
          return;
        }
        const vtData = await vtFetch(`/files/${encodeURIComponent(check.normalized)}`);
        const report = normalizeVtResourceToReport(vtData, {
          target: fileName || check.normalized,
          scanType: fileName ? 'file' : 'hash',
          resolvedType: fileName ? 'file' : 'hash',
          fallbackFileName: fileName,
          fallbackFileSize: fileSize,
        });
        res.json({ status: 'completed', report } satisfies ScanApiResponse);
        return;
      }

      if (rawType === 'domain_ip' || rawType === 'domain' || rawType === 'ip') {
        const check = validateDomainOrIpInput(rawTarget);
        if (!check.valid) {
          res.status(400).json({ error: check.error, code: 'VALIDATION_ERROR' } satisfies ApiErrorResponse);
          return;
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
        res.json({ status: 'completed', report } satisfies ScanApiResponse);
        return;
      }

      res.status(400).json({
        error: 'Unsupported lookup type. Expected "hash" or "domain_ip".',
        code: 'VALIDATION_ERROR',
      } satisfies ApiErrorResponse);
    } catch (err) {
      sendApiError(res, err);
    }
  }

  app.post('/api/scan/lookup', handleLookup);
  app.get('/api/scan/lookup', handleLookup);

  // POST /api/scan/file — Hash-first check, then upload (< 4MB) to VirusTotal /files
  app.post('/api/scan/file', (req: Request, res: Response, next: NextFunction) => {
    upload.single('file')(req, res, async (uploadErr: unknown) => {
      if (uploadErr) {
        sendApiError(res, uploadErr);
        return;
      }

      try {
        const file = req.file;
        if (!file) {
          res.status(400).json({
            error: 'No file attached. Select a file under 4 MB to upload.',
            code: 'VALIDATION_ERROR',
          } satisfies ApiErrorResponse);
          return;
        }

        const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

        // Step 1: Check existing file report by SHA-256 first
        try {
          const existing = await vtFetch(`/files/${encodeURIComponent(sha256)}`);
          const report = normalizeVtResourceToReport(existing, {
            target: file.originalname || sha256,
            scanType: 'file',
            resolvedType: 'file',
            fallbackFileName: file.originalname,
            fallbackFileSize: file.size,
          });
          res.json({ status: 'completed', report } satisfies ScanApiResponse);
          return;
        } catch (err) {
          if (!(err instanceof VirusTotalError && err.code === 'NOT_FOUND')) {
            throw err;
          }
        }

        // Step 2: Upload file buffer to VirusTotal /files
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

        res.status(202).json({
          status: 'queued',
          analysisId,
          target: file.originalname || sha256,
          scanType: 'file',
          resolvedType: 'file',
          sha256,
        } satisfies ScanApiResponse);
      } catch (err) {
        sendApiError(res, err);
      }
    });
    void next;
  });

  // GET /api/analysis/:id — Polls VirusTotal /analyses/{id} until completed
  app.get('/api/analysis/:id', async (req: Request, res: Response) => {
    try {
      const rawId = typeof req.params.id === 'string' ? req.params.id.trim() : '';
      if (!/^[a-zA-Z0-9_=.-]{4,256}$/.test(rawId)) {
        res.status(400).json({
          error: 'Invalid analysis ID format.',
          code: 'VALIDATION_ERROR',
        } satisfies ApiErrorResponse);
        return;
      }

      const target = typeof req.query.target === 'string' ? req.query.target : rawId;
      const scanType = (typeof req.query.scanType === 'string' ? req.query.scanType : 'url') as ScanType;
      const resolvedType = (
        typeof req.query.resolvedType === 'string' ? req.query.resolvedType : 'url'
      ) as TargetSubType;

      const analysisPayload = (await vtFetch(`/analyses/${encodeURIComponent(rawId)}`)) as {
        data?: { attributes?: { status?: string } };
        meta?: {
          file_info?: { sha256?: string };
          url_info?: { id?: string; url?: string };
        };
      };

      const status = analysisPayload?.data?.attributes?.status;
      if (status !== 'completed') {
        res.json({
          status: status === 'in-progress' ? 'in-progress' : 'queued',
          analysisId: rawId,
          target,
          scanType,
          resolvedType,
        } satisfies ScanApiResponse);
        return;
      }

      // Attempt to enrich with full resource metadata (/files/{sha256} or /urls/{id})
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
        // Fall back to the completed /analyses/{id} payload if resource enrichment fails
        enrichedPayload = analysisPayload;
      }

      const report = normalizeVtResourceToReport(enrichedPayload, {
        target,
        scanType,
        resolvedType,
        fallbackFileName: scanType === 'file' ? target : undefined,
      });

      res.json({ status: 'completed', report } satisfies ScanApiResponse);
    } catch (err) {
      sendApiError(res, err);
    }
  });

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexPath = path.join(distDir, 'index.html');
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Build artifacts not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ZeroTrace server listening on http://localhost:${PORT}`);
  });
}

startServer();
