import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import {
  createUploadMiddleware,
  handleAnalysisPoll,
  handleFileBufferScan,
  handleHealth,
  handleLookup,
  handleScanUrl,
  toErrorResult,
} from './src/server/handlers.ts';

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const upload = createUploadMiddleware();

function sendError(res: Response, err: unknown) {
  const result = toErrorResult(err);
  res.status(result.status).json(result.body);
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    const result = handleHealth();
    res.status(result.status).json(result.body);
  });

  app.post('/api/scan/url', async (req: Request, res: Response) => {
    try {
      const result = await handleScanUrl((req.body ?? {}) as Record<string, unknown>);
      res.status(result.status).json(result.body);
    } catch (err) {
      sendError(res, err);
    }
  });

  async function lookupRoute(req: Request, res: Response) {
    try {
      const source = (req.method === 'GET' ? req.query : req.body) ?? {};
      const result = await handleLookup(source as Record<string, unknown>);
      res.status(result.status).json(result.body);
    } catch (err) {
      sendError(res, err);
    }
  }

  app.post('/api/scan/lookup', lookupRoute);
  app.get('/api/scan/lookup', lookupRoute);

  app.post('/api/scan/file', (req: Request, res: Response, next: NextFunction) => {
    upload.single('file')(req, res, async (uploadErr: unknown) => {
      if (uploadErr) {
        sendError(res, uploadErr);
        return;
      }

      try {
        const result = await handleFileBufferScan(req.file);
        res.status(result.status).json(result.body);
      } catch (err) {
        sendError(res, err);
      }
    });
    void next;
  });

  app.get('/api/analysis/:id', async (req: Request, res: Response) => {
    try {
      const rawId = typeof req.params.id === 'string' ? req.params.id : '';
      const result = await handleAnalysisPoll(rawId, (req.query ?? {}) as Record<string, unknown>);
      res.status(result.status).json(result.body);
    } catch (err) {
      sendError(res, err);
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
