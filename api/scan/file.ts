import type { VercelRequest, VercelResponse } from '../../src/server/vercelTypes.ts';
import {
  createUploadMiddleware,
  handleFileBufferScan,
  toErrorResult,
} from '../../src/server/handlers.ts';

export const config = {
  api: {
    bodyParser: false,
  },
};

const upload = createUploadMiddleware();

function runUploadMiddleware(req: VercelRequest, res: VercelResponse): Promise<Express.Multer.File | undefined> {
  return new Promise((resolve, reject) => {
    upload.single('file')(
      req as unknown as Parameters<ReturnType<typeof upload.single>>[0],
      res as unknown as Parameters<ReturnType<typeof upload.single>>[1],
      (err: unknown) => {
        if (err) {
          reject(err);
          return;
        }
        const file = (req as VercelRequest & { file?: Express.Multer.File }).file;
        resolve(file);
      }
    );
  });
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    res.status(405).json({ error: 'Method not allowed. Use POST.', code: 'VALIDATION_ERROR' });
    return;
  }

  try {
    const file = await runUploadMiddleware(req, res);
    const result = await handleFileBufferScan(file);
    res.status(result.status).json(result.body);
  } catch (err) {
    const errResult = toErrorResult(err);
    res.status(errResult.status).json(errResult.body);
  }
}
