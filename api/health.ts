import type { VercelRequest, VercelResponse } from '../src/server/vercelTypes.ts';
import { handleHealth, toErrorResult } from '../src/server/handlers.ts';

export default function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    res.status(405).json({ error: 'Method not allowed. Use GET.', code: 'VALIDATION_ERROR' });
    return;
  }

  try {
    const result = handleHealth();
    res.status(result.status).json(result.body);
  } catch (err) {
    const errResult = toErrorResult(err);
    res.status(errResult.status).json(errResult.body);
  }
}
