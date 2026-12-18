import type { VercelRequest, VercelResponse } from '../../src/server/vercelTypes.ts';
import { handleLookup, toErrorResult } from '../../src/server/handlers.ts';

function parseJsonBody(raw: unknown): Record<string, unknown> {
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
    } catch {
      return {};
    }
  }
  return raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== 'POST' && req.method !== 'GET') {
    res.setHeader('Allow', 'GET, POST');
    res.status(405).json({ error: 'Method not allowed. Use GET or POST.', code: 'VALIDATION_ERROR' });
    return;
  }

  try {
    const source =
      req.method === 'GET'
        ? ((req.query ?? {}) as Record<string, unknown>)
        : parseJsonBody(req.body);
    const result = await handleLookup(source);
    res.status(result.status).json(result.body);
  } catch (err) {
    const errResult = toErrorResult(err);
    res.status(errResult.status).json(errResult.body);
  }
}
