import type { VercelRequest, VercelResponse } from '../../src/server/vercelTypes.ts';
import { handleScanUrl, toErrorResult } from '../../src/server/handlers.ts';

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
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    res.status(405).json({ error: 'Method not allowed. Use POST.', code: 'VALIDATION_ERROR' });
    return;
  }

  try {
    const result = await handleScanUrl(parseJsonBody(req.body));
    res.status(result.status).json(result.body);
  } catch (err) {
    const errResult = toErrorResult(err);
    res.status(errResult.status).json(errResult.body);
  }
}
