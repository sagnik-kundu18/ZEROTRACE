import type { VercelRequest, VercelResponse } from '../../src/server/vercelTypes.ts';
import { handleAnalysisPoll, toErrorResult } from '../../src/server/handlers.ts';

function extractAnalysisId(req: VercelRequest): string {
  const queryId = req.query?.id;
  if (typeof queryId === 'string' && queryId.trim()) {
    return queryId.trim();
  }
  if (Array.isArray(queryId) && typeof queryId[0] === 'string' && queryId[0].trim()) {
    return queryId[0].trim();
  }
  if (typeof req.url === 'string') {
    const pathname = req.url.split('?')[0] ?? '';
    const segments = pathname.split('/').filter(Boolean);
    const last = segments[segments.length - 1];
    if (last && last !== 'analysis') {
      return decodeURIComponent(last);
    }
  }
  return '';
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    res.status(405).json({ error: 'Method not allowed. Use GET.', code: 'VALIDATION_ERROR' });
    return;
  }

  try {
    const id = extractAnalysisId(req);
    const result = await handleAnalysisPoll(id, (req.query ?? {}) as Record<string, unknown>);
    res.status(result.status).json(result.body);
  } catch (err) {
    const errResult = toErrorResult(err);
    res.status(errResult.status).json(errResult.body);
  }
}
