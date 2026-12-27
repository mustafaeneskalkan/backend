import type { Request, Response, NextFunction } from 'express';
import logger from '../utils/logger.js';

function getStatus(err: any): number {
  const status = err?.status ?? err?.statusCode;
  return Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
}

/**
 * Last middleware of the app. A client error (4xx), such as malformed JSON, keeps its
 * message. The message of a server error can name hosts, settings or queries, so it is
 * only logged. Find it by the response's x-request-id.
 */
export const errorHandler = (err: any, req: Request, res: Response, next: NextFunction): void => {
  const status = getStatus(err);
  const context = { requestId: req.requestId, method: req.method, path: req.path, status };

  if (status >= 500) {
    logger.error('[ERROR] Request failed', {
      ...context,
      error: err instanceof Error ? err.message : String(err),
      stack: err instanceof Error ? err.stack : undefined,
    });
  } else {
    // The message of a JSON error quotes the body, which can hold a password
    logger.warn('[ERROR] Request rejected', { ...context, type: err?.type });
  }

  // Too late to answer: let Express close the connection
  if (res.headersSent) {
    next(err);
    return;
  }

  if (status >= 500) {
    res.status(status).json({ error: 'Internal Server Error', code: 'INTERNAL_ERROR' });
    return;
  }
  res.status(status).json({ error: err?.message || 'Bad Request' });
};
