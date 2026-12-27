import type { Request, Response, NextFunction } from 'express';

/**
 * Reject the request when one of the named body fields is present but is not a string.
 *
 * JSON bodies can carry objects and arrays. If one reaches a MongoDB filter, it is read
 * as query operators instead of a value, so every route that takes text from the body
 * must check it first. Missing fields pass through: each controller reports those itself.
 */
export const requireStrings = (...fields: string[]) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const body = req.body ?? {};
    const invalid = fields.filter((field) => {
      const value = body[field];
      return value !== undefined && value !== null && typeof value !== 'string';
    });

    if (invalid.length > 0) {
      res.status(400).json({
        error: 'Invalid request body',
        code: 'INVALID_FIELD_TYPE',
        details: `Must be a string: ${invalid.join(', ')}`,
      });
      return;
    }

    next();
  };
};
