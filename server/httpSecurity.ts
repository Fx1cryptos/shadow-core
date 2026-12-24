import type { NextFunction, Request, Response } from 'express';

export function setSecurityHeaders(req: Request, res: Response): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), geolocation=()');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Content-Security-Policy', "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' https:");
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  }
}

export function applyHttpSecurityHeaders(req: Request, res: Response, next: NextFunction): void {
  setSecurityHeaders(req, res);
  if (process.env.NODE_ENV === 'production' && !req.secure) {
    res.status(426).json({ error: 'HTTPS is required.' });
    return;
  }
  next();
}
