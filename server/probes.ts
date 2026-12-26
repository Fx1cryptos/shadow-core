import type { Express } from 'express';
import { setSecurityHeaders } from './httpSecurity.ts';

export function registerProbes(app: Express) {
  let accepting = false;
  app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      const path = req.path;
      if (path === '/livez' || path === '/readyz') {
        setSecurityHeaders(req, res);
        const live = path === '/livez';
        res.set('Cache-Control', 'no-store').status(live || accepting ? 200 : 503).json({
          status: live ? 'live' : accepting ? 'ready' : 'not_ready',
        });
        return;
      }
    }
    next();
  });
  return {
    ready() { accepting = true; },
    stop() { accepting = false; },
    gate: ((req, res, next) => {
      if (accepting) return next();
      res.set('Cache-Control', 'no-store').status(503).json({ status: 'not_ready' });
    }) satisfies import('express').RequestHandler,
  };
}
