import type { Express } from 'express';
import { setSecurityHeaders } from './httpSecurity.ts';

export function registerProbes(app: Express) {
  let accepting = false;
  let stopped = false;
  app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      const path = req.path;
      if (path === '/livez' || path === '/readyz') {
        setSecurityHeaders(req, res);
        const live = path === '/livez';
        if (!live && !accepting) res.set('Retry-After', '5');
        res.set('Cache-Control', 'no-store').status(live || accepting ? 200 : 503).json({
          status: live ? 'live' : accepting ? 'ready' : 'not_ready',
        });
        return;
      }
    }
    next();
  });
  return {
    ready() { if (!stopped) accepting = true; },
    stop() { stopped = true; accepting = false; },
    gate: ((req, res, next) => {
      if (accepting) return next();
      res.set('Retry-After', '5').set('Cache-Control', 'no-store').status(503).json({ status: 'not_ready' });
    }) satisfies import('express').RequestHandler,
  };
}
