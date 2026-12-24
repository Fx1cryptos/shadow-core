import type { NextFunction, Request, Response } from 'express';

/** Track handler settlement, including work left behind by a disconnected client. */
export function createApplicationWork() {
  const pending = new Set<Promise<void>>();
  let accepting = true;

  function track<R extends Request>(handler: (req: R, res: Response, next: NextFunction) => Promise<void>) {
    return (req: R, res: Response, next: NextFunction): void => {
      if (!accepting) {
        res.set('Cache-Control', 'no-store').status(503).json({ status: 'not_ready' });
        return;
      }
      const work = Promise.resolve().then(() => handler(req, res, next));
      pending.add(work);
      void work.then(
        () => pending.delete(work),
        (error: unknown) => {
          pending.delete(work);
          next(error);
        },
      );
    };
  }

  return {
    track,
    async drain(): Promise<void> {
      accepting = false;
      await Promise.allSettled(pending);
    },
  };
}
