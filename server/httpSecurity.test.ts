import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Request, Response } from 'express';
import { applyHttpSecurityHeaders } from './httpSecurity.ts';

test('sets same-origin camera and microphone permissions while preserving security headers', () => {
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  const headers = new Map<string, string>();
  let statusCode = 200;
  let jsonBody: unknown;
  let nextCalled = false;
  const req = { secure: true } as Request;
  const res = {
    setHeader(name: string, value: string) { headers.set(name.toLowerCase(), value); return this; },
    status(code: number) { statusCode = code; return this; },
    json(body: unknown) { jsonBody = body; return this; },
  } as unknown as Response;

  try {
    applyHttpSecurityHeaders(req, res, () => { nextCalled = true; });
  } finally {
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }

  assert.equal(headers.get('permissions-policy'), 'camera=(self), microphone=(self), geolocation=()');
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
  assert.equal(headers.get('x-frame-options'), 'DENY');
  assert.equal(headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.equal(headers.get('content-security-policy'), "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' https:");
  assert.equal(headers.get('strict-transport-security'), 'max-age=31536000');
  assert.equal(statusCode, 200);
  assert.equal(jsonBody, undefined);
  assert.equal(nextCalled, true);
});

test('continues to reject production requests that are not HTTPS', () => {
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  const req = { secure: false } as Request;
  let statusCode = 200;
  let body: unknown;
  let nextCalled = false;
  const res = {
    setHeader() { return this; },
    status(code: number) { statusCode = code; return this; },
    json(value: unknown) { body = value; return this; },
  } as unknown as Response;

  try {
    applyHttpSecurityHeaders(req, res, () => { nextCalled = true; });
  } finally {
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }

  assert.equal(statusCode, 426);
  assert.deepEqual(body, { error: 'HTTPS is required.' });
  assert.equal(nextCalled, false);
});
