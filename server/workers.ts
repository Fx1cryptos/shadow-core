import crypto from 'node:crypto';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import type { WorkerRecord } from '../src/types/fx1.ts';
import { hashWorkerToken, requireAuth } from './security.ts';
import { appendAuditLog, loadState, updateState } from './store.ts';

export interface WorkerAuthenticatedRequest extends Request {
  worker?: WorkerRecord;
}

export function resolveControlPlaneOrigin(configured: string | undefined): string | null {
  const value = configured;
  if (!value || value !== value.trim() || /[\\\s\u0000-\u001f\u007f?#]/.test(value)) return null;

  try {
    const parsed = new URL(value);
    if (
      parsed.protocol !== 'https:' ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== '/' ||
      parsed.search ||
      parsed.hash
    ) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function pythonStringLiteral(value: string): string {
  return JSON.stringify(value).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
}

export function createWorkerScriptRoute(configuredOrigin: string | undefined): RequestHandler[] {
  const requireAdmin = requireAuth(['admin']);
  const handler: RequestHandler = (_req, res) => {
    const origin = resolveControlPlaneOrigin(configuredOrigin);
    if (!origin) {
      res.status(503).json({ error: 'Worker control-plane origin is not configured safely.' });
      return;
    }
    res.json({ script: generateKaliWorkerScript(origin) });
  };
  return [requireAdmin, handler];
}

export function registerWorker(params: {
  name: string;
  environment: string;
  capabilities: string[];
  actor: string;
}): { worker: WorkerRecord; rawToken: string } {
  const id = crypto.randomUUID();
  const rawToken = `fx1w_${crypto.randomBytes(24).toString('base64url')}`;
  const tokenHash = hashWorkerToken(rawToken);
  const now = new Date().toISOString();

  const worker: WorkerRecord = {
    id,
    name: params.name.trim(),
    environment: params.environment.trim() || 'Kali Linux WSL',
    status: 'offline',
    capabilities: params.capabilities.length > 0 ? params.capabilities : ['dns_lookup', 'http_headers', 'nmap_parse'],
    installedTools: [],
    createdAt: now,
  };

  updateState((draft) => {
    draft.workers.push({
      ...worker,
      tokenHash,
    });
  });

  appendAuditLog({
    actor: params.actor,
    role: 'admin',
    action: 'worker:register',
    target: worker.name,
    outcome: 'success',
    detail: `Registered worker ${worker.id} (${worker.environment}).`,
  });

  return { worker, rawToken };
}

export function rotateWorkerToken(workerId: string, actor: string): string | null {
  const rawToken = `fx1w_${crypto.randomBytes(24).toString('base64url')}`;
  const tokenHash = hashWorkerToken(rawToken);
  let updated = false;

  updateState((draft) => {
    const w = draft.workers.find((item) => item.id === workerId);
    if (w && w.status !== 'revoked') {
      w.tokenHash = tokenHash;
      updated = true;
    }
  });

  if (!updated) return null;

  appendAuditLog({
    actor,
    role: 'admin',
    action: 'worker:rotate_token',
    target: workerId,
    outcome: 'success',
    detail: 'Rotated worker credential hash.',
  });
  return rawToken;
}

export function revokeWorker(workerId: string, actor: string): boolean {
  let revoked = false;
  updateState((draft) => {
    const w = draft.workers.find((item) => item.id === workerId);
    if (w) {
      w.status = 'revoked';
      w.revokedAt = new Date().toISOString();
      w.tokenHash = '';
      revoked = true;
    }
  });
  if (revoked) {
    appendAuditLog({
      actor,
      role: 'admin',
      action: 'worker:revoke',
      target: workerId,
      outcome: 'success',
      detail: 'Worker credential revoked.',
    });
  }
  return revoked;
}

export function requireWorkerAuth(req: WorkerAuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Worker bearer token required' });
    return;
  }
  const raw = authHeader.slice(7).trim();
  const incomingHash = hashWorkerToken(raw);
  const state = loadState();
  const matched = state.workers.find(
    (w) => w.status !== 'revoked' && w.tokenHash && w.tokenHash === incomingHash
  );

  if (!matched) {
    res.status(401).json({ error: 'Invalid or revoked worker credential' });
    return;
  }

  req.worker = {
    id: matched.id,
    name: matched.name,
    environment: matched.environment,
    status: matched.status,
    capabilities: matched.capabilities,
    installedTools: matched.installedTools,
    hostname: matched.hostname,
    osInfo: matched.osInfo,
    lastHeartbeatAt: matched.lastHeartbeatAt,
    createdAt: matched.createdAt,
  };
  next();
}

export function generateKaliWorkerScript(controlPlaneOrigin: string): string {
  return `#!/usr/bin/env python3
"""
FX1 White Hacker — Local Kali Linux WSL Worker Agent
Outbound HTTPS only (zero exposed inbound ports on Kali).
Reads FX1_WORKER_TOKEN from environment variables (never hardcoded).
Queues results locally in ~/.fx1_worker_spool.json during internet outages.
"""

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CONTROL_PLANE = os.environ.get("FX1_CONTROL_PLANE", ${pythonStringLiteral(controlPlaneOrigin)}).rstrip("/")
WORKER_TOKEN = os.environ.get("FX1_WORKER_TOKEN", "").strip()
SPOOL_FILE = Path.home() / ".fx1_worker_spool.json"
POLL_INTERVAL_SEC = int(os.environ.get("FX1_POLL_INTERVAL", "15"))

SAFE_TOOLS = ["nmap", "dig", "curl", "openssl", "whois"]


def detect_installed_tools():
    return [tool for tool in SAFE_TOOLS if shutil.which(tool) is not None]


def api_request(method: str, path: str, payload=None):
    url = f"{CONTROL_PLANE}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {WORKER_TOKEN}",
            "Content-Type": "application/json",
            "User-Agent": "FX1-Kali-Worker/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_spool():
    if not SPOOL_FILE.exists():
        return []
    try:
        return json.loads(SPOOL_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_spool(items):
    SPOOL_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")


def run_allowlisted_adapter(job: dict) -> dict:
    adapter = job.get("adapter")
    target = str(job.get("target", "")).strip()
    if not target or any(ch in target for ch in ";|&$\`<>\\n\\r"):
        raise ValueError("Invalid target characters rejected by worker safety check.")

    if adapter == "dns_lookup":
        if shutil.which("dig"):
            proc = subprocess.run(
                ["dig", "+short", target],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            return {"adapter": adapter, "target": target, "stdout": proc.stdout.strip()}
        return {"adapter": adapter, "target": target, "ip": socket.gethostbyname(target)}

    if adapter == "http_headers":
        url = target if target.startswith("http") else f"https://{target}/"
        if shutil.which("curl"):
            proc = subprocess.run(
                ["curl", "-sSIL", "--max-time", "10", url],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            return {"adapter": adapter, "target": url, "headers_raw": proc.stdout[:8000]}
        raise RuntimeError("curl not installed on worker")

    raise ValueError(f"Unsupported or non-allowlisted adapter: {adapter}")


def flush_spool():
    items = load_spool()
    if not items:
        return
    remaining = []
    for entry in items:
        try:
            api_request("POST", f"/api/worker/jobs/{entry['jobId']}/result", entry["body"])
        except Exception:
            remaining.append(entry)
    save_spool(remaining)


def main():
    if not WORKER_TOKEN:
        print("Error: FX1_WORKER_TOKEN environment variable is required.", file=sys.stderr)
        sys.exit(1)

    print(f"[FX1 Worker] Starting outbound polling to {CONTROL_PLANE}")
    while True:
        try:
            flush_spool()
            api_request(
                "POST",
                "/api/worker/heartbeat",
                {
                    "hostname": socket.gethostname(),
                    "osInfo": f"{platform.system()} {platform.release()}",
                    "installedTools": detect_installed_tools(),
                },
            )
            jobs_resp = api_request("GET", "/api/worker/jobs")
            for job in jobs_resp.get("jobs", []):
                job_id = job["id"]
                print(f"[FX1 Worker] Executing authorized job {job_id}: {job['adapter']} -> {job['target']}")
                try:
                    result = run_allowlisted_adapter(job)
                    body = {"status": "completed", "result": result}
                except Exception as exc:
                    body = {"status": "failed", "error": str(exc)}
                try:
                    api_request("POST", f"/api/worker/jobs/{job_id}/result", body)
                except Exception:
                    spool = load_spool()
                    spool.append({"jobId": job_id, "body": body})
                    save_spool(spool)
        except urllib.error.URLError as err:
            print(f"[FX1 Worker] Control plane unreachable ({err.reason}); local spool preserved.")
        except Exception as exc:
            print(f"[FX1 Worker] Loop error: {exc}")

        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
`;
}
