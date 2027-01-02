import { randomUUID } from 'node:crypto';
import { closeSync, openSync, lstatSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { EmailInvestigation, EmailTarget } from '../../src/types/emailOsint.ts';

// Local workstation MIND context. Never recalled as approved learning or supplied to a model.
export type InvestigationOwner = { account: string; operator: string };

const targetColumns = 'id, email, label, created_at AS createdAt';
const investigationColumns = 'id, target_id AS targetId, created_at AS createdAt, evidence';

type InvestigationRow = Omit<EmailInvestigation, 'evidence'> & { evidence: string };

function unpack(row: InvestigationRow): EmailInvestigation {
  if (row.evidence.length > 2_000_000) throw new Error('Invalid investigation record.');
  const data = JSON.parse(row.evidence);
  const statuses = new Set(['observed','not_found','not_requested','not_configured','unavailable','invalid',
    'unauthorized','no_breaches','breaches_found','rate_limited','failed']);
  if (typeof data?.domain !== 'string' || !Array.isArray(data.dkim) || data.dkim.length > 5 ||
    ![data.mx,data.spf,data.dmarc,data.profile,data.reputation,data.breaches,
      ...data.dkim.map((item: {record?: unknown}) => item?.record)].every(signal => statuses.has(signal?.status)) ||
    (data.breaches.value !== undefined && (!Array.isArray(data.breaches.value) ||
      !data.breaches.value.every((v: unknown) => typeof v === 'string'))) ||
    (data.breaches.status === 'not_requested' && (data.breaches.value || data.details?.length)) ||
    (data.details !== undefined && (!Array.isArray(data.details) || !data.details.every(
      (item: { name: string; date: string; categories: unknown[] }) => typeof item?.name === 'string' &&
        data.breaches.value?.includes(item.name) && typeof item.date === 'string' &&
        Array.isArray(item.categories) && item.categories.every(c => typeof c === 'string')))) ||
    (data.mx.value !== undefined && (!Array.isArray(data.mx.value) ||
      !data.mx.value.every((entry: {exchange: string; priority: number}) =>
        typeof entry?.exchange === 'string' && Number.isInteger(entry.priority)))) ||
    (data.headers?.hops !== undefined && (!Array.isArray(data.headers.hops) || data.headers.hops.length > 50 ||
      !data.headers.hops.every((hop: unknown) => hop && typeof hop === 'object' && !Array.isArray(hop) &&
        Object.values(hop).every(value => typeof value === 'string')))) ||
    (data.headers !== undefined && (!Array.isArray(data.headers?.authenticationClaims) ||
      !data.headers.authenticationClaims.every((claim: {mechanism: string; result: string}) =>
        typeof claim?.mechanism === 'string' && typeof claim.result === 'string') ||
      !Array.isArray(data.headers?.publicRelayCandidates) ||
      !data.headers.publicRelayCandidates.every((ip: unknown) => typeof ip === 'string')))) throw new Error('Invalid investigation record.');
  return { ...row, evidence: data };
}

export function openInvestigationMind(file: string) {
  if (file !== ':memory:') {
    try {
      closeSync(openSync(file, 'wx', 0o600));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.nlink !== 1 || (process.platform !== 'win32' &&
      ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid?.()))) {
      throw new Error('Investigation database requires a private, owner-only file.');
    }
  }
  const db = new DatabaseSync(file);
  try {
    db.exec(`
      PRAGMA busy_timeout = 250;
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
      BEGIN IMMEDIATE;
      CREATE TABLE IF NOT EXISTS email_targets (
        account TEXT NOT NULL, operator TEXT NOT NULL, id TEXT NOT NULL,
        email TEXT NOT NULL, label TEXT NOT NULL, created_at TEXT NOT NULL,
        PRIMARY KEY (account, operator, id), UNIQUE (account, operator, email)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS email_investigations (
        account TEXT NOT NULL, operator TEXT NOT NULL, id TEXT NOT NULL, target_id TEXT NOT NULL,
        created_at TEXT NOT NULL, evidence TEXT NOT NULL CHECK (json_valid(evidence)),
        PRIMARY KEY (account, operator, id),
        FOREIGN KEY (account, operator, target_id) REFERENCES email_targets (account, operator, id) ON DELETE CASCADE
      ) STRICT;
      CREATE TABLE IF NOT EXISTS email_archives (
        account TEXT NOT NULL, operator TEXT NOT NULL, id TEXT NOT NULL,
        PRIMARY KEY(account, operator, id),
        FOREIGN KEY(account, operator, id) REFERENCES email_investigations(account, operator, id) ON DELETE CASCADE
      ) STRICT;
      CREATE INDEX IF NOT EXISTS email_history_idx ON email_investigations(account, operator, target_id, created_at DESC, id);
      COMMIT;
    `);
    if (db.prepare('PRAGMA foreign_key_check(email_investigations)').get() ||
        db.prepare('PRAGMA foreign_key_check(email_archives)').get()) {
      throw new Error('Investigation data failed integrity checks.');
    }
  } catch (error) {
    try { if (db.isTransaction) db.exec('ROLLBACK'); } finally { db.close(); }
    throw error;
  }
  const statements = {
    list: db.prepare(`SELECT ${targetColumns} FROM email_targets WHERE account = ? AND operator = ? ORDER BY created_at DESC, id`),
    find: db.prepare(`SELECT ${targetColumns} FROM email_targets WHERE account = ? AND operator = ? AND id = ?`),
    add: db.prepare(`INSERT INTO email_targets (account, operator, id, email, label, created_at)
      SELECT ?, ?, ?, ?, ?, ? WHERE
      (SELECT count(*) FROM email_targets WHERE account = ? AND operator = ?) < 100
      ON CONFLICT (account, operator, email) DO NOTHING`),
    remove: db.prepare('DELETE FROM email_targets WHERE account = ? AND operator = ? AND id = ?'),
    rename: db.prepare('UPDATE email_targets SET label = ? WHERE account = ? AND operator = ? AND id = ?'),
    archive: db.prepare('INSERT OR IGNORE INTO email_archives SELECT account, operator, id FROM email_investigations WHERE account=? AND operator=? AND id=?'),
    restore: db.prepare('DELETE FROM email_archives WHERE account=? AND operator=? AND id=?'),
    erase: db.prepare('DELETE FROM email_investigations WHERE account=? AND operator=? AND id=?'),
    history: db.prepare('SELECT id, target_id AS targetId, created_at AS createdAt, EXISTS (SELECT 1 FROM email_archives a WHERE a.account=i.account AND a.operator=i.operator AND a.id=i.id) AS archived FROM email_investigations i WHERE account = ? AND operator = ? AND target_id = ? ORDER BY created_at DESC, id'),
    report: db.prepare(`SELECT ${investigationColumns} FROM email_investigations WHERE account = ? AND operator = ? AND id = ?`),
    addRun: db.prepare(`INSERT INTO email_investigations (account, operator, id, target_id, created_at, evidence)
      SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM email_investigations WHERE account = ? AND operator = ? AND target_id = ?) < 100`),
  };
  return {
    close: () => db.close(),
    list: (o: InvestigationOwner) => statements.list.all(o.account, o.operator) as unknown as EmailTarget[],
    get: (o: InvestigationOwner, id: string) => statements.find.get(o.account, o.operator, id) as unknown as EmailTarget | undefined,
    add(o: InvestigationOwner, email: string, label: string): EmailTarget | undefined {
      const target = { id: randomUUID(), email, label, createdAt: new Date().toISOString() };
      if (statements.add.run(o.account, o.operator, target.id, email, label, target.createdAt, o.account, o.operator).changes) return target;
    },
    rename: (o: InvestigationOwner, id: string, label: string) => Boolean(statements.rename.run(label, o.account, o.operator, id).changes),
    remove: (o: InvestigationOwner, id: string) => Boolean(statements.remove.run(o.account, o.operator, id).changes),
    change(o: InvestigationOwner, id: string, action: 'archive' | 'restore' | 'erase') {
      return Boolean(statements[action].run(o.account, o.operator, id).changes);
    },
    history: (o: InvestigationOwner, id: string) => statements.history.all(o.account, o.operator, id).map(row => ({...row, archived: Boolean(row.archived)})) as unknown as Omit<EmailInvestigation, 'evidence'>[],
    report(o: InvestigationOwner, id: string) {
      const row = statements.report.get(o.account, o.operator, id) as unknown as InvestigationRow | undefined;
      return row && unpack(row);
    },
    save(o: InvestigationOwner, targetId: string, evidence: EmailInvestigation['evidence']): EmailInvestigation | undefined {
      const investigation = { id: randomUUID(), targetId, evidence, createdAt: new Date().toISOString() };
      if (statements.addRun.run(o.account, o.operator, investigation.id, targetId, investigation.createdAt,
        JSON.stringify(evidence), o.account, o.operator, targetId).changes) return investigation;
    },
  };
}

export type InvestigationMind = ReturnType<typeof openInvestigationMind>;
