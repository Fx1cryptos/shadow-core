import { randomUUID } from 'node:crypto';
import { closeSync, openSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { EmailInvestigation, EmailTarget } from '../../src/types/emailOsint.ts';

// Local workstation MIND context. Never recalled as approved learning or supplied to a model.
export type InvestigationOwner = { account: string; operator: string };

const targetColumns = 'id, email, label, created_at AS createdAt';
const investigationColumns = 'id, target_id AS targetId, created_at AS createdAt, evidence';

type InvestigationRow = Omit<EmailInvestigation, 'evidence'> & { evidence: string };

function unpack(row: InvestigationRow): EmailInvestigation {
  return { ...row, evidence: JSON.parse(row.evidence) };
}

export function openInvestigationMind(file: string) {
  if (file !== ':memory:') {
    try {
      closeSync(openSync(file, 'wx', 0o600));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  const db = new DatabaseSync(file);
  try {
    db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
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
      CREATE INDEX IF NOT EXISTS email_history_idx ON email_investigations(account, operator, target_id, created_at DESC, id);
    `);
  } catch (error) {
    db.close();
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
    history: db.prepare('SELECT id, target_id AS targetId, created_at AS createdAt FROM email_investigations WHERE account = ? AND operator = ? AND target_id = ? ORDER BY created_at DESC, id'),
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
    history: (o: InvestigationOwner, id: string) => statements.history.all(o.account, o.operator, id) as unknown as Omit<EmailInvestigation, 'evidence'>[],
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
