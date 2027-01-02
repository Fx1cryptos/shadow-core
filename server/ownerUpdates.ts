import { approvedLineage } from './learning.ts';
import type { PoolClient } from 'pg';

// One outstanding, short-lived wait per account/device. Never queue private content.
export function createReplyChannel() {
  type Reply = { interactionId: string; answer: string };
  const waiting = new Map<string, (reply?: Reply) => void>();
  const key = (account: string, device: string) => JSON.stringify([account, device]);
  return {
    receive(account: string, device: string, signal: AbortSignal) {
      const id = key(account, device);
      if (waiting.size >= 64 || waiting.has(id) || signal.aborted) return;
      return new Promise<Reply | undefined>(resolve => {
        const cancel = () => finish();
        const finish = (reply?: Reply) => {
          clearTimeout(timer);
          signal.removeEventListener('abort', cancel);
          waiting.delete(id);
          resolve(reply);
        };
        const timer = setTimeout(cancel, 15_000);
        signal.addEventListener('abort', cancel, { once: true });
        waiting.set(id, finish);
      });
    },
    offer(account: string, device: string, reply: Reply) {
      waiting.get(key(account, device))?.(reply);
    },
  };
}

// Previous completed UTC day. Do not include prompts, responses or deleted notes.
export async function dailySummary(client: PoolClient, account: string) {
  const result = await client.query(
    `${approvedLineage}, bounds AS (
       SELECT date_trunc('day', now(), 'UTC') AS finish
     ), period AS (
       SELECT finish - interval '24 hours' AS start, finish FROM bounds
     )
     SELECT start, finish,
       (SELECT max(created_at) FROM fx1_learning_events
        WHERE account_id=$1 AND action='heart.beat' AND created_at >= start AND created_at < finish) AS last_heartbeat_request,
       (SELECT count(*)::int FROM fx1_learning_events
        WHERE account_id=$1 AND action='reply.authorized' AND created_at >= start AND created_at < finish) AS replies_authorized,
       ARRAY(SELECT DISTINCT 'daily-review:' || to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
        FROM fx1_brain_interactions i
        WHERE i.account_id=$1 AND i.created_at >= finish - interval '168 hours' AND i.created_at < finish
          AND NOT EXISTS (SELECT 1 FROM fx1_learning_records r
            WHERE r.account_id=$1 AND r.source_type='owner_lesson'
              AND r.source_name='daily-review:' || to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
              AND r.deleted_at IS NULL)
        ORDER BY 1 DESC) AS review_days,
       (SELECT count(*)::int FROM fx1_brain_interactions
        WHERE account_id=$1 AND created_at >= start AND created_at < finish) AS conversations,
       (SELECT count(*)::int FROM fx1_learning_records
        WHERE account_id=$1 AND status='proposed' AND deleted_at IS NULL) AS pending,
       ARRAY(SELECT title FROM fx1_learning_records
        WHERE account_id=$1 AND status='approved' AND deleted_at IS NULL
          AND record_id IN (SELECT record_id FROM approved_lineage)
          AND NOT EXISTS (SELECT 1 FROM superseded WHERE superseded.record_id = fx1_learning_records.record_id)
          AND updated_at >= start AND updated_at < finish
        ORDER BY updated_at DESC, record_id LIMIT 20) AS approved_updates,
       (SELECT count(*)::int FROM fx1_devices
        WHERE account_id=$1 AND revoked_at >= start AND revoked_at < finish) AS revocations
     FROM period`, [account]);
  const { review_days, ...summary } = result.rows[0];
  return { ...summary, questions: review_days.map((sourceName: string) => ({
    sourceName, question: 'What should I remember or correct from ' + sourceName.slice(13) + ' (UTC)?',
  })) };
}
