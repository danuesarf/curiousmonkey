// Suppression rules: findings on roles that are expected to look the way they do (AWS Control Tower's execution role,
// StackSets execution roles…) are decided automatically, so they leave the inbox, the rail, Home and "Needs attention"
// on the Trust map. A rule writes an ordinary `review_decisions` row tagged with `suppression_id`: Accept, or Keep for a
// finding about one action. Every count that skips decided findings honours it without knowing about rules.
// A decision a person made is never replaced. Deleting, disabling or narrowing a rule takes its decisions away; a rule
// past its review date stops applying (its decisions go) until someone renews it.
import { z } from 'zod';
import { query, tx } from './db.js';
import { inScope } from './auth/rbac.js';
import { ACTION_CATS } from './findingsApi.js';

/** Built-in suggestions, offered on the Findings page; nothing is added until someone picks one. */
export const PRESETS = [
  { id: 'control-tower', name: 'AWS Control Tower roles', patterns: ['AWSControlTower*', 'aws-controltower-*'],
    note: 'Created and managed by AWS Control Tower. Its execution role holds AdministratorAccess by design; changing these roles breaks Control Tower (drift).' },
  { id: 'stacksets', name: 'CloudFormation StackSets execution roles', patterns: ['AWSCloudFormationStackSetExecutionRole', 'AWSCloudFormationStackSetAdministrationRole', 'stacksets-exec-*'],
    note: 'Used by CloudFormation StackSets to deploy into member accounts; administrator access is how StackSets is designed.' },
  { id: 'org-access', name: 'Organizations account access role', patterns: ['OrganizationAccountAccessRole'],
    note: 'Created by AWS Organizations in every account it creates, for administrators of the management account.' },
];

const CATEGORY = /^[a-z0-9-]{2,40}$/;
export const RuleIn = z.object({
  name: z.string().trim().min(2).max(120),
  patterns: z.array(z.string().trim().min(1).max(200).regex(/^[A-Za-z0-9+=,.@_\-*?:/]+$/, 'Role names, with * and ? as wildcards')).min(1).max(50),
  categories: z.array(z.string().regex(CATEGORY)).max(30).default([]),
  accounts: z.array(z.string().uuid()).max(500).default([]),
  note: z.string().trim().min(3).max(1000),
  reviewBy: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  enabled: z.boolean().default(true),
  preset: z.string().max(40).nullable().optional(),
});

export class RuleError extends Error { constructor(status, code, message) { super(message); this.status = status; this.code = code; } }

/** `AWSControlTower*` → `AWSControlTower%` for ILIKE, with %, _ and \ taken literally. */
export const likeOf = (glob) => glob.replace(/[\\%_]/g, (c) => `\\${c}`).replaceAll('*', '%').replaceAll('?', '_');
/** Does a role name match a rule's patterns? The same test as the SQL, for previews and tests. */
export const matches = (patterns, name) => patterns.some((p) => new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.')}$`, 'i').test(name || ''));

// the findings a rule covers ($1 = the rule's id): open, on a live role (or Google Cloud), matching its patterns,
// kinds and accounts
const COVERS = `
  FROM flags f
  LEFT JOIN roles r ON r.id = f.role_id
  JOIN finding_suppressions s ON s.id = $1
 WHERE f.status = 'open' AND (f.gcp_subject IS NOT NULL OR (r.id IS NOT NULL AND r.deleted_at IS NULL))
   AND EXISTS (SELECT 1 FROM unnest(s.likes) l WHERE coalesce(r.name, f.gcp_label) ILIKE l)
   AND (cardinality(s.categories) = 0 OR f.category = ANY(s.categories))
   AND (cardinality(s.accounts) = 0 OR r.account_id = ANY(s.accounts))`;
const ACTIONS = `ARRAY[${[...ACTION_CATS].map((c) => `'${c}'`).join(',')}]`;
const live = (alias = 's') => `${alias}.enabled AND (${alias}.review_by IS NULL OR ${alias}.review_by >= current_date)`;

/**
 * Writes the rule's decisions on every open finding it covers that has none yet; takes away the ones it no longer
 * covers (narrowed, disabled, past its review date). Returns { added, removed }.
 */
export async function applyRule(id, c = { query }) {
  const rule = (await c.query('SELECT * FROM finding_suppressions WHERE id = $1', [id])).rows[0];
  if (!rule) return { added: 0, removed: 0 };
  const isLive = rule.enabled && (!rule.review_by || new Date(rule.review_by) >= new Date(new Date().toISOString().slice(0, 10)));
  const removed = isLive
    ? (await c.query(`DELETE FROM review_decisions d WHERE d.suppression_id = $1 AND NOT EXISTS (SELECT 1 ${COVERS} AND f.id = d.flag_id)`, [id])).rowCount
    : (await c.query('DELETE FROM review_decisions WHERE suppression_id = $1', [id])).rowCount;
  if (!isLive) return { added: 0, removed };
  const added = (await c.query(`
    INSERT INTO review_decisions(flag_id, role_id, decision, note, team, suppression_id, decided_at)
    SELECT f.id, f.role_id, CASE WHEN f.category = ANY(${ACTIONS}) THEN 'keep' ELSE 'accept' END, 'Suppressed: ' || s.name || '. ' || s.note, NULL, s.id, now()
    ${COVERS} AND NOT EXISTS (SELECT 1 FROM review_decisions d WHERE d.flag_id = f.id)
    ON CONFLICT (flag_id) DO NOTHING`, [id])).rowCount;
  return { added, removed };
}

/** Every rule, for the worker: new findings get their decision within a minute; expired rules let theirs go. */
export async function suppressTick({ log = () => {} } = {}) {
  const rules = (await query('SELECT id, name FROM finding_suppressions ORDER BY created_at')).rows;
  let added = 0, removed = 0;
  for (const r of rules) {
    try { const x = await applyRule(r.id); added += x.added; removed += x.removed; }
    catch (e) { log('error', 'suppression rule failed', { rule: r.name, error: e.message }); }
  }
  if (added || removed) log('info', 'suppression rules applied', { added, removed });
  return { added, removed };
}

/** SQL that is true when a live rule covers finding `f` on role `r` (for alerts, which run before the worker may have). */
/** `r` null: a Google Cloud finding with no role row (only rules that pick no accounts cover it). */
export const suppressedSql = (f = 'f', r = 'r') => `EXISTS (SELECT 1 FROM finding_suppressions s WHERE ${live('s')}
  AND EXISTS (SELECT 1 FROM unnest(s.likes) l WHERE ${r ? `coalesce(${r}.name, ${f}.gcp_label)` : `${f}.gcp_label`} ILIKE l)
  AND (cardinality(s.categories) = 0 OR ${f}.category = ANY(s.categories))
  AND (cardinality(s.accounts) = 0${r ? ` OR ${r}.account_id = ANY(s.accounts)` : ''}))`;

// someone who sees some accounts only suppresses in those, and must name them
function checkScope(user, accounts) {
  if (!user.scope_accounts) return;
  if (!accounts.length || accounts.some((a) => !inScope(user, a))) throw new RuleError(403, 'out_of_scope', 'Name the accounts it covers; you can only suppress findings in accounts you look after.');
}
const visibleTo = (user, rule) => !user.scope_accounts || (rule.accounts.length > 0 && rule.accounts.every((a) => inScope(user, a)));

export async function listRules(user) {
  const rows = (await query(`
    SELECT s.*, u.name AS created_by_name, (SELECT count(*)::int FROM review_decisions d WHERE d.suppression_id = s.id) AS covers,
           ${live('s')} AS live
      FROM finding_suppressions s LEFT JOIN users u ON u.id = s.created_by ORDER BY s.created_at`)).rows;
  return rows.filter((r) => visibleTo(user, r)).map((r) => ({
    id: r.id, name: r.name, patterns: r.patterns, categories: r.categories, accounts: r.accounts, note: r.note,
    reviewBy: r.review_by ? new Date(r.review_by).toISOString().slice(0, 10) : null, enabled: r.enabled, live: r.live, preset: r.preset,
    covers: r.covers, createdBy: r.created_by_name, createdAt: r.created_at, updatedAt: r.updated_at,
  }));
}

/** How many open findings a rule would cover, without saving it: the dialog shows this before Save. */
export async function previewRule(user, body) {
  const b = RuleIn.parse(body);
  checkScope(user, b.accounts);
  const r = (await query(`
    SELECT count(*)::int AS findings, count(DISTINCT coalesce(r.name, f.gcp_label))::int AS roles,
           count(*) FILTER (WHERE d.id IS NOT NULL AND d.suppression_id IS NULL)::int AS already,
           (array_agg(DISTINCT coalesce(r.name, f.gcp_label)))[1:8] AS examples
      FROM flags f LEFT JOIN roles r ON r.id = f.role_id LEFT JOIN review_decisions d ON d.flag_id = f.id
     WHERE f.status = 'open' AND (f.gcp_subject IS NOT NULL OR (r.id IS NOT NULL AND r.deleted_at IS NULL))
       AND EXISTS (SELECT 1 FROM unnest($1::text[]) l WHERE coalesce(r.name, f.gcp_label) ILIKE l)
       AND (cardinality($2::text[]) = 0 OR f.category = ANY($2::text[]))
       AND (cardinality($3::uuid[]) = 0 OR r.account_id = ANY($3::uuid[]))`, [b.patterns.map(likeOf), b.categories, b.accounts])).rows[0];
  return r;
}

export async function createRule(user, body) {
  const b = RuleIn.parse(body);
  checkScope(user, b.accounts);
  return tx(async (c) => {
    const id = (await c.query(`INSERT INTO finding_suppressions(name, patterns, likes, categories, accounts, note, review_by, enabled, preset, created_by)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
    [b.name, b.patterns, b.patterns.map(likeOf), b.categories, b.accounts, b.note, b.reviewBy || null, b.enabled, b.preset || null, user.id])).rows[0].id;
    return { id, ...(await applyRule(id, c)) };
  });
}

export async function updateRule(user, id, body) {
  const b = RuleIn.parse(body);
  return tx(async (c) => {
    const old = (await c.query('SELECT * FROM finding_suppressions WHERE id = $1 FOR UPDATE', [id])).rows[0];
    if (!old || !visibleTo(user, old)) throw new RuleError(404, 'not_found', 'No such rule.');
    checkScope(user, b.accounts);
    await c.query(`UPDATE finding_suppressions SET name=$2, patterns=$3, likes=$4, categories=$5, accounts=$6, note=$7, review_by=$8, enabled=$9, updated_at=now() WHERE id=$1`,
      [id, b.name, b.patterns, b.patterns.map(likeOf), b.categories, b.accounts, b.note, b.reviewBy || null, b.enabled]);
    // the note is part of each decision; rewrite it so the record says why under the current wording
    await c.query(`UPDATE review_decisions SET note = 'Suppressed: ' || $2 || '. ' || $3 WHERE suppression_id = $1`, [id, b.name, b.note]);
    return { before: old, ...(await applyRule(id, c)) };
  });
}

export async function deleteRule(user, id) {
  const old = (await query('SELECT * FROM finding_suppressions WHERE id = $1', [id])).rows[0];
  if (!old || !visibleTo(user, old)) throw new RuleError(404, 'not_found', 'No such rule.');
  const removed = (await query('SELECT count(*)::int n FROM review_decisions WHERE suppression_id = $1', [id])).rows[0].n;
  await query('DELETE FROM finding_suppressions WHERE id = $1', [id]);      // its decisions go with it (ON DELETE CASCADE)
  return { rule: old, removed };
}
