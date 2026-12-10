import { Router } from 'express';
import { isEnabled } from '../extensions.js';
import { z } from 'zod';
import { config } from '../config.js';
import { query, tx } from '../db.js';
import { audit } from '../audit.js';
import { requireUser, requirePerm } from '../auth/sessions.js';
import { inScope, scopeSql, can } from '../auth/rbac.js';
import { enqueueRun } from '../queue.js';
import { scannerSnippets } from '../onboarding.js';
import { sealCredentials } from '../aws/credentials.js';
import { suggestMappings, decideMapping, markUnresolved } from '../recommender/eventMap.js';
import { listSessions, buildTrack } from '../sessions.js';
import { historyFor } from '../history.js';
import { setClause, insertParts } from '../sqlColumns.js';
import { estate, accountRadar, changeFeed, markSeen, unreadChanges, trail } from '../radarApi.js';
import { trustMap, trustWays, trustGroups, thirdParties, thirdPartyCsv, toCsv, sourcesCsv, expectedRules, trustIndex, trustChain } from '../trustmap.js';
import { toCsv as toCsvRows, sendCsv } from '../csv.js';
import { spaceEstate, spaceAccount } from '../spaceApi.js';
import { searchEvents, eventsCsv } from '../eventsApi.js';
import { search } from '../searchApi.js';
import { identityHistory, historyEvent } from '../identityHistory.js';
import { listFindings, waitingCount, decideMany, undecideMany, allowedFor, DecisionError } from '../findingsApi.js';
import { PRESETS, RuleError, listRules, previewRule, createRule, updateRule, deleteRule } from '../suppressions.js';
import { cached, cachedWarm, scopeKey } from '../cache.js';
import { isEnvironment, resolveEnvironment, defaultEnvironment } from '../environments.js';
import { recommend, latestRecommendation, approve, notifyApproved, toTerraform, loadRoleContext, Refusal } from '../recommender/index.js';
import { draftTrust, latestTrustDraft, approveTrust, notifyTrustApproved, trustExport } from '../recommender/trust.js';

export const data = Router();
data.use(requireUser);
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const uuid = z.string().uuid();
const NotFound = () => Object.assign(new Error('Not found'), { status: 404 });

const accountFor = async (req, id) => {
  const a = (await query('SELECT * FROM cloud_accounts WHERE id=$1', [uuid.parse(id)])).rows[0];
  if (!a || !inScope(req.user, a.id)) throw NotFound();
  return a;
};
const roleFor = async (req, id) => {
  const r = (await query('SELECT r.*, a.name AS account_name, a.account_id AS aws_account_id, a.environment FROM roles r JOIN cloud_accounts a ON a.id=r.account_id WHERE r.id=$1', [uuid.parse(id)])).rows[0];
  if (!r || !inScope(req.user, r.account_id)) throw NotFound();
  return r;
};

// ---------- onboarding and accounts ----------
const ROLE_NAME = /^[\w+=,.@-]{1,64}$/;
const ARN = /^arn:aws[\w-]*:(iam|sts)::\d{12}:[\w+=,.@\/-]+$/;
const S3In = z.object({
  bucket: z.string().regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, 'Not a valid S3 bucket name'),
  prefix: z.string().trim().max(200).regex(/^[\w!\-.*'()/]*$/, 'Prefix has characters S3 keys cannot use').optional().nullable(),
  orgId: z.string().trim().regex(/^o-[a-z0-9]{10,32}$/, 'Organization IDs look like o-abc123def4').optional().nullable().or(z.literal('')),
  region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/).optional().nullable().or(z.literal('')),
});
const KeysIn = z.object({
  accessKeyId: z.string().trim().regex(/^(AKIA|ASIA)[A-Z0-9]{12,20}$/, 'Access key IDs start with AKIA or ASIA'),
  secretAccessKey: z.string().trim().min(30).max(128),
  sessionToken: z.string().trim().max(4000).optional().nullable().or(z.literal('')),
});
const AccountFields = {
  name: z.string().trim().min(1).max(80),
  environment: z.string().transform(resolveEnvironment).refine(isEnvironment, { message: 'Pick one of the environments set on the Configuration page.' }),
  ou: z.string().trim().max(120).nullable().or(z.literal('')),
  regions: z.array(z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/)).min(1).max(20),
  eventSource: z.enum(['event-history', 's3']),
  lookbackDays: z.number().int().min(1).max(730),
  s3: S3In.nullable(),
  authMode: z.enum(['assume_role', 'access_key']),
  baseIdentity: z.enum(['system', 'stored']),
  roleName: z.string().regex(ROLE_NAME),
  trustPrincipal: z.string().trim().regex(ARN, 'Use an IAM role or user ARN').nullable().or(z.literal('')),
  credentials: KeysIn.nullable(),
};
const AccountIn = z.object({
  ...AccountFields, accountId: z.string().regex(/^\d{12}$/, 'AWS account IDs are 12 digits'),
  environment: AccountFields.environment.default(defaultEnvironment), ou: AccountFields.ou.default(null), regions: AccountFields.regions.default(config.scanner.defaultRegions),
  eventSource: AccountFields.eventSource.default('event-history'), lookbackDays: AccountFields.lookbackDays.optional(),
  s3: AccountFields.s3.default(null), authMode: AccountFields.authMode.default('assume_role'), baseIdentity: AccountFields.baseIdentity.default('system'),
  roleName: AccountFields.roleName.default(config.scanner.roleName), trustPrincipal: AccountFields.trustPrincipal.default(null),
  credentials: AccountFields.credentials.default(null),
});
const AccountPatch = z.object({ ...Object.fromEntries(Object.entries(AccountFields).map(([k, v]) => [k, v.optional()])), rebuildHistory: z.boolean().optional(), onboard: z.boolean().optional(), note: z.string().trim().max(500).nullable().optional() });

const say = (res, message, field) => res.status(400).json({ error: 'invalid', message, field });
/** Rules that span several fields. Returns an error message or null. */
function checkAccount(x, hasStored, lookbackChanged = true) {
  if (x.eventSource === 's3' && !x.s3?.bucket) return ['Name the S3 bucket your trail writes to.', 's3.bucket'];
  if (x.eventSource === 'event-history' && x.lookbackDays > 90) return ['Event History only keeps 90 days. Pick 90 or less, or use an S3 trail.', 'lookbackDays'];
  if (lookbackChanged && x.lookbackDays > config.scanner.maxLookbackDays) return [`This workspace reads at most ${config.scanner.maxLookbackDays} days back. An owner or admin can raise it under Configuration.`, 'lookbackDays'];
  const needsKeys = x.authMode === 'access_key' || x.baseIdentity === 'stored';
  if (needsKeys && !x.credentials && !hasStored) return [x.authMode === 'access_key' ? 'Enter the scanner user’s access key.' : 'Enter the access key the worker should start from.', 'credentials'];
  return null;
}
function accountColumns(x, accountId, prev = {}) {
  const needsKeys = x.authMode === 'access_key' || x.baseIdentity === 'stored';
  const cols = {
    name: x.name, environment: x.environment, ou: x.ou || null, regions: x.regions,
    event_source: x.eventSource, lookback_days: x.lookbackDays,
    s3_bucket: x.eventSource === 's3' ? x.s3.bucket : null, s3_prefix: x.eventSource === 's3' ? x.s3.prefix || null : null,
    s3_org_id: x.eventSource === 's3' ? x.s3.orgId || null : null, s3_region: x.eventSource === 's3' ? x.s3.region || null : null,
    auth_mode: x.authMode, base_identity: x.authMode === 'access_key' ? 'stored' : x.baseIdentity,
    role_arn: x.authMode === 'assume_role' ? `arn:aws:iam::${accountId}:role/${x.roleName}` : null,
    trust_principal: x.authMode === 'assume_role' ? x.trustPrincipal || null : null,
  };
  if (x.credentials) {
    const sealed = sealCredentials({ ...x.credentials, sessionToken: x.credentials.sessionToken || undefined });
    cols.credentials_enc = sealed.enc; cols.credentials_hint = sealed.hint;
  } else if (!needsKeys) { cols.credentials_enc = null; cols.credentials_hint = null; }   // keys nobody uses are not kept
  else { cols.credentials_enc = prev.credentials_enc; cols.credentials_hint = prev.credentials_hint; }
  return cols;
}
/** The account as the API returns it. Stored secrets never leave the server. */
export function publicAccount(a) {
  const { credentials_enc, ...rest } = a;
  return { ...rest, has_credentials: !!credentials_enc, role_name: a.role_arn ? a.role_arn.split('/').pop() : null };
}

data.get('/onboarding/identity', requirePerm('accounts'), wrap(async (req, res) => {
  const w = (await query(`SELECT aws_identity, heartbeat_at > now() - interval '2 minutes' AS alive FROM workers
    WHERE aws_identity IS NOT NULL ORDER BY (heartbeat_at > now() - interval '2 minutes') DESC, heartbeat_at DESC LIMIT 1`)).rows[0];
  res.json({ awsMode: config.awsMode, configuredPrincipal: config.scanner.principalArn || null, worker: w ? { ...w.aws_identity, alive: w.alive } : null });
}));

data.get('/onboarding/snippets', requirePerm('accounts'), wrap(async (req, res) => {
  const ws = (await query('SELECT external_id FROM workspace')).rows[0];
  const q = z.object({
    mode: z.enum(['assume_role', 'access_key']).default('assume_role'),
    roleName: z.string().regex(ROLE_NAME).default(config.scanner.roleName),
    principal: z.string().regex(ARN).optional(),
    bucket: z.string().optional(), prefix: z.string().optional(),
  }).parse(Object.fromEntries(Object.entries(req.query).filter(([, v]) => v !== '')));
  const s3 = q.bucket ? S3In.parse({ bucket: q.bucket, prefix: q.prefix || null }) : null;
  const principal = q.principal || config.scanner.principalArn || null;
  const s = scannerSnippets({ mode: q.mode, principalArn: principal, roleName: q.roleName, externalId: ws.external_id, s3, network: await isEnabled('networking') });
  res.json({ ...s, roleName: q.roleName, externalId: ws.external_id, principalArn: principal, permissions: s.perms });
}));

data.post('/accounts', requirePerm('accounts'), wrap(async (req, res) => {
  const b = AccountIn.parse(req.body);
  if (b.lookbackDays == null) b.lookbackDays = Math.min(config.scanner.defaultLookbackDays, b.eventSource === 's3' ? config.scanner.maxLookbackDays : 90);
  const bad = checkAccount(b, false);
  if (bad) return say(res, ...bad);
  const dup = (await query('SELECT id, status FROM cloud_accounts WHERE account_id=$1', [b.accountId])).rows[0];
  if (dup?.status === 'planned') return res.status(409).json({ error: 'planned', message: 'That account is already planned. Onboard it from the Accounts page instead.', field: 'accountId', id: dup.id });
  if (dup) return res.status(409).json({ error: 'exists', message: 'That AWS account is already connected.', field: 'accountId' });
  const cols = { account_id: b.accountId, ...accountColumns(b, b.accountId), created_by: req.user.id };
  const ins = insertParts(cols);
  // nosemgrep: tainted-sql-string -- column names are checked against an allowlist in insertParts; values are $n parameters
  const row = (await query(`INSERT INTO cloud_accounts${ins.sql} RETURNING *`, ins.values)).rows[0];
  await audit(req, 'account.create', { type: 'account', id: row.id }, { accountId: b.accountId, authMode: b.authMode, eventSource: b.eventSource });
  res.status(201).json(publicAccount(row));
}));

// A planned account: a placeholder for an account that will be onboarded later. No access settings, never scanned.
const PlannedIn = z.object({
  name: AccountFields.name, accountId: z.string().trim().regex(/^\d{12}$/, 'AWS account IDs are 12 digits'),
  environment: AccountFields.environment.default(defaultEnvironment), ou: AccountFields.ou.default(null),
  note: z.string().trim().max(500).nullable().or(z.literal('')).default(null),
});
async function insertPlanned(req, b, { update = false } = {}) {
  // update: an account that is still planned takes the new name, environment and OU (bulk paste); onboarded ones are left alone
  const row = (await query(
    `INSERT INTO cloud_accounts(account_id, name, environment, ou, note, status, regions, created_by) VALUES ($1,$2,$3,$4,$5,'planned',$6,$7)
     ON CONFLICT (account_id) DO ${update ? `UPDATE SET name=EXCLUDED.name, environment=EXCLUDED.environment, ou=COALESCE(EXCLUDED.ou, cloud_accounts.ou), updated_at=now()
       WHERE cloud_accounts.status='planned'
         AND (cloud_accounts.name, cloud_accounts.environment, COALESCE(cloud_accounts.ou,'')) IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.environment, COALESCE(EXCLUDED.ou, cloud_accounts.ou, ''))` : 'NOTHING'}
     RETURNING *, (xmax = 0) AS inserted`,
    [b.accountId, b.name, b.environment, b.ou || null, b.note || null, config.scanner.defaultRegions, req.user.id])).rows[0];
  if (row) await audit(req, row.inserted ? 'account.plan' : 'account.update', { type: 'account', id: row.id }, { accountId: b.accountId, planned: true });
  return row;
}
data.post('/accounts/planned', requirePerm('accounts'), wrap(async (req, res) => {
  const b = PlannedIn.parse(req.body);
  const row = await insertPlanned(req, b);
  if (!row) return res.status(409).json({ error: 'exists', message: 'That AWS account is already in Curious Monkey.', field: 'accountId' });
  res.status(201).json(publicAccount(row));
}));
// Many at once, one per line: "123456789012, name, environment, OU". Lines already present are skipped, not errors.
data.post('/accounts/planned/bulk', requirePerm('accounts'), wrap(async (req, res) => {
  const lines = z.object({ text: z.string().max(100000) }).parse(req.body).text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  if (lines.length > 500) return say(res, 'Up to 500 lines at a time.', 'text');
  const parsed = lines.map((l, i) => {
    const [accountId = '', name = '', environment = '', ou = ''] = l.split(/\s*[,;\t]\s*/);
    const r = PlannedIn.safeParse({ accountId, name: name || accountId, environment: environment || defaultEnvironment(), ou: ou || null });
    return r.success ? { ok: r.data } : { line: i + 1, text: l, message: r.error.issues[0].message };
  });
  const bad = parsed.filter((x) => !x.ok);
  if (bad.length) return res.status(400).json({ error: 'invalid', message: `Line ${bad[0].line}: ${bad[0].message}`, field: 'text', lines: bad.slice(0, 20) });
  const added = [], updated = [], skipped = [];
  for (const { ok } of parsed) { const r = await insertPlanned(req, ok, { update: true }); (!r ? skipped : r.inserted ? added : updated).push(ok.accountId); }
  res.status(201).json({ added: added.length, updated: updated.length, skipped });
}));

data.get('/accounts/:id', requirePerm('view'), wrap(async (req, res) => {
  res.json(publicAccount(await accountFor(req, req.params.id)));
}));

data.patch('/accounts/:id', requirePerm('accounts'), wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  if (a.status === 'planned' && !req.body?.onboard) {
    const q = PlannedIn.partial().omit({ accountId: true }).parse(req.body);
    const cols = Object.fromEntries(Object.entries({ name: q.name, environment: q.environment, ou: q.ou === '' ? null : q.ou, note: q.note === '' ? null : q.note }).filter(([, v]) => v !== undefined));
    if (!Object.keys(cols).length) return res.json(publicAccount(a));
    const set = setClause(cols);
    // nosemgrep: tainted-sql-string -- column names are checked against an allowlist in setClause; values are $n parameters
    const row = (await query(`UPDATE cloud_accounts SET ${set.sql}, updated_at=now() WHERE id=$1 RETURNING *`, [a.id, ...set.values])).rows[0];
    await audit(req, 'account.update', { type: 'account', id: a.id }, { changed: Object.keys(cols), planned: true });
    return res.json(publicAccount(row));
  }
  const onboarding = a.status === 'planned';
  const p = AccountPatch.parse(req.body);
  const cur = {
    name: a.name, environment: a.environment, ou: a.ou, regions: a.regions, eventSource: a.event_source, lookbackDays: a.lookback_days,
    s3: a.s3_bucket ? { bucket: a.s3_bucket, prefix: a.s3_prefix, orgId: a.s3_org_id, region: a.s3_region } : null,
    authMode: a.auth_mode, baseIdentity: a.base_identity, roleName: a.role_arn ? a.role_arn.split('/').pop() : config.scanner.roleName,
    trustPrincipal: a.trust_principal, credentials: null,
  };
  const next = { ...cur, ...Object.fromEntries(Object.entries(p).filter(([k, v]) => v !== undefined && k !== 'rebuildHistory')) };
  const bad = checkAccount(next, !!a.credentials_enc, p.lookbackDays !== undefined && p.lookbackDays !== a.lookback_days);
  if (bad) return say(res, ...bad);
  const cols = accountColumns(next, a.account_id, a);
  const accessChanged = ['auth_mode', 'base_identity', 'role_arn', 'credentials_enc', 'event_source', 's3_bucket', 's3_prefix', 's3_org_id', 's3_region']
    .some((k) => (cols[k] ?? null) !== (a[k] ?? null));
  if (accessChanged || onboarding) { cols.status = 'pending'; cols.status_detail = null; }
  if (onboarding) {
    if (p.lookbackDays === undefined) cols.lookback_days = Math.min(config.scanner.defaultLookbackDays, next.eventSource === 's3' ? config.scanner.maxLookbackDays : 90);
    cols.onboarded_at = new Date();
  }
  cols.updated_at = new Date();
  // Regions taken out: remember them so an S3 trail reader does not add them back, and drop what was read for them
  // (their read position and history bar). Their events already stored stay; they are just no longer read.
  const removed = (a.regions || []).filter((r) => !next.regions.includes(r));
  if (removed.length || (a.excluded_regions || []).some((r) => next.regions.includes(r)))
    cols.excluded_regions = [...new Set([...(a.excluded_regions || []), ...removed])].filter((r) => !next.regions.includes(r)).sort();
  const set = setClause(cols);
  const row = await tx(async (c) => {
    if (removed.length) for (const t of ['scan_checkpoints', 'trail_cursors']) await c.query(`DELETE FROM ${t} WHERE account_id=$1 AND region = ANY($2)`, [a.id, removed]);
    if (p.rebuildHistory) {
      // Start the stored history over. Analysis results are recomputed by the next scan.
      await c.query('DELETE FROM scan_checkpoints WHERE account_id=$1', [a.id]);
      await c.query('DELETE FROM trail_cursors WHERE account_id=$1', [a.id]);
      await c.query('DELETE FROM seen_events WHERE account_id=$1', [a.id]);
      for (const t of ['activity_daily', 'activity_resources', 'passrole_observed', 'principals']) {
        await c.query(`DELETE FROM ${t} WHERE role_id IN (SELECT id FROM roles WHERE account_id=$1)`, [a.id]);
      }
      // counts that would otherwise be added to again by the re-read
      await c.query(`UPDATE iam_access_keys SET trail_first_seen=NULL, trail_last_seen=NULL, trail_calls=0, source_ips='{}' WHERE role_id IN (SELECT id FROM roles WHERE account_id=$1)`, [a.id]);
      for (const t of ['event_coverage', 'unmapped_events', 'track_sessions']) await c.query(`DELETE FROM ${t} WHERE account_id=$1`, [a.id]);
    }
    // nosemgrep: tainted-sql-string -- column names are checked against an allowlist in setClause; values are $n parameters
    return (await c.query(`UPDATE cloud_accounts SET ${set.sql} WHERE id=$1 RETURNING *`, [a.id, ...set.values])).rows[0];
  });
  await audit(req, onboarding ? 'account.onboard' : 'account.update', { type: 'account', id: a.id }, { changed: Object.keys(p).filter((k) => k !== 'credentials'), credentialsReplaced: !!p.credentials, rebuildHistory: !!p.rebuildHistory });
  res.json({ ...publicAccount(row), accessChanged });
}));

data.get('/accounts', requirePerm('view'), wrap(async (req, res) => {
  const p = [];
  const r = await query(`
    SELECT a.*, (SELECT count(*)::int FROM roles WHERE account_id=a.id AND deleted_at IS NULL AND kind <> 'iam-user') AS roles,
           (SELECT count(*)::int FROM roles WHERE account_id=a.id AND deleted_at IS NULL AND kind = 'iam-user') AS iam_users,
      (SELECT count(*)::int FROM data_event_sources WHERE account_id=a.id) AS data_event_sources,
      (SELECT json_build_object('id', id, 'status', status, 'trigger', trigger, 'created_at', created_at, 'finished_at', finished_at, 'error', error)
         FROM scan_runs WHERE account_id=a.id AND trigger <> 'tail' ORDER BY created_at DESC LIMIT 1) AS last_run,
      (SELECT coalesce(json_agg(json_build_object('region', region, 'first', first_event_time, 'last', last_event_time, 'events', events_read, 'gap', gap_detected)), '[]')
         FROM scan_checkpoints WHERE account_id=a.id) AS checkpoints,
      (SELECT json_build_object('bytes', COALESCE((SELECT avg(x.bytes)::bigint FROM account_storage_samples x WHERE x.account_id = s.account_id AND x.at > now() - interval '24 hours'), s.bytes),
         'rows', rows_est, 'sampled', sampled, 'at', at) FROM account_storage s WHERE s.account_id=a.id) AS storage
    FROM cloud_accounts a WHERE ${scopeSql(req.user, 'a.id', p)} ORDER BY a.name`, p);
  const hist = await historyFor(r.rows);
  res.json({ items: r.rows.map((a) => ({ ...publicAccount(a), history: hist.get(a.id) })) });
}));

data.get('/accounts/:id/data-events', requirePerm('view'), wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  const r = await query('SELECT source_name, source_type, resource_type, arn_patterns, read_write, readable FROM data_event_sources WHERE account_id=$1 ORDER BY resource_type, source_name', [a.id]);
  res.json({ items: r.rows, note: a.event_source === 's3' ? 'Rows marked readable belong to the trail this account reads from S3, so data-plane calls they log count as use. Calls not seen stay unconfirmed, because a trail may cover only some buckets or tables.' : 'CloudTrail Event History holds management events only. These sources record data events, which this scan cannot read, so the tool reports them but does not use them as evidence. Reading the trail from S3 would let it use them.' });
}));

// ---------- event coverage and event-name mappings ----------
const COVER = ['events', 'assume_events', 'role_calls', 'recovered_role', 'other_role', 'not_role', 'no_permission', 'unmapped', 'no_resources'];
/** Coverage totals, per-region totals and the unidentified event names for one or more accounts (one account, or every account a member can see). */
async function coverageFor(ids, days) {
  const sum = COVER.map((c) => `sum(${c})::bigint AS ${c}`).join(', ');
  const [tot, reg, un] = await Promise.all([
    query(`SELECT ${sum}, min(day) AS first_day, max(day) AS last_day FROM event_coverage WHERE account_id = ANY($1) AND day >= current_date - $2::int`, [ids, days]),
    query(`SELECT region, ${sum} FROM event_coverage WHERE account_id = ANY($1) AND day >= current_date - $2::int GROUP BY region ORDER BY region`, [ids, days]),
    query(`SELECT u.account_id, ca.name AS account_name, u.raw_action, u.event_source, u.event_name, u.count, u.first_seen, u.last_seen, u.identity_type, u.param_keys,
             (SELECT count(DISTINCT d.role_id)::int FROM activity_daily d JOIN roles r ON r.id=d.role_id WHERE r.account_id=u.account_id AND d.action=u.raw_action) AS roles,
             CASE WHEN m.raw_action IS NULL THEN NULL ELSE json_build_object('action', m.action, 'status', m.status, 'source', m.source, 'confidence', m.confidence, 'note', m.note, 'decided_at', m.decided_at, 'reopen_at', m.reopen_at,
               'decided_by', (SELECT name FROM users WHERE id=m.decided_by)) END AS mapping,
             CASE WHEN m.raw_action IS NULL THEN 'open' WHEN m.status='suggested' THEN 'suggested' WHEN m.status='accepted' THEN 'identified'
                  WHEN m.reopen_at < now() AND u.last_seen > m.decided_at THEN 'reopened' ELSE 'unresolved' END AS state,
             (SELECT array_agg(DISTINCT r.name) FROM activity_daily d JOIN roles r ON r.id=d.role_id WHERE r.account_id=u.account_id AND d.action=u.raw_action) AS role_names
           FROM unmapped_events u JOIN cloud_accounts ca ON ca.id=u.account_id LEFT JOIN event_action_map m ON m.raw_action=u.raw_action
           WHERE u.account_id = ANY($1) ORDER BY (m.status='accepted') NULLS FIRST, u.count DESC LIMIT 500`, [ids]),
  ]);
  const num = (r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, COVER.includes(k) ? Number(v || 0) : v]));
  return { totals: num(tot.rows[0]), regions: reg.rows.map(num), unmapped: un.rows, bedrockEnabled: config.ai.enabled };
}
const daysParam = (req) => z.coerce.number().int().min(1).max(730).default(30).parse(req.query.days || undefined);
data.get('/accounts/:id/coverage', requirePerm('view'), wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  const days = daysParam(req);
  res.json({ days, ...(await coverageFor([a.id], days)) });
}));
// The same for every account the member can see: the estate-wide Unidentified calls page.
data.get('/coverage', requirePerm('view'), wrap(async (req, res) => {
  const days = daysParam(req);
  const p = [];
  const ids = (await query(`SELECT a.id FROM cloud_accounts a WHERE ${scopeSql(req.user, 'a.id', p)}`, p)).rows.map((r) => r.id);
  res.json({ days, ...(await coverageFor(ids, days)) });
}));

data.post('/accounts/:id/unmapped/suggest', requirePerm('decide'), wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  const b = z.object({ rawActions: z.array(z.string().max(200)).max(50).optional() }).parse(req.body || {});
  const items = (await query(
    `SELECT u.* FROM unmapped_events u LEFT JOIN event_action_map m ON m.raw_action=u.raw_action
     WHERE u.account_id=$1 AND (m.status IS NULL OR m.status <> 'accepted') ${b.rawActions ? 'AND u.raw_action = ANY($2)' : ''}
     ORDER BY u.count DESC LIMIT 50`, b.rawActions ? [a.id, b.rawActions] : [a.id])).rows;
  const out = await suggestMappings(items);
  await audit(req, 'mapping.suggest', { type: 'account', id: a.id }, { asked: items.length, suggested: out.suggested.length, rejected: out.rejected.length });
  res.json(out);
}));

data.put('/event-mappings', requirePerm('decide'), wrap(async (req, res) => {
  const b = z.object({ rawAction: z.string().max(200), action: z.string().max(200).nullable(), note: z.string().max(400).optional() }).parse(req.body);
  const seen = (await query('SELECT event_source, event_name FROM unmapped_events WHERE raw_action=$1 LIMIT 1', [b.rawAction])).rows[0];
  if (!seen) throw NotFound();
  const row = await decideMapping({ rawAction: b.rawAction, eventSource: seen.event_source, eventName: seen.event_name, action: b.action, userId: req.user.id, note: b.note || null });
  await audit(req, 'mapping.accept', { type: 'event-mapping', id: b.rawAction }, { action: row.action });
  res.json(row);
}));

data.post('/event-mappings/unresolved', requirePerm('decide'), wrap(async (req, res) => {
  const b = z.object({ rawAction: z.string().max(200), note: z.string().max(400) }).parse(req.body);
  const seen = (await query('SELECT event_source, event_name FROM unmapped_events WHERE raw_action=$1 LIMIT 1', [b.rawAction])).rows[0];
  if (!seen) throw NotFound();
  const row = await markUnresolved({ rawAction: b.rawAction, eventSource: seen.event_source, eventName: seen.event_name, note: b.note, userId: req.user.id });
  await audit(req, 'mapping.unresolved', { type: 'event-mapping', id: b.rawAction });
  res.json(row);
}));

data.delete('/event-mappings', requirePerm('decide'), wrap(async (req, res) => {
  const raw = z.string().max(200).parse(req.query.raw);
  await query('DELETE FROM event_action_map WHERE raw_action=$1', [raw]);
  await audit(req, 'mapping.clear', { type: 'event-mapping', id: raw });
  res.json({ ok: true });
}));

// ---------- sessions and tracks ----------
data.get('/sessions', requirePerm('view'), wrap(async (req, res) => {
  const q = z.object({ account: uuid.optional(), role: uuid.optional(), from: uuid.optional(), principal: uuid.optional(), limit: z.coerce.number().int().min(1).max(200).default(50) }).parse(req.query);
  if (q.account && !inScope(req.user, q.account)) throw NotFound();
  if (q.from && !inScope(req.user, q.from)) throw NotFound();
  if (q.role) await roleFor(req, q.role);
  res.json({ items: await listSessions(req.user, { accountId: q.account, roleId: q.role, principalId: q.principal, fromAccountId: q.from, limit: q.limit }), retentionDays: config.scanner.sessionRetentionDays });
}));
data.get('/sessions/:id/track', requirePerm('view'), wrap(async (req, res) => {
  const t = await buildTrack(req.user, uuid.parse(req.params.id));
  if (!t) throw NotFound();
  res.json(t);
}));

const startScan = (trigger) => wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  if (a.status === 'planned') return res.status(409).json({ error: 'planned', message: 'This account is planned, not onboarded. Onboard it first: that sets up access and runs the first scan.' });
  const run = await enqueueRun(a.id, { trigger, requestedBy: req.user.id });
  if (!run) return res.status(409).json({ error: 'scan_in_progress', message: 'A scan is already running for this account.' });
  await audit(req, `account.${trigger}`, { type: 'account', id: a.id });
  res.status(202).json({ runId: run });
});
data.post('/accounts/:id/verify', requirePerm('accounts'), startScan('onboarding'));
data.post('/accounts/:id/scan', requirePerm('scan'), startScan('manual'));
data.delete('/accounts/:id', requirePerm('accounts'), wrap(async (req, res) => {
  const a = await accountFor(req, req.params.id);
  await query('DELETE FROM cloud_accounts WHERE id=$1', [a.id]);
  await audit(req, 'account.delete', { type: 'account', id: a.id }, { accountId: a.account_id });
  res.json({ ok: true });
}));

// ---------- roles ----------
const csv = (v) => (v ? String(v).split(',').filter(Boolean) : []);
/** The Roles list's filters as SQL, shared by the list and its CSV. Values go into `p` as $n parameters. */
function rolesWhere(user, q, p) {
  const where = ['r.deleted_at IS NULL', scopeSql(user, 'r.account_id', p)];
  const add = (sql, v) => { p.push(v); where.push(sql.replaceAll('?', `$${p.length}`)); };
  if (q.q) add('(r.name ILIKE ? OR r.arn ILIKE ?)', `%${String(q.q).slice(0, 100)}%`);
  if (csv(q.accounts).length) add('r.account_id = ANY(?::uuid[])', csv(q.accounts).filter((x) => uuid.safeParse(x).success));
  if (csv(q.kinds).length) add('r.kind = ANY(?)', csv(q.kinds)); else where.push("r.kind <> 'iam-user'");
  if (csv(q.risks).length) add('r.risk = ANY(?)', csv(q.risks));
  if (csv(q.teams).length) add('r.reviewer_team = ANY(?)', csv(q.teams));
  if (q.unconfirmed === '1') where.push('r.unconfirmed_count > 0');
  if (q.idle === '1') where.push(`EXISTS (SELECT 1 FROM flags f WHERE f.role_id=r.id AND f.category='role-idle' AND f.status='open')`);
  if (q.openFlags === '1') where.push(`EXISTS (SELECT 1 FROM flags f WHERE f.role_id=r.id AND f.status='open' AND NOT EXISTS (SELECT 1 FROM review_decisions d WHERE d.flag_id=f.id))`);
  if (q.unidentified === '1') where.push(`EXISTS (SELECT 1 FROM flags f WHERE f.role_id=r.id AND f.category='unmapped-event' AND f.status='open')`);
  if (q.minUnused) add('r.unused_count >= ?', Math.max(0, Number(q.minUnused) | 0));
  if (q.hasPolicyKind === 'inline') where.push('r.inline_count > 0'); if (q.hasPolicyKind === 'managed') where.push('r.attached_count > 0');
  return where;
}
const ROLE_SORTS = { risk: 'r.risk_score', name: 'r.name', unused: 'r.unused_count', granted: 'r.granted_count', activity: 'r.last_activity_at' };
const rolesOrder = (q) => `${ROLE_SORTS[q.sort] || 'r.risk_score'} ${q.dir === 'asc' ? 'ASC' : 'DESC'} NULLS LAST, r.name`;

data.get('/roles', requirePerm('view'), wrap(async (req, res) => {
  const p = [], q = req.query, where = rolesWhere(req.user, q, p);
  const order = rolesOrder(q);
  const limit = Math.min(Number(q.limit) || 50, 100), offset = (Math.max(Number(q.page) || 1, 1) - 1) * limit;
  const rows = await query(`
    SELECT r.id, r.name, r.arn, r.kind, r.permission_set, r.risk, r.risk_score, r.reviewer_team, r.requires_both, r.granted_count, r.used_count, r.unused_count,
           r.unconfirmed_count, r.last_used_at, r.last_activity_at, r.inline_count, r.attached_count, a.name AS account_name, a.account_id AS aws_account_id, a.environment, r.account_id,
           (SELECT count(*)::int FROM flags f WHERE f.role_id=r.id AND f.status='open') AS open_flags,
           (SELECT count(*)::int FROM flags f JOIN review_decisions d ON d.flag_id=f.id WHERE f.role_id=r.id AND f.status='open') AS decided_flags,
           EXISTS (SELECT 1 FROM flags f WHERE f.role_id=r.id AND f.category='unmapped-event' AND f.status='open') AS has_unidentified,
           count(*) OVER()::int AS total
    FROM roles r JOIN cloud_accounts a ON a.id=r.account_id WHERE ${where.join(' AND ')} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`, p);
  const fp = []; const fwhere = ['deleted_at IS NULL', scopeSql(req.user, 'account_id', fp)];
  const facets = await query(`SELECT risk, kind, reviewer_team, count(*)::int n FROM roles WHERE ${fwhere.join(' AND ')} GROUP BY ROLLUP(risk, kind, reviewer_team)`, fp);
  const accts = [...new Set(rows.rows.map((x) => x.account_id))];
  const hist = await historyFor(accts.length ? (await query('SELECT * FROM cloud_accounts WHERE id = ANY($1)', [accts])).rows : []);
  res.json({ items: rows.rows.map(({ total, ...r }) => ({ ...r, history: { progress: hist.get(r.account_id)?.progress ?? 0, complete: !!hist.get(r.account_id)?.complete } })), total: rows.rows[0]?.total ?? 0, facets: facets.rows });
}));

/** The Roles list as a spreadsheet: every row the filters match (up to 50,000), in the list's order. */
data.get('/roles.csv', requirePerm('view'), wrap(async (req, res) => {
  const p = [], q = req.query, where = rolesWhere(req.user, q, p);
  const rows = (await query(`
    SELECT r.name, r.arn, r.kind, r.permission_set, r.risk, r.risk_score, r.risk_reasons, r.reviewer_team, r.requires_both, r.granted_count, r.used_count, r.unused_count,
           r.unconfirmed_count, r.inline_count, r.attached_count, r.created_in_aws, r.last_used_at, r.last_activity_at, r.analyzed_at,
           a.name AS account_name, a.account_id AS aws_account_id, a.environment,
           (SELECT count(*)::int FROM flags f WHERE f.role_id=r.id AND f.status='open') AS open_flags,
           (SELECT count(*)::int FROM flags f JOIN review_decisions d ON d.flag_id=f.id WHERE f.role_id=r.id AND f.status='open') AS decided_flags,
           (SELECT count(*)::int FROM principals x WHERE x.role_id=r.id) AS callers
      FROM roles r JOIN cloud_accounts a ON a.id=r.account_id WHERE ${where.join(' AND ')} ORDER BY ${rolesOrder(q)} LIMIT 50000`, p)).rows;
  sendCsv(res, 'roles', toCsvRows([
    ['Account', (r) => r.account_name], ['Account ID', (r) => r.aws_account_id], ['Environment', (r) => r.environment], ['Role', (r) => r.name], ['ARN', (r) => r.arn],
    ['Kind', (r) => r.kind], ['Permission set', (r) => r.permission_set], ['Risk', (r) => r.risk], ['Risk score', (r) => r.risk_score], ['Why', (r) => r.risk_reasons],
    ['Reviewer team', (r) => (r.requires_both ? 'both' : r.reviewer_team)], ['Permissions granted', (r) => r.granted_count], ['Used', (r) => r.used_count],
    ['Unused', (r) => r.unused_count], ['Cannot be verified', (r) => r.unconfirmed_count], ['Inline policies', (r) => r.inline_count], ['Attached policies', (r) => r.attached_count],
    ['Callers seen', (r) => r.callers], ['Open findings', (r) => r.open_flags], ['Findings decided', (r) => r.decided_flags],
    ['Created in AWS', (r) => r.created_in_aws], ['Last used (IAM)', (r) => r.last_used_at], ['Last call seen', (r) => r.last_activity_at], ['Analysed', (r) => r.analyzed_at],
  ], rows));
}));

data.get('/roles/:id', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const [pol, prin, flags, pass, svc, cp, daily, adv] = await Promise.all([
    query('SELECT name, kind, aws_managed, arn, document FROM role_policies WHERE role_id=$1 ORDER BY kind, name', [role.id]),
    query(`SELECT p.id, p.display, p.kind, p.via, p.caller, p.first_seen, p.last_seen, p.sessions_count, p.source_ips, p.call_ips, p.mfa, p.source_identity, p.session_tags,
                  coalesce((SELECT json_agg(json_build_object('action', action, 'count', c)) FROM (SELECT action, sum(count)::int c FROM activity_daily WHERE principal_id=p.id GROUP BY action ORDER BY c DESC LIMIT 8) t), '[]') AS top_actions
             FROM principals p WHERE p.role_id=$1 ORDER BY p.last_seen DESC NULLS LAST`, [role.id]),
    query(`SELECT f.*, d.decision, d.note, d.resources AS decided_resources, d.decided_at, u.name AS decided_by FROM flags f
             LEFT JOIN review_decisions d ON d.flag_id=f.id LEFT JOIN users u ON u.id=d.decided_by
            WHERE f.role_id=$1 AND f.status='open' ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.category, f.key`, [role.id]),
    query('SELECT passed_role_arn, service, last_seen, count FROM passrole_observed WHERE role_id=$1 ORDER BY last_seen DESC', [role.id]),
    query(`SELECT split_part(action, ':', 1) AS service, count(*) FILTER (WHERE status='used')::int AS used, count(*) FILTER (WHERE status='unused')::int AS unused,
                  count(*) FILTER (WHERE status='unconfirmed')::int AS unconfirmed FROM role_actions WHERE role_id=$1 GROUP BY 1 ORDER BY 2 DESC, 1`, [role.id]),
    query('SELECT min(first_event_time) AS first, max(last_event_time) AS last FROM scan_checkpoints WHERE account_id=$1', [role.account_id]),
    query(`SELECT day, sum(count)::int AS calls, sum(error_count)::int AS denied FROM activity_daily WHERE role_id=$1 AND day > current_date - 90 GROUP BY day ORDER BY day`, [role.id]),
    query('SELECT service_namespace AS service, last_authenticated FROM advisor_services WHERE role_id=$1', [role.id]),
  ]);
  const rec = await latestRecommendation(role.id);
  const history = (await historyFor((await query('SELECT * FROM cloud_accounts WHERE id=$1', [role.account_id])).rows)).get(role.account_id);
  res.json({ role, history, policies: pol.rows, principals: prin.rows, flags: flags.rows, passRoles: pass.rows, services: svc.rows, window: cp.rows[0], daily: daily.rows, advisor: adv.rows, recommendation: rec });
}));

/** The History tab: what changed on this role or IAM user, newest first. */
data.get('/roles/:id/history', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  res.json({ items: await identityHistory(role), since: (await query('SELECT min(at) AS t FROM identity_events')).rows[0].t });
}));
/** One recorded change with the documents before and after, for the diff. */
data.get('/roles/:id/history/:eventId', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const ev = await historyEvent(role.id, z.coerce.number().int().positive().parse(String(req.params.eventId).replace(/^e/, '')));
  if (!ev) throw NotFound();
  res.json(ev);
}));

data.get('/roles/:id/actions', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const p = [role.id]; const w = ['role_id=$1'];
  const q = req.query;
  if (['used', 'unused', 'unconfirmed'].includes(q.status)) { p.push(q.status); w.push(`status=$${p.length}`); }
  if (q.service) { p.push(`${String(q.service).toLowerCase()}:%`); w.push(`lower(action) LIKE $${p.length}`); }
  if (q.q) { p.push(`%${String(q.q).slice(0, 80)}%`); w.push(`action ILIKE $${p.length}`); }
  if (['Read', 'List', 'Write', 'Permissions', 'Tagging'].includes(q.level)) { p.push(q.level); w.push(`access_level=$${p.length}`); }
  const limit = Math.min(Number(q.limit) || 100, 500), offset = (Math.max(Number(q.page) || 1, 1) - 1) * limit;
  const r = await query(`SELECT action, status, reason, access_level, event_count, last_seen, count(*) OVER()::int AS total FROM role_actions WHERE ${w.join(' AND ')} ORDER BY status, action LIMIT ${limit} OFFSET ${offset}`, p);
  res.json({ items: r.rows.map(({ total, ...x }) => x), total: r.rows[0]?.total ?? 0 });
}));

// ---------- review decisions ----------
data.post('/flags/:id/decision', requirePerm('decide'), wrap(async (req, res) => {
  const f = (await query('SELECT * FROM flags WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!f) throw NotFound();
  const role = await roleFor(req, f.role_id);
  const allowed = allowedFor(f.category);
  const b = z.object({ decision: z.enum(['keep_scoped', 'keep', 'remove', 'accept', 'investigate']), note: z.string().max(1000).optional(), resources: z.array(z.string().min(1).max(500)).max(50).optional() }).parse(req.body);
  if (!allowed.includes(b.decision)) return res.status(400).json({ error: 'bad_decision', message: `For this finding choose one of: ${allowed.join(', ')}.` });
  await query(
    `INSERT INTO review_decisions(flag_id, role_id, decision, resources, note, decided_by, team, decided_at) VALUES ($1,$2,$3,$4,$5,$6,$7, now())
     ON CONFLICT (flag_id) DO UPDATE SET decision=EXCLUDED.decision, resources=EXCLUDED.resources, note=EXCLUDED.note, decided_by=EXCLUDED.decided_by, team=EXCLUDED.team, decided_at=now(), suppression_id=NULL`,
    [f.id, role.id, b.decision, b.resources || null, b.note || null, req.user.id, req.user.team]);
  await audit(req, 'flag.decide', { type: 'flag', id: f.id }, { role: role.name, category: f.category, key: f.key, decision: b.decision });
  res.json({ ok: true });
}));
data.delete('/flags/:id/decision', requirePerm('decide'), wrap(async (req, res) => {
  const f = (await query('SELECT * FROM flags WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!f) throw NotFound();
  await roleFor(req, f.role_id);
  await query('DELETE FROM review_decisions WHERE flag_id=$1', [f.id]);
  await audit(req, 'flag.undecide', { type: 'flag', id: f.id });
  res.json({ ok: true });
}));

// ---------- the Findings inbox: every open finding across roles and IAM users ----------
data.get('/findings', requirePerm('view'), wrap(async (req, res) => { res.json(await listFindings(req.user, req.query)); }));
const decisionError = (res, e) => res.status(e.status).json({ error: e.code, message: e.message });
data.post('/findings/decisions', requirePerm('decide'), wrap(async (req, res) => {
  let out;
  try { out = await decideMany(req.user, req.body); } catch (e) { if (e instanceof DecisionError) return decisionError(res, e); throw e; }
  // one entry per finding, as the role page writes, so the audit log filters the same either way
  for (const f of out.flags) await audit(req, 'flag.decide', { type: 'flag', id: f.id }, { role: f.role_name, category: f.category, key: f.key, decision: out.decision, bulk: out.flags.length > 1 });
  res.json({ ok: true, decided: out.flags.length });
}));
data.post('/findings/decisions/clear', requirePerm('decide'), wrap(async (req, res) => {
  let found;
  try { found = await undecideMany(req.user, req.body); } catch (e) { if (e instanceof DecisionError) return decisionError(res, e); throw e; }
  for (const f of found) await audit(req, 'flag.undecide', { type: 'flag', id: f.id }, { role: f.role_name, category: f.category, key: f.key, bulk: found.length > 1 });
  res.json({ ok: true, cleared: found.length });
}));

// ---------- suppression rules: expected roles whose findings are decided automatically ----------
const ruleError = (res, e) => res.status(e.status).json({ error: e.code, message: e.message });
const ruleRoute = (fn) => wrap(async (req, res) => { try { await fn(req, res); } catch (e) { if (e instanceof RuleError) return ruleError(res, e); throw e; } });
data.get('/suppressions', requirePerm('view'), wrap(async (req, res) => { res.json({ items: await listRules(req.user), presets: PRESETS }); }));
data.post('/suppressions/preview', requirePerm('decide'), ruleRoute(async (req, res) => { res.json(await previewRule(req.user, req.body)); }));
data.post('/suppressions', requirePerm('decide'), ruleRoute(async (req, res) => {
  const r = await createRule(req.user, req.body);
  await audit(req, 'suppression.create', { type: 'finding_suppression', id: r.id }, { name: req.body.name, patterns: req.body.patterns, categories: req.body.categories, accounts: req.body.accounts, decided: r.added });
  res.json({ ok: true, ...r });
}));
data.put('/suppressions/:id', requirePerm('decide'), ruleRoute(async (req, res) => {
  const id = uuid.parse(req.params.id);
  const r = await updateRule(req.user, id, req.body);
  await audit(req, 'suppression.update', { type: 'finding_suppression', id }, { before: { name: r.before.name, patterns: r.before.patterns, categories: r.before.categories, accounts: r.before.accounts, enabled: r.before.enabled },
    after: { name: req.body.name, patterns: req.body.patterns, categories: req.body.categories, accounts: req.body.accounts, enabled: req.body.enabled }, added: r.added, removed: r.removed });
  res.json({ ok: true, added: r.added, removed: r.removed });
}));
data.delete('/suppressions/:id', requirePerm('decide'), ruleRoute(async (req, res) => {
  const id = uuid.parse(req.params.id);
  const r = await deleteRule(req.user, id);
  await audit(req, 'suppression.delete', { type: 'finding_suppression', id }, { name: r.rule.name, patterns: r.rule.patterns, undecided: r.removed });
  res.json({ ok: true, removed: r.removed });
}));

// ---------- recommendations ----------
data.post('/roles/:id/recommend', requirePerm('recommend'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const b = z.object({ instruction: z.string().trim().max(600).optional(), useAi: z.boolean().optional() }).parse(req.body || {});
  const rec = await recommend(role.id, { instruction: b.instruction || null, userId: req.user.id, llm: b.useAi === false ? null : undefined });
  await audit(req, 'recommendation.create', { type: 'role', id: role.id }, { source: rec.source, role: role.name });
  res.status(201).json(await latestRecommendation(role.id));
}));
data.get('/roles/:id/recommendation', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  res.json(await latestRecommendation(role.id));
}));
data.post('/recommendations/:id/approve', requirePerm('approve'), wrap(async (req, res) => {
  const rec = (await query('SELECT role_id FROM recommendations WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!rec) throw NotFound();
  const role = await roleFor(req, rec.role_id);
  const out = await approve(req.params.id, req.user);
  await audit(req, 'recommendation.approve', { type: 'recommendation', id: req.params.id }, { role: role.name, team: req.user.team, complete: out.approved });
  if (out.approved) notifyApproved(req.params.id);
  res.json(out);
}));
data.get('/recommendations/:id/export', requirePerm('export'), wrap(async (req, res) => {
  const rec = (await query('SELECT * FROM recommendations WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!rec) throw NotFound();
  const role = await roleFor(req, rec.role_id);
  await audit(req, 'recommendation.export', { type: 'recommendation', id: rec.id }, { format: req.query.format || 'json' });
  if (req.query.format === 'terraform') return res.type('text/plain').send(toTerraform(role, rec));
  res.json({ role: role.name, approved: rec.status === 'approved', policies: rec.policies });
}));

// ---------- specific trust: a whole-account principal narrowed to the identities seen coming in ----------
data.post('/roles/:id/trust-recommend', requirePerm('recommend'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const b = z.object({ exclude: z.array(z.string().max(600)).max(1000).optional(), style: z.enum(['condition', 'principal']).optional() }).parse(req.body || {});
  const rec = await draftTrust(role.id, { exclude: b.exclude || [], style: b.style || 'condition', userId: req.user.id });
  await audit(req, 'trust-recommendation.create', { type: 'role', id: role.id }, { role: role.name, style: rec.style, excluded: rec.excluded.length });
  res.status(201).json(await latestTrustDraft(role.id));
}));
data.get('/roles/:id/trust-recommendation', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  res.json(await latestTrustDraft(role.id));
}));
data.post('/trust-recommendations/:id/approve', requirePerm('approve'), wrap(async (req, res) => {
  const rec = (await query('SELECT role_id FROM trust_recommendations WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!rec) throw NotFound();
  const role = await roleFor(req, rec.role_id);
  const out = await approveTrust(req.params.id, req.user);
  await audit(req, 'trust-recommendation.approve', { type: 'trust_recommendation', id: req.params.id }, { role: role.name, team: req.user.team, complete: out.approved });
  if (out.approved) notifyTrustApproved(req.params.id);
  res.json(out);
}));
data.get('/trust-recommendations/:id/export', requirePerm('export'), wrap(async (req, res) => {
  const rec = (await query('SELECT * FROM trust_recommendations WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!rec) throw NotFound();
  const role = await roleFor(req, rec.role_id);
  const format = ['terraform', 'cli'].includes(req.query.format) ? req.query.format : 'json';
  await audit(req, 'trust-recommendation.export', { type: 'trust_recommendation', id: rec.id }, { format });
  const out = trustExport(role, rec, format);
  if (typeof out === 'string') return res.type('text/plain').send(out);
  res.json(out);
}));

// ---------- overview ----------
// ---- trust map: who can reach each role, and what is wrong with it ----
const trustQ = (req) => String(req.query.q || '').slice(0, 500);
const trustSel = (req) => (req.query.sel ? String(req.query.sel).slice(0, 300) : null);
// the counts, the sources and the map; the ways in themselves are paged by /trust/ways
data.get('/trust', requirePerm('view'), wrap(async (req, res) => {
  res.json(await trustMap(req.user, trustQ(req), { limit: 0, sel: trustSel(req) }));
}));
data.get('/trust/ways', requirePerm('view'), wrap(async (req, res) => {
  const int = (v, d) => (Number.isFinite(Number(v)) ? Math.floor(Number(v)) : d);
  res.json(await trustWays(req.user, trustQ(req), { sel: trustSel(req), sort: String(req.query.sort || 'worst'), dir: req.query.dir === 'desc' ? 'desc' : 'asc',
    page: int(req.query.page, 0), size: int(req.query.size, 50) }));
}));
data.get('/trust.csv', requirePerm('view'), wrap(async (req, res) => {
  const m = await trustMap(req.user, trustQ(req), { limit: 1e6, sel: trustSel(req) });
  sendCsv(res, 'trust-map-ways-in', toCsv(m.rows));
}));
data.get('/trust/sources.csv', requirePerm('view'), wrap(async (req, res) => {
  const m = await trustMap(req.user, trustQ(req), { limit: 0 });
  sendCsv(res, 'trust-map-sources', sourcesCsv(m.summary));
}));

// the same trust, grouped: one row per role name, source and findings
data.get('/trust/groups', requirePerm('view'), wrap(async (req, res) => {
  const int = (v, d) => (Number.isFinite(Number(v)) ? Math.floor(Number(v)) : d);
  res.json(await trustGroups(req.user, trustQ(req), { sel: trustSel(req), page: int(req.query.page, 0), size: int(req.query.size, 50) }));
}));
// where a source leads next (role chaining)
data.get('/trust/chain', requirePerm('view'), wrap(async (req, res) => {
  const sel = z.string().min(3).max(300).parse(req.query.sel);
  res.json(await trustChain(req.user, sel));
}));
// third-party access: one row per source from outside your estate, with its name, owner, reach, guards and use
data.get('/trust/third-parties', requirePerm('view'), wrap(async (req, res) => { res.json({ items: await thirdParties(req.user, trustQ(req)) }); }));
data.get('/trust/third-parties.csv', requirePerm('view'), wrap(async (req, res) => { sendCsv(res, 'third-party-access', thirdPartyCsv(await thirdParties(req.user, trustQ(req)))); }));
// names for where trust comes from (an outside account, a provider): seen by everyone, so set by reviewers who see everything
const sourceKey = z.string().min(3).max(300).regex(/^(src:|svc:)/);
data.post('/trust/names', requirePerm('decide'), wrap(async (req, res) => {
  if (req.user.scope_accounts) return res.status(403).json({ error: 'out_of_scope', message: 'Names are shown to everyone; ask a reviewer who sees every account.' });
  const b = z.object({ source: sourceKey, name: z.string().trim().min(1).max(120), owner: z.string().trim().max(120).optional().nullable(),
    purpose: z.string().trim().max(500).optional().nullable(), reviewBy: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional() }).parse(req.body);
  await query(`INSERT INTO trust_sources(source, name, owner, purpose, review_by, updated_by, updated_at) VALUES ($1,$2,$3,$4,$5,$6, now())
    ON CONFLICT (source) DO UPDATE SET name=EXCLUDED.name, owner=EXCLUDED.owner, purpose=EXCLUDED.purpose, review_by=EXCLUDED.review_by, updated_by=EXCLUDED.updated_by, updated_at=now()`,
  [b.source, b.name, b.owner || null, b.purpose || null, b.reviewBy || null, req.user.id]);
  await audit(req, 'trust.name', { type: 'trust_source', id: b.source }, { name: b.name, owner: b.owner || null });
  res.json({ ok: true });
}));
data.delete('/trust/names', requirePerm('decide'), wrap(async (req, res) => {
  if (req.user.scope_accounts) return res.status(403).json({ error: 'out_of_scope', message: 'Names are shown to everyone; ask a reviewer who sees every account.' });
  const source = sourceKey.parse(req.query.source);
  const r = await query('DELETE FROM trust_sources WHERE source=$1', [source]);
  if (!r.rowCount) throw NotFound();
  await audit(req, 'trust.unname', { type: 'trust_source', id: source });
  res.json({ ok: true });
}));

// saved views: a named filter, yours or shared with the workspace
data.get('/views', requirePerm('view'), wrap(async (req, res) => {
  const page = z.enum(['trust']).parse(req.query.page);
  const r = await query(`SELECT v.id, v.name, v.query, v.shared, v.user_id = $2 AS mine, u.name AS owner, v.created_at FROM saved_views v LEFT JOIN users u ON u.id = v.user_id
    WHERE v.page = $1 AND (v.user_id = $2 OR v.shared) ORDER BY v.shared, lower(v.name)`, [page, req.user.id]);
  res.json({ items: r.rows });
}));
data.post('/views', requirePerm('view'), wrap(async (req, res) => {
  const b = z.object({ page: z.enum(['trust']), name: z.string().trim().min(1).max(80), query: z.string().max(1500), shared: z.boolean().default(false) }).parse(req.body);
  const n = (await query('SELECT count(*)::int n FROM saved_views WHERE user_id=$1', [req.user.id])).rows[0].n;
  if (n >= 100) return res.status(400).json({ error: 'too_many', message: 'You have 100 saved views; remove one first.' });
  const r = (await query('INSERT INTO saved_views(user_id, page, name, query, shared) VALUES ($1,$2,$3,$4,$5) RETURNING id', [req.user.id, b.page, b.name, b.query, b.shared])).rows[0];
  if (b.shared) await audit(req, 'view.share', { type: 'saved_view', id: r.id }, { name: b.name, page: b.page });
  res.json({ ok: true, id: r.id });
}));
data.delete('/views/:id', requirePerm('view'), wrap(async (req, res) => {
  const v = (await query('SELECT * FROM saved_views WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  // your own, or a shared one if you may change settings
  if (!v || (v.user_id !== req.user.id && !(v.shared && can(req.user, 'settings')))) throw NotFound();
  await query('DELETE FROM saved_views WHERE id=$1', [v.id]);
  res.json({ ok: true });
}));

// expected trust: a way in a reviewer has looked at and accepts (left out of "needs attention" until it changes)
data.get('/trust/expected', requirePerm('view'), wrap(async (req, res) => { res.json({ items: await expectedRules(req.user) }); }));
data.post('/trust/expected', requirePerm('decide'), wrap(async (req, res) => {
  const b = z.object({
    source: z.string().min(1).max(300).regex(/^(src:|svc:|same:|[0-9a-f-]{36}$)/),
    sourceLabel: z.string().min(1).max(300),
    roles: z.string().min(1).max(200).default('*'),
    accounts: z.array(z.string().regex(/^\d{12}$/)).max(200).default([]),
    findings: z.array(z.string().regex(/^[a-z0-9.-]{1,60}$/)).max(40).default([]),
    note: z.string().trim().min(3).max(1000),
    reviewBy: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  }).parse(req.body);
  // someone who sees some accounts only accepts trust into those
  if (req.user.scope_accounts) {
    const ix = await trustIndex();
    const mine = new Set(ix.accounts.filter((a) => inScope(req.user, a.id)).map((a) => a.account_id));
    if (!b.accounts.length || b.accounts.some((a) => !mine.has(a))) return res.status(403).json({ error: 'out_of_scope', message: 'Name the accounts it covers; you can only accept trust into accounts you look after.' });
  }
  const r = (await query(`INSERT INTO trust_expected(source, source_label, roles, accounts, findings, note, review_by, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
    [b.source, b.sourceLabel, b.roles, b.accounts, b.findings, b.note, b.reviewBy || null, req.user.id])).rows[0];
  await audit(req, 'trust.expect', { type: 'trust_expected', id: r.id }, { source: b.sourceLabel, roles: b.roles, accounts: b.accounts, findings: b.findings, reviewBy: b.reviewBy || null });
  res.json({ ok: true, id: r.id });
}));
data.delete('/trust/expected/:id', requirePerm('decide'), wrap(async (req, res) => {
  const r = (await query('SELECT * FROM trust_expected WHERE id=$1', [uuid.parse(req.params.id)])).rows[0];
  if (!r) throw NotFound();
  if (req.user.scope_accounts) {
    const ix = await trustIndex();
    const mine = new Set(ix.accounts.filter((a) => inScope(req.user, a.id)).map((a) => a.account_id));
    if (!r.accounts.length || r.accounts.some((a) => !mine.has(a))) return res.status(403).json({ error: 'out_of_scope', message: 'This rule covers accounts you do not look after.' });
  }
  await query('DELETE FROM trust_expected WHERE id=$1', [r.id]);
  await audit(req, 'trust.unexpect', { type: 'trust_expected', id: r.id }, { source: r.source_label, roles: r.roles, note: r.note });
  res.json({ ok: true });
}));

// ---- radar v3 ----
const whoOf = (req) => (['roles', 'users'].includes(req.query.who) ? req.query.who : 'all');
// Radar, like Space, is worked out at most every few seconds per viewer scope and kept warm while someone looks
data.get('/radar/estate', requirePerm('view'), wrap(async (req, res) => {
  const asOf = Math.max(0, Math.min(90, Number.parseInt(req.query.asof, 10) || 0));     // days ago, replayed from the daily snapshots
  res.json(await cachedWarm(`radar:${scopeKey(req.user)}:${whoOf(req)}:${asOf}`, () => estate(req.user, whoOf(req), asOf)));
}));
data.get('/radar/account/:id', requirePerm('view'), wrap(async (req, res) => {
  const id = uuid.parse(req.params.id);
  const r = await cachedWarm(`radar:${id}:${scopeKey(req.user)}:${whoOf(req)}`, () => accountRadar(req.user, id, whoOf(req))); if (!r) throw NotFound(); res.json(r);
}));
data.get('/radar/trail', requirePerm('view'), wrap(async (req, res) => {
  const role = req.query.role ? uuid.parse(req.query.role) : null, account = req.query.account ? uuid.parse(req.query.account) : null;
  const r = await trail(req.user, { roleId: role, accountId: account, days: req.query.days }); if (!r) throw NotFound(); res.json(r);
}));
// ---------- event history: the calls kept per role session ----------
const EventsQ = z.object({
  q: z.string().max(500).optional(), account: z.string().uuid().optional().or(z.literal('')), role: z.string().uuid().optional().or(z.literal('')),
  session: z.string().uuid().optional().or(z.literal('')), outcome: z.enum(['all', 'denied', 'allowed']).optional(),
  range: z.enum(['1h', '24h', '7d', '30d']).optional(), from: z.string().datetime({ offset: true }).optional(), to: z.string().datetime({ offset: true }).optional(),
  before: z.string().regex(/^\d{10,14}\|[\w-]{0,80}$/).optional(),
});
const eventsOpts = (req) => { const o = EventsQ.parse(req.query); return { ...o, account: o.account || null, role: o.role || null, session: o.session || null }; };
// a page of calls: the first one small so the page opens fast, then older ones as the list is scrolled
// The first page of a search is remembered for a moment, so opening Events or flipping a filter back is instant.
data.get('/events', requirePerm('view'), wrap(async (req, res) => {
  const opts = { ...eventsOpts(req), limit: Math.max(1, Math.min(200, Number(req.query.limit) || 50)) };
  const find = () => searchEvents(req.user, opts);
  res.json(opts.before || opts.from || opts.to ? await find() : await cached(`events:${scopeKey(req.user)}:${JSON.stringify(opts)}`, find, { staleMs: 2 * 60_000 }));
}));
data.get('/events.csv', requirePerm('view'), wrap(async (req, res) => {
  const r = await searchEvents(req.user, { ...eventsOpts(req), limit: 5000 });
  await audit(req, 'events.export', { type: 'events' }, { q: req.query.q || null, rows: r.items.length });
  res.setHeader('content-type', 'text/csv; charset=utf-8');
  res.setHeader('content-disposition', `attachment; filename="curious-monkey-events-${new Date().toISOString().slice(0, 16).replace(':', '')}.csv"`);
  res.send(eventsCsv(r.items));
}));
// Space is worked out at most every few seconds per viewer scope and kept warm while someone is looking (src/cache.js)
// ?day=N shows the 24 hours of N days ago (up to 29: hourly counts are kept 30 days)
const dayOf = (req) => Math.max(0, Math.min(29, Number.parseInt(req.query.day, 10) || 0));
data.get('/space', requirePerm('view'), wrap(async (req, res) => res.json(await cachedWarm(`space:${scopeKey(req.user)}${whoOf(req) === 'all' ? '' : `:${whoOf(req)}`}:${dayOf(req)}`, () => spaceEstate(req.user, whoOf(req), dayOf(req))))));
data.get('/space/account/:id', requirePerm('view'), wrap(async (req, res) => {
  const id = uuid.parse(req.params.id);
  const r = await cachedWarm(`space:${id}:${scopeKey(req.user)}:${whoOf(req)}:${dayOf(req)}`, () => spaceAccount(req.user, id, whoOf(req), dayOf(req))); if (!r) throw NotFound(); res.json(r);
}));
data.get('/changes', requirePerm('view'), wrap(async (req, res) => {
  const accountId = req.query.account ? uuid.parse(req.query.account) : null;
  if (accountId && !inScope(req.user, accountId)) throw NotFound();
  res.json(await changeFeed(req.user, { accountId, days: req.query.days }));
}));
data.post('/changes/seen', requirePerm('view'), wrap(async (req, res) => { await markSeen(req.user); res.json({ ok: true }); }));
/** The bell: changes this person has not seen. */
data.get('/changes/unread', requirePerm('view'), wrap(async (req, res) => { res.json(await unreadChanges(req.user)); }));
/** One role cut by access level (rings) and service (sectors). */
data.get('/roles/:id/sector', requirePerm('view'), wrap(async (req, res) => {
  const role = await roleFor(req, req.params.id);
  const [lv, svc, used, denied] = await Promise.all([
    query(`SELECT coalesce(access_level,'Unknown') AS level, count(*)::int total, count(*) FILTER (WHERE status='used')::int used,
             count(*) FILTER (WHERE status='unconfirmed')::int unconfirmed FROM role_actions WHERE role_id=$1 GROUP BY 1`, [role.id]),
    query(`SELECT split_part(action, ':', 1) AS service, coalesce(access_level,'Unknown') AS level, count(*)::int total,
             count(*) FILTER (WHERE status='used')::int used, count(*) FILTER (WHERE status='unconfirmed')::int unconfirmed
             FROM role_actions WHERE role_id=$1 GROUP BY 1, 2`, [role.id]),
    query(`SELECT action, access_level AS level, event_count, last_seen FROM role_actions WHERE role_id=$1 AND status='used' ORDER BY event_count DESC LIMIT 50`, [role.id]),
    query(`SELECT action, sum(error_count)::int n FROM activity_daily WHERE role_id=$1 GROUP BY action HAVING sum(error_count) > 0 ORDER BY 2 DESC LIMIT 20`, [role.id]),
  ]);
  const unconfirmed = (await query(`SELECT reason, split_part(action, ':', 1) AS service, count(*)::int n FROM role_actions WHERE role_id=$1 AND status='unconfirmed' GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 20`, [role.id])).rows;
  const history = (await historyFor((await query('SELECT * FROM cloud_accounts WHERE id=$1', [role.account_id])).rows)).get(role.account_id);
  res.json({ role: { id: role.id, name: role.name, account: role.account_name, kind: role.kind, risk: role.risk, granted: role.granted_count, used: role.used_count, unused: role.unused_count, unconfirmed: role.unconfirmed_count },
    levels: lv.rows, services: svc.rows, used: used.rows, denied: denied.rows, unconfirmed, history });
}));

/** The command palette: a few roles, IAM users, access keys, accounts and Google Cloud identities matching the text. */
data.get('/search', requirePerm('view'), wrap(async (req, res) => { res.json(await search(req.user, req.query.q)); }));

/** What the status bar shows on every screen: history read so far, time left, unidentified calls. */
data.get('/status', requirePerm('view'), wrap(async (req, res) => {
  const ap = [];
  const accounts = (await query(`SELECT * FROM cloud_accounts a WHERE ${scopeSql(req.user, 'a.id', ap)}`, ap)).rows;
  const hist = await historyFor(accounts);
  const reading = accounts.filter((a) => !hist.get(a.id).complete);
  const ids = accounts.map((a) => a.id);
  const [eta, unk, findings] = await Promise.all([
    ids.length ? query(`SELECT max((j.progress->>'etaSeconds')::int) AS eta FROM scan_jobs j JOIN scan_runs r ON r.id=j.run_id WHERE j.status='running' AND j.kind='events' AND r.account_id = ANY($1)`, [ids]) : { rows: [{}] },
    ids.length ? query(`SELECT count(DISTINCT u.raw_action)::int n FROM unmapped_events u LEFT JOIN event_action_map m ON m.raw_action=u.raw_action
      WHERE u.account_id = ANY($1) AND (m.status IS NULL OR m.status='suggested' OR (m.status='unresolved' AND m.reopen_at IS NOT NULL AND m.reopen_at < now() AND u.last_seen > m.decided_at))`, [ids]) : { rows: [{ n: 0 }] },
    waitingCount(req.user),
  ]);
  const progress = reading.length ? Math.floor(reading.reduce((s, a) => s + hist.get(a.id).progress, 0) / reading.length) : 100;
  const upTo = reading.map((a) => hist.get(a.id).readUpTo).filter(Boolean).sort((a, b) => a - b)[0] || null;
  // how current the data is: the stalest account that has finished its history (planned accounts have nothing to read)
  const fresh = accounts.filter((a) => a.status === 'connected' && hist.get(a.id).complete).map((a) => ({ a, t: hist.get(a.id).freshAt }));
  const stalest = fresh.sort((x, y) => (x.t ? +x.t : 0) - (y.t ? +y.t : 0))[0];
  res.json({ progress, complete: !reading.length, reading: reading.map((a) => ({ id: a.id, name: a.name, progress: hist.get(a.id).progress })), readUpTo: upTo,
    etaSeconds: eta.rows[0]?.eta ?? null, unidentified: unk.rows[0]?.n ?? 0, findings, accounts: accounts.length,
    freshAt: stalest?.t || null, stalest: stalest ? { id: stalest.a.id, name: stalest.a.name } : null, tailEveryMinutes: config.scanner.tailEveryMinutes, deliveryLagMinutes: config.scanner.deliveryLagMinutes });
}));

data.get('/overview', requirePerm('view'), wrap(async (req, res) => {
  const p = []; const sc = scopeSql(req.user, 'r.account_id', p);
  const [tot, byKind, queue, accounts] = await Promise.all([
    query(`SELECT count(*)::int roles, coalesce(sum(r.granted_count),0)::int granted, coalesce(sum(r.used_count),0)::int used, coalesce(sum(r.unused_count),0)::int unused,
                  coalesce(sum(r.unconfirmed_count),0)::int unconfirmed, count(*) FILTER (WHERE r.risk='High')::int high, count(*) FILTER (WHERE r.risk='Medium')::int medium, count(*) FILTER (WHERE r.risk='Low')::int low
             FROM roles r WHERE r.deleted_at IS NULL AND r.kind <> 'iam-user' AND ${sc}`, p),
    query(`SELECT r.kind, count(*)::int n FROM roles r WHERE r.deleted_at IS NULL AND r.kind <> 'iam-user' AND ${sc} GROUP BY r.kind`, p),
    query(`SELECT r.reviewer_team AS team, count(*)::int roles, count(*) FILTER (WHERE r.requires_both)::int both,
                  coalesce(sum((SELECT count(*) FROM flags f WHERE f.role_id=r.id AND f.status='open' AND NOT EXISTS (SELECT 1 FROM review_decisions d WHERE d.flag_id=f.id))),0)::int AS undecided
             FROM roles r WHERE r.deleted_at IS NULL AND ${sc} GROUP BY 1`, p),
    (() => { const ap = []; return query(`SELECT a.id, a.name, a.status, a.last_scan_at FROM cloud_accounts a WHERE ${scopeSql(req.user, 'a.id', ap)} ORDER BY a.name`, ap); })(),
  ]);
  res.json({ totals: tot.rows[0], byKind: byKind.rows, reviewQueue: queue.rows, accounts: accounts.rows });
}));
export { Refusal, loadRoleContext };
