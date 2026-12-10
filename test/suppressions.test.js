// Suppression rules: findings on expected roles (AWS Control Tower…) decided automatically, and taken back with the rule.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startPg } from './helpers/pg.js';

process.env.AWS_MODE = 'demo';
let pg, db, sup, fin;
let A, B, ct, ctB, app;
const owner = { id: null, scope_accounts: null };

before(async () => {
  pg = await startPg(54391);
  db = await import('../src/db.js');
  await (await import('../src/migrate.js')).migrate(() => {});
  sup = await import('../src/suppressions.js'); fin = await import('../src/findingsApi.js');
  owner.id = (await db.query(`INSERT INTO users(email, name, role, password_hash) VALUES ('o@acme.example','Owner','owner','x') RETURNING id`)).rows[0].id;
  const acct = async (id, name) => (await db.query(`INSERT INTO cloud_accounts(account_id, name, environment, role_arn, regions, status) VALUES ($1,$2,'production','arn:x','{us-east-1}','connected') RETURNING id`, [id, name])).rows[0].id;
  A = await acct('111111111111', 'networking'); B = await acct('222222222222', 'logging');
  const role = async (a, name) => (await db.query(`INSERT INTO roles(account_id, arn, name, kind, trust_policy) VALUES ($1,$2,$3,'custom','{}') RETURNING id`, [a, `arn:aws:iam::x:role/${name}`, name])).rows[0].id;
  ct = await role(A, 'AWSControlTowerExecution'); ctB = await role(B, 'AWSControlTowerExecution'); app = await role(A, 'payments-api');
  const flag = (r, category, key, severity = 'high') => db.query(`INSERT INTO flags(role_id, category, key, title, reason, severity) VALUES ($1,$2,$3,$4,'r',$5)`, [r, category, key, `${category} ${key}`, severity]);
  await flag(ct, 'wildcard', '*'); await flag(ct, 'not-logged', 'sts:GetCallerIdentity'); await flag(ctB, 'wildcard', '*'); await flag(app, 'wildcard', '*');
});
after(async () => { await db.closePool(); await pg.stop(); });

const decisions = async () => (await db.query(`SELECT r.name, a.name AS account, f.category, d.decision, d.suppression_id FROM review_decisions d JOIN flags f ON f.id = d.flag_id
  JOIN roles r ON r.id = f.role_id JOIN cloud_accounts a ON a.id = r.account_id ORDER BY 1, 2, 3`)).rows;
const rule = (over = {}) => ({ name: 'AWS Control Tower roles', patterns: ['AWSControlTower*', 'aws-controltower-*'], note: 'Managed by Control Tower', ...over });

test('patterns: * and ? as wildcards, case ignored, % and _ taken literally', () => {
  assert.equal(sup.likeOf('AWSControlTower*'), 'AWSControlTower%');
  assert.equal(sup.likeOf('a_b%c?'), 'a\\_b\\%c_');
  assert.ok(sup.matches(['awscontroltower*'], 'AWSControlTowerExecution'));
  assert.ok(!sup.matches(['AWSControlTower'], 'AWSControlTowerExecution'));
});

test('a rule decides what it covers (Accept; Keep for a finding about one action), leaves others and people\'s decisions alone', async () => {
  const p = await sup.previewRule(owner, rule());
  assert.equal(p.findings, 3); assert.equal(p.roles, 1);
  const { id, added } = await sup.createRule(owner, rule());
  assert.equal(added, 3);
  const d = await decisions();
  assert.deepEqual(d.map((x) => [x.name, x.account, x.category, x.decision, !!x.suppression_id]), [
    ['AWSControlTowerExecution', 'logging', 'wildcard', 'accept', true],
    ['AWSControlTowerExecution', 'networking', 'not-logged', 'keep', true],
    ['AWSControlTowerExecution', 'networking', 'wildcard', 'accept', true]]);
  // out of the inbox and the rail, listed under Suppressed
  const open = await fin.listFindings(owner, {});
  assert.deepEqual(open.items.map((x) => x.role_name), ['payments-api']);
  assert.equal(open.waiting.suppressed, 3);
  const s = await fin.listFindings(owner, { state: 'suppressed' });
  assert.equal(s.total, 3); assert.equal(s.items[0].suppressed_by, 'AWS Control Tower roles');
  assert.equal((await fin.listFindings(owner, { state: 'decided' })).total, 0);
  assert.equal(await fin.waitingCount(owner), 1);
  await sup.deleteRule(owner, id);
});

test('new findings are picked up by the worker; a person\'s decision replaces the rule\'s and outlives it', async () => {
  const { id } = await sup.createRule(owner, rule());
  await db.query(`INSERT INTO flags(role_id, category, key, title, reason) VALUES ($1,'role-idle','idle','idle','r')`, [ctB]);
  assert.equal((await sup.suppressTick()).added, 1);
  const f = (await fin.listFindings(owner, { state: 'suppressed', q: 'logging' })).items.find((x) => x.category === 'wildcard');
  await fin.decideMany({ ...owner, team: null }, { ids: [f.id], decision: 'investigate' });
  const r = await sup.deleteRule(owner, id);
  assert.equal(r.removed, 3);                                   // the person's decision was no longer the rule's
  const d = await decisions();
  assert.deepEqual(d.map((x) => [x.account, x.category, x.decision, !!x.suppression_id]), [['logging', 'wildcard', 'investigate', false]]);
  await db.query('DELETE FROM review_decisions');
  await db.query(`DELETE FROM flags WHERE category = 'role-idle'`);
});

test('narrowing, turning off and a passed review date take decisions back', async () => {
  const { id } = await sup.createRule(owner, rule());
  let x = await sup.updateRule(owner, id, rule({ categories: ['wildcard'], accounts: [A] }));
  assert.deepEqual([x.added, x.removed], [0, 2]);
  assert.deepEqual((await decisions()).map((y) => [y.account, y.category]), [['networking', 'wildcard']]);
  x = await sup.updateRule(owner, id, rule({ enabled: false }));
  assert.equal((await decisions()).length, 0);
  await sup.updateRule(owner, id, rule());
  assert.equal((await decisions()).length, 3);
  await db.query(`UPDATE finding_suppressions SET review_by = current_date - 1 WHERE id = $1`, [id]);
  await sup.suppressTick();
  assert.equal((await decisions()).length, 0);
  assert.equal((await sup.listRules(owner))[0].live, false);
  await sup.deleteRule(owner, id);
});

test('someone who sees some accounts names them, and only sees rules in them', async () => {
  const scoped = { id: owner.id, scope_accounts: [A] };
  await assert.rejects(sup.createRule(scoped, rule()), /Name the accounts/);
  await assert.rejects(sup.createRule(scoped, rule({ accounts: [B] })), /Name the accounts/);
  const { id, added } = await sup.createRule(scoped, rule({ accounts: [A] }));
  assert.equal(added, 2);
  const wide = await sup.createRule(owner, rule({ name: 'everywhere', patterns: ['payments-*'] }));
  assert.deepEqual((await sup.listRules(scoped)).map((r) => r.name), ['AWS Control Tower roles']);
  await assert.rejects(sup.deleteRule(scoped, wide.id), /No such rule/);
  await sup.deleteRule(owner, id); await sup.deleteRule(owner, wide.id);
});
