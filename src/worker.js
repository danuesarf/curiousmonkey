import { rollupBackfillTick } from './rollups.js';
import { gcpTick, gcpGateway } from './gcp/scan.js';
import { usageTick } from './gcp/usage.js';
import { analyzeUsage } from './gcp/usageAnalysis.js';
import { alertsTick } from './alerts.js';
import { trustTick, pruneCallers } from './trustSync.js';
import { suppressTick } from './suppressions.js';
import { policyTick } from './policySync.js';
import { resourceTick } from './resourceSync.js';
import { networkTick, analyzeAndFile } from './network/sync.js';
import { flowTick } from './network/flows.js';
import { historyFor } from './history.js';
import { principalFromCallerArn } from './aws/credentials.js';
// Background worker: claims scan jobs from Postgres and runs them. Run as many replicas as you like.
import { fileURLToPath } from 'node:url';
import v8 from 'node:v8';
import { config, assertConfig } from './config.js';
import { pool, query, closePool } from './db.js';
import { migrate } from './migrate.js';
import { refreshSettings, watchSettings } from './settings.js';
import { runtime, sample, jobStarted, jobEnded } from './telemetry.js';
import {
  workerId, registerWorker, workerBeat, workerStop, claimJob, heartbeat, jobLog,
  completeJob, failJob, reapExpired, enqueueRun, workerTelemetry, workerRuntime, markLostWorkers, pruneSamples, workerMemoryAlarm,
} from './queue.js';
import { handlers } from './scanner/jobs.js';
const FLOW_FILE_EVERY = 10 * 60_000;   // flow log findings worked out again at most this often

const log = (level, msg, extra = {}) =>
  console.log(JSON.stringify({ t: new Date().toISOString(), level, worker: workerId, msg, ...extra }));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class LeaseLost extends Error {
  constructor() { super('lease lost'); this.name = 'LeaseLost'; this.retryable = true; }
}

/** Run one claimed job with a heartbeat. The handler gets a ctx it must use to report progress. */
export async function runJob(job) {
  const handler = Object.hasOwn(handlers, job.kind) ? handlers[job.kind] : null;
  if (!handler) throw Object.assign(new Error(`no handler for ${job.kind}`), { retryable: false });
  let lost = false;
  let latest = job.progress || {};
  const beat = setInterval(async () => {
    try { if (!(await heartbeat(job.id, latest))) lost = true; } catch { /* next tick */ }
  }, 20_000);
  const ctx = {
    job,
    alive() { if (lost) throw new LeaseLost(); },          // handlers call this between slices
    async progress(p) {                                    // persisted at once, so the UI is live
      latest = { ...latest, ...p };
      if (!(await heartbeat(job.id, latest))) { lost = true; throw new LeaseLost(); }
    },
    log: (msg, detail, level) => jobLog(job.id, msg, detail, level),
  };
  try {
    const result = await handler(ctx);
    ctx.alive();
    await completeJob(job, { ...latest, ...(result || {}), finished: true });
  } finally {
    clearInterval(beat);
  }
}

async function loop(stop, slot) {
  while (!stop.stopped) {
    let job = null;
    try {
      job = await claimJob();
    } catch (e) {
      log('error', 'claim failed', { error: e.message });
      await sleep(2000);
      continue;
    }
    if (!job) { await sleep(config.schedule.pollSeconds * 1000 * (0.5 + Math.random())); continue; }
    log('info', 'job started', { job: job.id, kind: job.kind, region: job.region, attempt: job.attempts, slot });
    jobStarted();
    try {
      await runJob(job);
      log('info', 'job succeeded', { job: job.id, kind: job.kind });
    } catch (e) {
      if (e.name === 'LeaseLost') { log('warn', 'lease lost, abandoning job', { job: job.id }); continue; }
      const r = await failJob(job, e).catch((x) => { log('error', 'failJob failed', { error: x.message }); return {}; });
      log('warn', 'job failed', { job: job.id, kind: job.kind, error: e.message, giveUp: r.giveUp });
    } finally { jobEnded(); }
  }
}

// ---- daily schedule ----
// Any worker may run the scheduler; the advisory lock makes exactly one of them do it per tick.
function localParts(tz, d = new Date()) {
  const f = new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  const p = Object.fromEntries(f.formatToParts(d).map((x) => [x.type, x.value]));
  return { day: `${p.year}-${p.month}-${p.day}`, hm: `${p.hour}:${p.minute}` };
}

export async function scheduleTick(now = new Date()) {
  const client = await pool.connect();
  try {
    const got = (await client.query('SELECT pg_try_advisory_lock(727002) AS ok')).rows[0].ok;
    if (!got) return 0;
    try {
      const { day, hm } = localParts(config.schedule.tz, now);
      if (hm < config.schedule.at) return 0;
      // A run today (any trigger) means the daily one is satisfied; catches up if the cluster was down at 01:00.
      const { rows } = await client.query(
        `SELECT a.id FROM cloud_accounts a
          WHERE a.status='connected'
            AND NOT EXISTS (SELECT 1 FROM scan_runs r WHERE r.account_id=a.id
                             AND (r.created_at AT TIME ZONE $1)::date = $2::date
                             AND r.trigger IN ('schedule'))`,
        [config.schedule.tz, day]);
      let n = 0;
      for (const a of rows) if (await enqueueRun(a.id, { trigger: 'schedule' })) n++;
      if (n) log('info', 'daily scans queued', { accounts: n });
      return n;
    } finally {
      await client.query('SELECT pg_advisory_unlock(727002)');
    }
  } finally {
    client.release();
  }
}

/**
 * Catch-up reads: every TAIL_EVERY_MINUTES (Configuration > history), read the CloudTrail events that arrived since the
 * last read, for each connected account whose history is complete. 0 turns it off. Accounts still reading their history
 * are left to their own scan, and an account with any run in flight is skipped.
 */
let lastTailPrune = 0;
export async function tailTick(now = new Date()) {
  const every = Number(config.scanner.tailEveryMinutes) || 0;
  if (every <= 0) return 0;
  const client = await pool.connect();
  try {
    const got = (await client.query('SELECT pg_try_advisory_lock(727003) AS ok')).rows[0].ok;
    if (!got) return 0;
    try {
      // finished catch-up reads are only worth keeping for a while; their effect is in the data
      if (now - lastTailPrune > 10 * 60e3) {
        lastTailPrune = +now;
        await client.query(`DELETE FROM scan_runs WHERE trigger = 'tail' AND status = 'succeeded' AND created_at < now() - interval '2 days'`);
      }
      const { rows } = await client.query(
        `SELECT a.* FROM cloud_accounts a
          WHERE a.status = 'connected'
            AND NOT EXISTS (SELECT 1 FROM scan_runs r WHERE r.account_id = a.id
                             AND (r.status IN ('queued','running') OR r.created_at > $1::timestamptz - make_interval(mins => $2)))`,
        [now, every]);
      if (!rows.length) return 0;
      const hist = await historyFor(rows);
      let n = 0;
      for (const a of rows) if (hist.get(a.id)?.complete && await enqueueRun(a.id, { trigger: 'tail' })) n++;
      if (n) log('info', 'catch-up reads queued', { accounts: n, everyMinutes: every });
      return n;
    } finally {
      await client.query('SELECT pg_advisory_unlock(727003)');
    }
  } finally {
    client.release();
  }
}

/** Which AWS identity the default credential chain gives this worker. Shown during onboarding ("system credentials"). */
async function reportIdentity() {
  let identity;
  if (config.awsMode === 'demo') identity = { mode: 'demo', arn: 'arn:aws:iam::000000000000:user/demo-worker', principal: 'arn:aws:iam::000000000000:user/demo-worker' };
  else {
    try {
      const { STSClient, GetCallerIdentityCommand } = await import('@aws-sdk/client-sts');
      const id = await new STSClient({ region: process.env.AWS_REGION || 'us-east-1' }).send(new GetCallerIdentityCommand({}));
      identity = { mode: 'aws', arn: id.Arn, account: id.Account, principal: principalFromCallerArn(id.Arn) };
      if (config.scanner.principalArn && config.scanner.principalArn !== identity.principal) {
        log('warn', 'SCANNER_PRINCIPAL_ARN does not match the worker identity', { configured: config.scanner.principalArn, actual: identity.principal });
      }
    } catch (e) {
      identity = { mode: 'aws', error: /Could not load credentials/i.test(e.message) ? 'No credentials found (no keys in the environment and no instance, task or pod role).' : e.message };
    }
  }
  identity.at = new Date().toISOString();
  await query('UPDATE workers SET aws_identity=$2 WHERE id=$1', [workerId, JSON.stringify(identity)]);
  log(identity.error ? 'warn' : 'info', 'worker aws identity', identity);
}

let lastAlarm = 0;
const heapLimit = () => v8.getHeapStatistics().heap_size_limit;
export async function startWorker({ concurrency = Number(process.env.WORKER_CONCURRENCY || 2), scheduler = true } = {}) {
  const stop = { stopped: false };
  await registerWorker();
  reportIdentity().catch(() => {});
  await workerRuntime(runtime(concurrency)).catch(() => {});
  const beat = () => workerTelemetry(sample()).catch(() => workerBeat().catch(() => {}));
  const timers = [
    setInterval(beat, 15_000),
    setInterval(() => markLostWorkers().then((r) => r.length && log('warn', 'workers lost', { workers: r })).catch(() => {}), 60_000),
    setInterval(() => pruneSamples().catch(() => {}), 600_000),
    setInterval(() => {                                  // heap watchdog: V8 out-of-memory cannot be caught, so report early
      const used = process.memoryUsage().heapUsed, limit = heapLimit();
      const r = used / limit;
      if (r > 0.7 && r > lastAlarm + 0.05) { lastAlarm = r; workerMemoryAlarm({ heapUsed: used, heapLimit: limit, alarmAt: new Date().toISOString() }).catch(() => {}); }
      if (r < 0.5) lastAlarm = 0;
    }, 2000),
    setInterval(() => reapExpired().then((n) => n && log('warn', 'reaped expired jobs', { n })).catch(() => {}), 30_000),
  ];
  if (scheduler) timers.push(setInterval(() => scheduleTick().catch((e) => log('error', 'schedule failed', { error: e.message })), 60_000));
  if (scheduler) timers.push(setInterval(() => tailTick().catch((e) => log('error', 'catch-up scheduling failed', { error: e.message })), 30_000));
  // count calls stored before the hourly rollups existed; a no-op once every account is covered
  let rolling = false;
  timers.push(setInterval(() => { if (rolling) return; rolling = true; rollupBackfillTick({ log }).catch((e) => log('error', 'rollup backfill failed', { error: e.message })).finally(() => { rolling = false; }); }, 30_000));
  // Google Cloud: one due connection at a time per worker (leased, so replicas share the work)
  let gcpBusy = false;
  const gcpRun = () => { if (gcpBusy || stop.stopped) return; gcpBusy = true;
    gcpTick(workerId).then((r) => r && log(r.ok ? 'info' : 'error', r.ok ? 'gcp scan done' : 'gcp scan failed', r)).catch((e) => log('error', 'gcp scan failed', { error: e.message })).finally(() => { gcpBusy = false; }); };
  timers.push(setInterval(gcpRun, 30_000), setTimeout(gcpRun, 5_000));
  // Google Cloud role usage: audit logs, one project's cursor at a time per worker, until nothing is due
  let usageBusy = false;
  const usageRun = async () => { if (usageBusy || stop.stopped) return; usageBusy = true;
    try {
      for (let r; !stop.stopped && (r = await usageTick(workerId, { gwFor: gcpGateway, analyze: analyzeUsage, log: (m) => log('warn', m) }));) {
        if (r.windows || r.error) log(r.error ? 'warn' : 'info', 'gcp usage read', r);
        if (r.error) break;
      }
    } catch (e) { log('error', 'gcp usage read failed', { error: e.message }); } finally { usageBusy = false; } };
  timers.push(setInterval(usageRun, 15_000), setTimeout(usageRun, 8_000));
  // alerts: any worker may run them; an advisory lock lets one at a time
  let alerting = false;
  const alertRun = () => { if (alerting || stop.stopped) return; alerting = true;
    alertsTick(new Date(), { log }).then((r) => r && (r.sent || r.failed) && log(r.failed ? 'warn' : 'info', 'alerts sent', r)).catch((e) => log('error', 'alerts failed', { error: e.message })).finally(() => { alerting = false; }); };
  timers.push(setInterval(alertRun, config.alerts.everyMs), setTimeout(alertRun, 10_000));
  // trust findings and the change feed, from the Trust map's rules (only when the ways in were worked out again)
  let trusting = false;
  const trustRun = () => { if (trusting || stop.stopped) return; trusting = true;
    trustTick({ log }).catch((e) => log('error', 'trust findings failed', { error: e.message })).finally(() => { trusting = false; }); };
  timers.push(setInterval(trustRun, 60_000), setTimeout(trustRun, 15_000));
  // suppression rules: findings that appeared since are decided by their rule; expired rules let theirs go
  let suppressing = false;
  const suppressRun = () => { if (suppressing || stop.stopped) return; suppressing = true;
    suppressTick({ log }).catch((e) => log('error', 'suppression rules failed', { error: e.message })).finally(() => { suppressing = false; }); };
  timers.push(setInterval(suppressRun, 60_000), setTimeout(suppressRun, 20_000));
  // Manage policy: custom controls filed as findings; after a built-in control changes, every account analysed again
  let policing = false;
  const policyRun = () => { if (policing || stop.stopped) return; policing = true;
    policyTick({ log }).catch((e) => log('error', 'policy sync failed', { error: e.message })).finally(() => { policing = false; }); };
  timers.push(setInterval(policyRun, 60_000), setTimeout(policyRun, 20_000));
  // resource access: worked out again when an account is onboarded or removed, or a res.* control changes
  let resourcing = false;
  const resourceRun = () => { if (resourcing || stop.stopped) return; resourcing = true;
    resourceTick({ log }).catch((e) => log('error', 'resource access failed', { error: e.message })).finally(() => { resourcing = false; }); };
  timers.push(setInterval(resourceRun, 60_000), setTimeout(resourceRun, 25_000));
  // the Networking extension (when on): each account's and project's networking, read once a day or on request
  let networking = false;
  const networkRun = () => { if (networking || stop.stopped) return; networking = true;
    networkTick({ log }).catch((e) => log('error', 'networking read failed', { error: e.message })).finally(() => { networking = false; }); };
  timers.push(setInterval(networkRun, 30_000), setTimeout(networkRun, 12_000));
  // its VPC flow logs: new files in S3, a budget at a time, then the findings that depend on them. Only the worker
  // reads them (one worker at a time); each step is noted with this worker's id for Operations → Workers.
  // The findings that depend on them change over days: they are worked out again at most every 10 minutes after
  // something was read, not after every step.
  let flowing = false, flowFiled = 0, flowDue = false;
  const flowRun = () => { if (flowing || stop.stopped) return; flowing = true;
    flowTick({ log, worker: workerId }).then((r) => {
      if (r?.files) flowDue = true;
      if (!flowDue || Date.now() - flowFiled < FLOW_FILE_EVERY) return null;
      flowDue = false; flowFiled = Date.now();
      return analyzeAndFile();
    }).catch((e) => log('error', 'flow logs failed', { error: e.message })).finally(() => { flowing = false; }); };
  timers.push(setInterval(flowRun, 60_000), setTimeout(flowRun, 40_000));
  timers.push(setInterval(() => pruneCallers(config.scanner.callerKeepDays, { log }).catch((e) => log('error', 'caller pruning failed', { error: e.message })), 6 * 3600_000));
  const loops = Array.from({ length: concurrency }, (_, i) => loop(stop, i));
  log('info', 'worker started', { concurrency, scheduler });
  return {
    async stop() {
      stop.stopped = true;
      timers.forEach(clearInterval);
      await Promise.allSettled(loops);   // in-flight jobs finish their slice; leftover work resumes elsewhere
      await workerStop().catch(() => {});
    },
  };
}

// The worker never serves the portal and never migrates. The API (or the migrate job) owns the schema;
// the worker just waits until it exists. Its only listener is a tiny health/metrics port for probes.
async function waitForSchema() {
  for (let i = 0; ; i++) {
    try {
      const { rows } = await query(`SELECT to_regclass('public.scan_jobs') AS t`);
      if (rows[0].t) return;
    } catch { /* database not up yet */ }
    if (i % 5 === 0) log('info', 'waiting for database schema');
    await sleep(3000);
  }
}

async function startHealthServer(port) {
  const http = await import('node:http');
  const { metricsText } = await import('./queue.js');
  const srv = http.createServer(async (req, res) => {
    try {
      if (req.url === '/healthz') {
        await query('SELECT 1');                       // liveness: process is up and can reach Postgres
        res.writeHead(200).end('ok');
      } else if (req.url === '/metrics') {
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' }).end(await metricsText());
      } else res.writeHead(404).end();
    } catch (e) { res.writeHead(503).end(e.message); }
  });
  srv.listen(port, '0.0.0.0');
  return srv;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  assertConfig();
  if (process.env.WORKER_RUN_MIGRATIONS === 'true') await migrate((m) => log('info', m));
  await waitForSchema();
  await refreshSettings(); watchSettings();             // slice size and lookback changed in the portal reach the worker
  const health = await startHealthServer(Number(process.env.WORKER_HEALTH_PORT || 8081));
  const w = await startWorker();
  const shutdown = async (sig) => {
    log('info', `${sig} received, draining`);
    // If a job outlives the grace period, Kubernetes kills us; the lease expires and another worker resumes.
    health.close();
    await w.stop();
    await closePool();
    process.exit(0);
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}
