// Review · Findings: every open finding across roles and IAM users, decided one at a time or many at once,
// without leaving the list. The finding card is shared with the role page's Findings tab.
import { h, get, post, api, num, ago, toast, KIND, TEAM, loadEnvironments, tile, pager, searchBox, accountPicker, syncUrl, urlSet, modal, debounced } from '../lib.js';
import { session } from '../main.js';

export const CAT = { 'data-event': 'Data events', 'authorization-only': 'Not logged', 'not-logged': 'Not logged', 'before-window': 'Before window', 'service-unknown': 'Service used', 'unmapped-event': 'Unmapped events', wildcard: 'Wildcard', 'external-principal': 'Unexpected principal', 'trust-wildcard': 'Trust policy', trust: 'Trust policy', custom: 'Custom control', rule: 'Policy rule', 'role-idle': 'Idle role' };
export const ACTION_CATS = new Set(['data-event', 'authorization-only', 'not-logged', 'before-window', 'service-unknown', 'unmapped-event']);
/** The decisions a finding takes, in the order the buttons and the 1–3 keys use. */
export const OPTIONS = { action: [['keep_scoped', 'Keep, scoped'], ['keep', 'Keep as is'], ['remove', 'Remove']], other: [['accept', 'Accept'], ['investigate', 'Investigate']] };
const optionsFor = (category) => (ACTION_CATS.has(category) ? OPTIONS.action : OPTIONS.other);
const DECIDED = { keep_scoped: 'keep, scoped', keep: 'keep', remove: 'remove', accept: 'accept', investigate: 'investigate' };
const canDecide = () => session.user.permissions.includes('decide');

/**
 * One finding with its evidence and decision buttons. A decision updates the card in place (no page reload) and then
 * calls `onDecided(f)`. `f.actions` may be cut short by the list API; `f.action_count` then says how many there are.
 */
export function findingCard(f, { onDecided, onIdentify, head, onSuppress } = {}) {
  let el;
  const draw = () => {
    const opts = optionsFor(f.category), isAct = ACTION_CATS.has(f.category);
    const res = h('input', { placeholder: 'Narrow to resources (comma separated ARNs)', value: (f.decided_resources || []).join(', '), 'aria-label': 'Resources to keep' });
    const note = h('input', { placeholder: 'Note for the record', value: f.note || '', 'aria-label': 'Note' });
    const choose = async (decision, btn) => {
      btn.disabled = true;
      try {
        const resources = decision === 'keep_scoped' && res.value ? res.value.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
        await post(`/flags/${f.id}/decision`, { decision, note: note.value || undefined, resources });
        Object.assign(f, { decision, note: note.value || null, decided_resources: resources || null, decided_by: session.user.name, decided_at: new Date().toISOString() });
        toast('Decision saved'); redraw(); onDecided?.(f);
      } catch (e) { toast(e.message, true); btn.disabled = false; }
    };
    const clearIt = async () => {
      try { await api('DELETE', `/flags/${f.id}/decision`); Object.assign(f, { decision: null, decided_by: null, decided_at: null }); toast('Decision cleared'); redraw(); onDecided?.(f); }
      catch (e) { toast(e.message, true); }
    };
    const actionCount = f.action_count ?? f.actions.length, resourceCount = f.resource_count ?? f.resources.length;
    return h('article', { class: `finding ${f.severity}` },
      head,
      h('div', { class: 'row' }, h('span', { class: 'badge b-neutral' }, CAT[f.category] || f.category), h('span', { class: `badge b-${f.severity}` }, f.severity), h('h3', null, f.title),
        f.decision && !f.suppression_id && h('span', { class: 'badge b-green' }, `${DECIDED[f.decision] || f.decision} by ${f.decided_by || 'someone'}`),
        f.suppression_id && h('span', { class: 'badge b-neutral', title: f.note || '' }, `Suppressed by rule: ${f.suppressed_by || 'a rule'}`)),
      h('p', null, f.reason), f.evidence && h('p', { class: 'small muted' }, f.evidence),
      f.actions.length > 0 && h('div', { class: 'acts' }, f.actions.slice(0, 40).map((a) => h('code', null, a)), actionCount > 40 && h('span', { class: 'small muted' }, `+${actionCount - 40} more`)),
      f.resources.length > 0 && h('p', { class: 'small mono muted' }, `Granted on: ${f.resources.slice(0, 4).join(', ')}${resourceCount > 4 ? '…' : ''}`),
      f.suggestion && h('p', { class: 'small' }, h('b', null, 'Suggestion: '), f.suggestion),
      f.control && h('p', { class: 'tiny muted' }, 'Control: ', h('a', { href: `#/policy?q=${encodeURIComponent(f.control)}`, class: 'mono' }, f.control)),
      f.category === 'unmapped-event' && onIdentify && h('div', { class: 'row' }, h('button', { class: 'btn sm amber', onClick: () => onIdentify(null) }, 'Identify these event names')),
      (f.category === 'trust' || f.category === 'trust-wildcard') && (f.role_id || f.gcp_subject) && h('div', { class: 'row' }, h('a', { class: 'btn sm', href: `#/trust?q=${encodeURIComponent(`roleid:${f.role_id || f.gcp_subject}`)}&tab=ways` }, 'Show on the Trust map')),
      canDecide() && h('div', { class: 'stack' }, isAct && res, note,
        h('div', { class: 'row' }, opts.map(([v, l], i) => { const b = h('button', { class: `btn sm${f.decision === v ? ' primary' : ''}`, title: `Key ${i + 1}` }, l); b.addEventListener('click', () => choose(v, b)); return b; }),
          f.decision && !f.suppression_id && h('button', { class: 'btn sm', onClick: clearIt }, 'Clear decision'),
          onSuppress && !f.suppression_id && h('button', { class: 'btn sm ghost', title: 'Decide this kind of finding on roles named like this automatically, now and when new ones appear', onClick: () => onSuppress(f) }, 'Suppress roles like this…')),
        f.suppression_id && h('p', { class: 'tiny muted', style: 'margin:0' }, 'Decided automatically by a suppression rule. A decision you make here replaces it; to stop it, change or delete the rule (Suppression rules, at the top of Findings).')));
  };
  const redraw = () => { const next = draw(); el.replaceWith(next); el = next; };
  el = draw();
  return el;
}

// ---------- the inbox ----------
const DEFAULT = { q: '', control: '', severity: new Set(), category: '', accounts: new Set(), who: 'all', state: 'open', mine: false, sort: 'severity', page: 1 };
const SIZE = 50;
const STATES = [['open', 'Needs a decision'], ['decided', 'Decided'], ['suppressed', 'Suppressed by a rule'], ['all', 'All open findings']];
const SORTS = [['severity', 'Most severe first'], ['role', 'By role'], ['newest', 'Newest first']];

export async function findingsPage(ctx) {
  if (ctx.params.get('state') === 'drafts') return draftsPage(ctx);
  ctx.setCrumbs('Review', 'Findings');
  const P = ctx.params;
  const f = { ...DEFAULT, q: P.get('q') || '', control: /^[a-z0-9.-]{3,80}$/.test(P.get('control') || '') ? P.get('control') : '', severity: urlSet(P, 'severity'), category: P.get('category') || '', accounts: urlSet(P, 'accounts'),
    who: ['roles', 'users'].includes(P.get('who')) ? P.get('who') : 'all', state: STATES.some(([k]) => k === P.get('state')) ? P.get('state') : 'open',
    mine: P.get('mine') === '1', sort: SORTS.some(([k]) => k === P.get('sort')) ? P.get('sort') : 'severity', page: Math.max(1, Number(P.get('page')) || 1) };
  const [accts] = await Promise.all([get('/accounts'), loadEnvironments().catch(() => [])]);
  const accounts = accts.items.filter((a) => a.status !== 'planned');
  for (const id of [...f.accounts]) if (!accounts.some((a) => a.id === id)) f.accounts.delete(id);

  let data = { items: [], total: 0, severity: {}, categories: [], waiting: { open: 0, high: 0 } };
  let active = 0;                      // index of the finding shown on the right
  const selected = new Set();          // finding ids ticked for a bulk decision
  const byId = (id) => data.items.find((x) => x.id === id);

  // ----- layout -----
  const waiting = h('span', { class: 'mono small muted' });
  const tiles = h('div', { class: 'tiles' });
  const count = h('span', { class: 'count' });
  const listEl = h('div');
  const detail = h('div', { class: 'inbox-detail', 'aria-live': 'polite' });
  const bulk = h('div', { class: 'bulk-bar', hidden: true, role: 'region', 'aria-label': 'Decide the selected findings' });
  const bulkNote = h('input', { placeholder: 'Note for the record (all selected)', 'aria-label': 'Note for the selected findings' });

  const search = searchBox({ value: f.q, placeholder: 'Find a role or finding', label: 'Search role, account or finding', onSearch: (v) => { f.q = v.trim(); f.page = 1; load(); } });
  ctx.onLeave(search.cancel);
  // findings of one control (from Manage policy): shown as a chip that can be taken off
  const ctlChip = f.control ? h('button', { class: 'chip', type: 'button', 'aria-pressed': 'true', title: 'Show findings of every control',
    onClick: () => { f.control = ''; f.page = 1; ctlChip.remove(); load(); } }, `Control: ${f.control} ×`) : null;
  const catSel = h('select', { 'aria-label': 'Finding type' });
  catSel.addEventListener('change', () => { f.category = catSel.value; f.page = 1; load(); });
  const select = (label, options, key) => {
    const s = h('select', { 'aria-label': label }, options.map(([v, l]) => h('option', { value: v, selected: f[key] === v }, l)));
    s.addEventListener('change', () => { f[key] = s.value; f.page = 1; load(); });
    return s;
  };
  const picker = accountPicker({ accounts, selected: f.accounts, onChange: () => { f.page = 1; load(); } });
  ctx.onLeave(picker.destroy);
  const mineBox = session.user.team && (() => {
    const cb = h('input', { type: 'checkbox', checked: f.mine });
    cb.addEventListener('change', () => { f.mine = cb.checked; f.page = 1; load(); });
    return h('label', { class: 'row small', style: 'gap:6px', title: `Roles ${TEAM[session.user.team] || session.user.team} reviews, and roles both teams review` }, cb, 'My team’s');
  })();

  const toUrl = () => syncUrl({ q: f.q, control: f.control, severity: f.severity, category: f.category, accounts: f.accounts, who: f.who === 'all' ? '' : f.who,
    state: f.state === 'open' ? '' : f.state, mine: f.mine, sort: f.sort === 'severity' ? '' : f.sort, page: f.page > 1 ? f.page : '' });
  const qs = () => {
    const p = new URLSearchParams({ page: f.page, limit: SIZE, sort: f.sort, state: f.state });
    if (f.q) p.set('q', f.q); if (f.control) p.set('control', f.control); if (f.severity.size) p.set('severity', [...f.severity].join(',')); if (f.category) p.set('category', f.category);
    if (f.accounts.size) p.set('accounts', [...f.accounts].join(',')); if (f.who !== 'all') p.set('who', f.who); if (f.mine) p.set('mine', '1');
    return p.toString();
  };

  let seq = 0;
  /** Fetches the list. `keep` holds the place: the row at the same position becomes active (the next one, when the decided one left the list). */
  async function load({ keep = false } = {}) {
    toUrl();
    const mine = ++seq;
    const r = await get(`/findings?${qs()}`);
    if (mine !== seq) return;                       // a newer load started while this one was on the wire
    data = r;
    if (!keep) { active = 0; selected.clear(); }
    for (const id of [...selected]) if (!byId(id)) selected.delete(id);
    active = Math.min(active, Math.max(0, data.items.length - 1));
    draw();
  }

  function drawTiles() {
    const s = data.severity, sevTile = (k, label) => tile(label, num(s[k] || 0), f.severity.has(k) ? 'filtered · click to clear' : 'click to filter',
      { pressed: f.severity.has(k), bad: k === 'high' && s.high > 0, onClick: () => { f.severity.has(k) ? f.severity.delete(k) : f.severity.add(k); f.page = 1; load(); } });
    tiles.replaceChildren(sevTile('high', 'High'), sevTile('medium', 'Medium'), sevTile('low', 'Low'));
    waiting.textContent = `${num(data.waiting.open)} waiting · ${num(data.waiting.high)} high${data.waiting.suppressed ? ` · ${num(data.waiting.suppressed)} suppressed` : ''}`;
    const cats = data.categories;
    catSel.replaceChildren(h('option', { value: '' }, 'Every type'), ...cats.map((c) => h('option', { value: c.category, selected: f.category === c.category }, `${CAT[c.category] || c.category} (${num(c.n)})`)),
      f.category && !cats.some((c) => c.category === f.category) ? h('option', { value: f.category, selected: true }, `${CAT[f.category] || f.category} (0)`) : null);
    count.textContent = `${num(data.total)} finding${data.total === 1 ? '' : 's'}`;
  }

  const emptyText = () => {
    if (!accounts.length) return 'No accounts yet. Connect one to start.';
    const filtered = f.q || f.severity.size || f.category || f.accounts.size || f.who !== 'all' || f.mine;
    if (f.state === 'open' && !filtered) return 'Nothing waiting for a decision. Every open finding has one.';
    if (f.state === 'suppressed' && !filtered) return 'No finding is suppressed. Add a rule under Suppression rules, for roles that are meant to look the way they do (AWS Control Tower, StackSets).';
    return 'No findings match these filters.';
  };

  function drawList() {
    if (!data.items.length) { listEl.replaceChildren(h('div', { class: 'empty' }, emptyText())); return; }
    const all = h('input', { type: 'checkbox', 'aria-label': 'Select every finding on this page', checked: data.items.every((x) => selected.has(x.id)) });
    all.addEventListener('change', () => { for (const x of data.items) all.checked ? selected.add(x.id) : selected.delete(x.id); drawList(); drawBulk(); });
    const rows = [];
    let lastRole = null;
    data.items.forEach((x, i) => {
      if (f.sort === 'role' && (x.role_id || x.gcp_subject) !== lastRole) {
        lastRole = x.role_id || x.gcp_subject;
        rows.push(h('tr', { class: 'group' }, h('td', { colspan: 5 }, h('a', { href: x.role_id ? `#/identities/${x.role_id}` : x.gcp_principal_id ? `#/identities/gcp/${x.gcp_principal_id}` : '#/trust?q=cloud:gcp', class: 'name' }, x.role_name),
          h('span', { class: 'tiny muted' }, ` · ${x.account_name} · ${KIND[x.role_kind] || x.role_kind}`))));
      }
      const cb = h('input', { type: 'checkbox', checked: selected.has(x.id), 'aria-label': `Select ${x.title} on ${x.role_name}` });
      cb.addEventListener('click', (e) => e.stopPropagation());
      cb.addEventListener('change', () => { cb.checked ? selected.add(x.id) : selected.delete(x.id); drawBulk(); all.checked = data.items.every((y) => selected.has(y.id)); });
      rows.push(h('tr', { class: `link${i === active ? ' active' : ''}${selected.has(x.id) ? ' picked' : ''}`, 'aria-selected': String(i === active), 'data-i': i, onClick: () => setActive(i) },
        h('td', { class: 'cb' }, cb),
        h('td', null, h('span', { class: `badge b-${x.severity}` }, x.severity)),
        h('td', { class: 'small nowrap' }, CAT[x.category] || x.category),
        h('td', null, h('div', { class: 'f-title' }, x.title),
          f.sort !== 'role' && h('div', { class: 'tiny muted' }, h('span', { class: 'name' }, x.role_name), ` · ${x.account_name}${x.role_kind === 'iam-user' ? ' · IAM user' : ''}`)),
        h('td', { class: 'small nowrap' }, x.decision ? h('span', { class: 'badge b-green', title: `${x.decided_by || 'someone'} · ${ago(x.decided_at)}` }, DECIDED[x.decision]) : h('span', { class: 'muted' }, f.state === 'open' ? ago(x.created_at) : 'waiting'))));
    });
    listEl.replaceChildren(h('div', { class: 'scroll' }, h('table', { class: 'inbox-table' },
      h('thead', null, h('tr', null, h('th', { class: 'cb' }, all), h('th', null, 'Severity'), h('th', null, 'Type'), h('th', null, f.sort === 'role' ? 'Finding' : 'Finding · role'), h('th', null, f.state === 'open' ? 'Found' : 'Decision'))),
      h('tbody', null, rows))),
    data.total > SIZE && pager({ page: f.page, total: data.total, size: SIZE, onPage: (n) => { f.page = n; load(); } }));
  }

  function drawDetail() {
    const x = data.items[active];
    if (!x) { detail.replaceChildren(h('div', { class: 'empty card' }, data.items.length ? 'Pick a finding.' : 'Nothing to show.')); return; }
    // Google Cloud: the service account (when there is one) or the project's identities; no review team of its own
    const gcp = x.cloud === 'gcp';
    const href = !gcp ? `#/identities/${x.role_id}` : x.gcp_principal_id ? `#/identities/gcp/${x.gcp_principal_id}` : `#/identities?type=gcp&project=${encodeURIComponent(x.account_name)}`;
    const head = h('div', { class: 'stack', style: 'gap:2px' }, h('div', { class: 'eyebrow' }, gcp ? `GOOGLE CLOUD · PROJECT ${x.account_name}` : `${KIND[x.role_kind] || x.role_kind} · ${x.account_name} · ${x.aws_account_id}`),
      h('div', { class: 'row' }, h('a', { class: 'name', href }, x.role_name), x.role_risk && h('span', { class: `badge b-${String(x.role_risk).toLowerCase()}` }, `${x.role_risk} risk`),
        !gcp && h('span', { class: 'badge b-neutral' }, x.requires_both ? 'Both teams' : TEAM[x.reviewer_team] || x.reviewer_team || 'No reviewer')));
    detail.replaceChildren(findingCard(x, {
      head,
      onDecided: () => { ctx.refreshStatus(); load({ keep: true }); },
      onIdentify: x.category === 'unmapped-event' ? () => { location.hash = `${href}?identify=`; } : null,
      onSuppress: canDecide() ? (y) => ruleDialog({ accounts, from: y, onSaved: afterRules }) : null,
    }), h('p', { class: 'tiny muted' }, h('a', { href }, gcp ? (x.gcp_principal_id ? 'Open the service account' : 'The project\'s identities') : x.role_kind === 'iam-user' ? 'Open the user' : 'Open the role'), gcp ? ' for its permissions and who can become it.' : ' for activity, permissions and policies.'));
  }

  /** The decisions every selected finding takes, so one click fits them all. */
  const commonOptions = (items) => {
    if (!items.length) return [];
    const kinds = new Set(items.map((x) => ACTION_CATS.has(x.category)));
    return kinds.size === 1 ? optionsFor(items[0].category) : [];
  };
  function drawBulk() {
    const items = data.items.filter((x) => selected.has(x.id));
    bulk.hidden = !items.length || !canDecide();
    if (bulk.hidden) return;
    const opts = commonOptions(items), decidedCount = items.filter((x) => x.decision).length;
    bulk.replaceChildren(h('b', { class: 'mono small' }, `${items.length} selected`),
      opts.length ? opts.map(([v, l], i) => h('button', { class: 'btn sm', title: `Key ${i + 1}`, onClick: () => decide(items, v) }, l))
        : h('span', { class: 'small muted' }, 'These findings take different decisions (keep/remove vs accept/investigate). Select one kind.'),
      bulkNote,
      decidedCount > 0 && h('button', { class: 'btn sm', onClick: () => undecide(items.filter((x) => x.decision)) }, `Clear ${decidedCount} decision${decidedCount === 1 ? '' : 's'}`),
      h('button', { class: 'btn sm', onClick: () => { selected.clear(); draw(); } }, 'Unselect'));
  }

  async function decide(items, decision) {
    if (!canDecide()) return;
    if (!items.length) return;
    if (!commonOptions(items).some(([v]) => v === decision)) return toast('Those findings do not take that decision.', true);
    try {
      const r = await post('/findings/decisions', { ids: items.map((x) => x.id), decision, note: bulkNote.value.trim() || undefined });
      toast(`${r.decided} decision${r.decided === 1 ? '' : 's'} saved`);
      for (const x of items) selected.delete(x.id);
      bulkNote.value = '';
      ctx.refreshStatus(); await load({ keep: true });
    } catch (e) { toast(e.message, true); if (e.status === 404 || e.status === 409) load(); }
  }
  async function undecide(items) {
    try { const r = await post('/findings/decisions/clear', { ids: items.map((x) => x.id) }); toast(`${r.cleared} decision${r.cleared === 1 ? '' : 's'} cleared`); ctx.refreshStatus(); await load({ keep: true }); }
    catch (e) { toast(e.message, true); }
  }

  const afterRules = () => { ctx.refreshStatus(); load({ keep: true }); };
  const rulesBtn = h('button', { class: 'btn sm', type: 'button', onClick: () => rulesPanel({ accounts, onChanged: afterRules }) }, 'Suppression rules');

  function setActive(i, scroll = false) {
    if (!data.items.length) return;
    active = Math.max(0, Math.min(i, data.items.length - 1));
    listEl.querySelectorAll('tr.link').forEach((tr) => { const on = Number(tr.dataset.i) === active; tr.classList.toggle('active', on); tr.setAttribute('aria-selected', String(on)); if (on && scroll) tr.scrollIntoView({ block: 'nearest' }); });
    drawDetail();
  }
  function draw() { drawTiles(); drawList(); drawDetail(); drawBulk(); }

  // ----- keyboard: j/k move, x selects, 1–3 decide, Esc unselects, / searches -----
  const onKey = (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (document.querySelector('.modal-bg, .side-panel-bg, .win')) return;
    const t = e.target;
    if (t instanceof HTMLElement && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))) {
      if (e.key === 'Escape') t.blur();
      return;
    }
    const x = data.items[active];
    if (e.key === 'j' || e.key === 'ArrowDown') { e.preventDefault(); setActive(active + 1, true); }
    else if (e.key === 'k' || e.key === 'ArrowUp') { e.preventDefault(); setActive(active - 1, true); }
    else if (e.key === 'x' && x) { selected.has(x.id) ? selected.delete(x.id) : selected.add(x.id); drawList(); drawBulk(); }
    else if (e.key === 'Escape' && selected.size) { selected.clear(); drawList(); drawBulk(); }
    else if (e.key === '/') { e.preventDefault(); search.focus(); }
    else if (['1', '2', '3'].includes(e.key) && x && canDecide()) {
      const items = selected.size ? data.items.filter((y) => selected.has(y.id)) : [x];
      const opt = commonOptions(items)[Number(e.key) - 1];
      if (opt) decide(items, opt[0]);
      else toast(commonOptions(items).length ? `Key ${e.key} has no decision for ${items.length > 1 ? 'these findings' : 'this finding'}.` : 'The selected findings take different decisions. Select one kind.', true);
    }
  };
  document.addEventListener('keydown', onKey);
  ctx.onLeave(() => document.removeEventListener('keydown', onKey));

  await load({ keep: true });
  return h('div', { class: 'stack-lg' },
    h('header', { class: 'head' }, h('div', null, h('div', { class: 'eyebrow' }, 'REVIEW · FINDINGS'), h('h1', null, 'Findings'),
      h('p', { class: 'small muted' }, 'Every open finding on the roles and IAM users you can see. Decide here without opening each role.')),
      h('div', { class: 'stack', style: 'align-items:flex-end;gap:8px' }, waiting, h('div', { class: 'row', style: 'gap:8px' }, rulesBtn, viewSwitch('findings')))),
    tiles,
    h('section', { class: 'card' },
      h('div', { class: 'filters' }, search, ctlChip, catSel, picker.el, mineBox, select('Identities', [['all', 'Roles and IAM users'], ['roles', 'Roles'], ['users', 'IAM users']], 'who'),
        select('Decision', STATES, 'state'), select('Order', SORTS, 'sort'), count),
      picker.chips, bulk,
      h('div', { class: 'inbox' }, listEl, detail)),
    h('p', { class: 'tiny muted' }, h('kbd', null, 'j'), ' ', h('kbd', null, 'k'), ' move · ', h('kbd', null, 'x'), ' select · ', h('kbd', null, '1'), '–', h('kbd', null, '3'), ' decide the selected (or the open) finding · ',
      h('kbd', null, 'Esc'), ' unselect · ', h('kbd', null, '/'), ' search'));
}

// ---------- suppression rules ----------
// Roles that are meant to look the way they do (AWS Control Tower's execution role holds AdministratorAccess by design):
// a rule decides their findings automatically, now and when new ones appear. Accept, or Keep for a finding about one
// action. A person's decision is never replaced.
const KINDS = Object.entries(CAT).filter(([k]) => !['trust-wildcard', 'authorization-only'].includes(k));
const splitPatterns = (v) => [...new Set(String(v).split(/[\s,]+/).map((x) => x.trim()).filter(Boolean))];
const inAYear = () => new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);

/** Create or edit a rule. `from`: a finding to start from (its role name and kind); `preset`: a built-in suggestion. */
function ruleDialog({ accounts, rule = null, from = null, preset = null, onSaved }) {
  const scoped = !!session.user.scope_accounts;
  const name = h('input', { class: 'input', value: rule?.name || preset?.name || (from ? `Expected: ${from.role_name}` : ''), 'aria-label': 'Name' });
  const patterns = h('textarea', { class: 'input', rows: 3, 'aria-label': 'Role names', placeholder: 'AWSControlTower*\naws-controltower-*' },
    (rule?.patterns || preset?.patterns || (from ? [from.role_name] : [])).join('\n'));
  const kinds = new Set(rule?.categories || (from ? [from.category === 'authorization-only' ? 'not-logged' : from.category] : []));
  const allKinds = h('input', { type: 'checkbox', checked: !kinds.size });
  // "Not logged" covers both of its kinds (not-logged and authorization-only)
  const setKind = (k, on) => { for (const x of k === 'not-logged' ? ['not-logged', 'authorization-only'] : [k]) on ? kinds.add(x) : kinds.delete(x); };
  const boxes = KINDS.map(([k, l]) => { const cb = h('input', { type: 'checkbox', checked: kinds.has(k), disabled: !kinds.size });
    cb.addEventListener('change', () => { setKind(k, cb.checked); refresh(); });
    return [k, cb, h('label', { class: 'sup-check small' }, cb, l)]; });
  const kindBoxes = boxes.map((x) => x[2]);
  allKinds.addEventListener('change', () => {
    kinds.clear();
    for (const [k, cb] of boxes) { cb.disabled = allKinds.checked; if (!allKinds.checked && cb.checked) setKind(k, true); }
    refresh();
  });
  if (kinds.has('not-logged')) kinds.add('authorization-only');
  const picked = new Set(rule?.accounts || (scoped && from?.account_id && !String(from.account_id).startsWith('gcp:') ? [from.account_id] : []));
  const picker = accountPicker({ accounts, selected: picked, onChange: () => refresh() });
  const note = h('textarea', { class: 'input', rows: 2, 'aria-label': 'Why', placeholder: 'Why these roles are expected, for the record' }, rule?.note || preset?.note || '');
  const reviewBy = h('input', { class: 'input', type: 'date', value: rule ? rule.reviewBy || '' : inAYear(), 'aria-label': 'Review by' });
  const enabled = h('input', { type: 'checkbox', checked: rule ? rule.enabled : true });
  const preview = h('p', { class: 'small', style: 'margin:0' }, '…');
  const err = h('p', { class: 'small tm-bad', hidden: true });
  const body = () => ({ name: name.value.trim(), patterns: splitPatterns(patterns.value), categories: [...kinds], accounts: [...picked], note: note.value.trim(),
    reviewBy: reviewBy.value || null, enabled: enabled.checked, preset: preset?.id || rule?.preset || null });
  const refresh = debounced(async () => {
    const b = body();
    if (!b.patterns.length) { preview.textContent = 'Name at least one role.'; return; }
    try {
      const r = await post('/suppressions/preview', { ...b, name: b.name || 'preview', note: b.note.length >= 3 ? b.note : 'preview' });
      preview.replaceChildren(h('b', null, `${num(r.findings)} open finding${r.findings === 1 ? '' : 's'}`), ` on ${num(r.roles)} role name${r.roles === 1 ? '' : 's'}`,
        r.already ? `; ${num(r.already)} already decided by someone stay as they are` : '', r.examples?.length ? h('span', { class: 'tiny muted' }, ` · ${r.examples.join(', ')}${r.roles > r.examples.length ? '…' : ''}`) : '');
    } catch (x) { preview.textContent = x.message; }
  }, 300);
  for (const el of [patterns]) el.addEventListener('input', refresh);
  const save = h('button', { class: 'btn primary', onClick: async () => {
    const b = body();
    if (!b.name || !b.patterns.length || b.note.length < 3) { err.hidden = false; err.textContent = 'Give it a name, at least one role name and why.'; return; }
    save.disabled = true;
    try {
      const r = rule ? await api('PUT', `/suppressions/${rule.id}`, b) : await post('/suppressions', b);
      bg.remove(); picker.destroy();
      toast(rule ? `Rule saved: ${num(r.added)} decided, ${num(r.removed)} back in the inbox` : `Rule added: ${num(r.added)} finding${r.added === 1 ? '' : 's'} decided`);
      onSaved?.();
    } catch (x) { save.disabled = false; err.hidden = false; err.textContent = x.message; }
  } }, rule ? 'Save' : 'Add the rule');
  const field = (label, el, hint) => h('label', { class: 'field' }, h('span', null, label), el, hint && h('span', { class: 'tiny muted' }, hint));
  const bg = modal(rule ? `Suppression rule: ${rule.name}` : 'New suppression rule', h('div', { class: 'stack' },
    h('p', { class: 'small muted', style: 'margin:0' }, 'Findings on these roles are decided automatically (Accept, or Keep for a finding about one action), now and whenever new ones appear. A decision someone made stays. Deleting or narrowing the rule puts its findings back in the inbox.'),
    field('Name', name),
    field('Role names', patterns, 'One per line. * and ? are wildcards; case is ignored. Google Cloud: the service account or label.'),
    h('div', { class: 'field' }, h('span', null, 'Kinds of finding'), h('label', { class: 'sup-check small' }, allKinds, 'Every kind'),
      h('div', { class: 'sup-kinds' }, kindBoxes)),
    h('div', { class: 'field' }, h('span', null, scoped ? 'Accounts (required)' : 'Accounts'), picker.el, picker.chips, h('span', { class: 'tiny muted' }, scoped ? 'You can only suppress in accounts you look after.' : 'None picked: every account.')),
    field('Why', note),
    h('div', { class: 'row', style: 'gap:16px;align-items:flex-end' }, field('Look again by', reviewBy, 'Past this day the rule stops until renewed.'), h('label', { class: 'sup-check small' }, enabled, 'On')),
    h('div', { class: 'sup-preview' }, h('span', { class: 'tiny muted' }, 'WOULD COVER '), preview), err),
  h('div', { class: 'actions' }, h('span', { class: 'grow' }), h('button', { class: 'btn', onClick: () => { bg.remove(); picker.destroy(); } }, 'Cancel'), save));
  name.focus();
  refresh();
  return bg;
}

/** Every rule, with what it covers, and the built-in suggestions not added yet. */
async function rulesPanel({ accounts, onChanged }) {
  const box = h('div', { class: 'stack' }, h('p', { class: 'small muted' }, 'Loading…'));
  const bg = modal('Suppression rules', box);
  const can = session.user.permissions.includes('decide');
  const changed = () => { draw(); onChanged?.(); };
  async function draw() {
    let r;
    try { r = await get('/suppressions'); } catch (x) { box.replaceChildren(h('p', { class: 'small tm-bad' }, x.message)); return; }
    const used = new Set(r.items.map((x) => x.preset).filter(Boolean));
    const kindText = (c) => (c.length ? [...new Set(c.filter((k) => k !== 'authorization-only').map((k) => CAT[k] || k))].join(', ') : 'every kind');
    const acctText = (a) => (a.length ? `${a.length === 1 ? accounts.find((x) => x.id === a[0])?.name || '1 account' : `${a.length} accounts`}` : 'every account');
    const rows = r.items.map((x) => h('div', { class: 'sup-rule' },
      h('div', { class: 'grow' }, h('div', { class: 'row', style: 'gap:8px' }, h('b', null, x.name), !x.enabled ? h('span', { class: 'badge b-neutral' }, 'off') : !x.live ? h('span', { class: 'badge b-medium' }, 'review date passed') : null),
        h('div', { class: 'mono tiny' }, x.patterns.join('  ')),
        h('div', { class: 'tiny muted' }, `${kindText(x.categories)} · ${acctText(x.accounts)} · ${num(x.covers)} decided${x.reviewBy ? ` · look again by ${x.reviewBy}` : ''} · ${x.createdBy || 'someone'}, ${ago(x.createdAt)}`),
        h('div', { class: 'tiny muted' }, x.note)),
      can && h('div', { class: 'row', style: 'gap:6px;align-self:flex-start' },
        h('a', { class: 'btn xs', href: `#/findings?state=suppressed&q=${encodeURIComponent(x.patterns[0].replace(/[*?].*$/, ''))}`, onClick: () => bg.remove() }, 'Its findings'),
        h('button', { class: 'btn xs', onClick: () => ruleDialog({ accounts, rule: x, onSaved: changed }) }, 'Edit'),
        h('button', { class: 'btn xs ghost', onClick: async () => {
          if (!confirmText(x)) return;
          try { const d = await api('DELETE', `/suppressions/${x.id}`); toast(`Rule deleted: ${num(d.removed)} finding${d.removed === 1 ? '' : 's'} back in the inbox`); changed(); } catch (e) { toast(e.message, true); }
        } }, 'Delete'))));
    const presets = r.presets.filter((p) => !used.has(p.id));
    box.replaceChildren(
      h('p', { class: 'small muted', style: 'margin:0' }, 'For roles that are meant to look the way they do. Their findings are decided automatically and leave the inbox, Home and the Trust map\'s "Needs attention"; they stay listed under Suppressed by a rule.'),
      rows.length ? h('div', { class: 'stack', style: 'gap:0' }, rows) : h('p', { class: 'small' }, 'No rules yet.'),
      can && presets.length > 0 && h('div', { class: 'stack', style: 'gap:6px' }, h('div', { class: 'tm2-cap' }, 'SUGGESTED'),
        presets.map((p) => h('div', { class: 'sup-rule' }, h('div', { class: 'grow' }, h('b', null, p.name), h('div', { class: 'mono tiny' }, p.patterns.join('  ')), h('div', { class: 'tiny muted' }, p.note)),
          h('button', { class: 'btn xs primary', style: 'align-self:flex-start', onClick: () => ruleDialog({ accounts, preset: p, onSaved: changed }) }, 'Add…')))),
      can && h('div', { class: 'row' }, h('button', { class: 'btn sm', onClick: () => ruleDialog({ accounts, onSaved: changed }) }, 'New rule…')));
  }
  // a real dialog would stack a modal on a modal; a native confirm is enough for a delete that can be added back
  const confirmText = (x) => window.confirm(`Delete "${x.name}"? Its ${x.covers} decided finding${x.covers === 1 ? '' : 's'} go back to the inbox.`);
  draw();
  return bg;
}

// ---------- drafts waiting for approval ----------
// A least-privilege draft is approved by the review team(s) of its role. This lists every current draft that passes its
// safety checks and is still waiting, so approving is review work like deciding findings. The draft itself opens on
// its role's recommendation page.
const viewSwitch = (on) => h('div', { class: 'seg', role: 'group', 'aria-label': 'Show' },
  h('a', { class: 'btn sm', href: '#/findings', 'aria-current': on === 'findings' ? 'page' : null }, 'Findings'),
  h('a', { class: 'btn sm', href: `#/findings?state=drafts${session.user.team ? '&mine=1' : ''}`, 'aria-current': on === 'drafts' ? 'page' : null }, 'Drafts waiting'));

async function draftsPage(ctx) {
  ctx.setCrumbs('Review', 'Drafts waiting');
  const mine = ctx.params.get('mine') === '1' && !!session.user.team;
  const r = await get(`/recommendations?status=draft${mine ? '&mine=1' : ''}`);
  const teamName = (t) => TEAM[t] || t;
  const mineBox = session.user.team && (() => {
    const cb = h('input', { type: 'checkbox', checked: mine });
    cb.addEventListener('change', () => { location.hash = `#/findings?state=drafts${cb.checked ? '&mine=1' : ''}`; });
    return h('label', { class: 'row small', style: 'gap:6px' }, cb, `Waiting for ${teamName(session.user.team)}`);
  })();
  const rows = r.items.map((d) => h('tr', null,
    h('td', null, h('a', { href: `#/identities/${d.role.id}/recommendation` }, d.role.name), h('div', { class: 'tiny muted' }, KIND[d.role.kind] || d.role.kind)),
    h('td', null, d.account.name, h('div', { class: 'tiny muted' }, d.account.environment || '')),
    h('td', null, h('span', { class: `badge b-${(d.role.risk || 'low').toLowerCase()}` }, d.role.risk || '—')),
    h('td', { class: 'mono small' }, d.removed != null ? `−${num(d.removed)} of ${num(d.granted)}` : '—'),
    h('td', { class: 'small' }, d.approvedBy.length ? d.approvedBy.map(teamName).join(', ') : h('span', { class: 'muted' }, 'nobody yet')),
    h('td', { class: 'small' }, d.waitingFor.map(teamName).join(', ')),
    h('td', { class: 'small nowrap' }, ago(d.createdAt)),
    h('td', null, h('a', { class: 'btn sm', href: `#/identities/${d.role.id}/recommendation` }, 'Review'))));
  return h('div', { class: 'stack-lg' },
    h('header', { class: 'head' }, h('div', null, h('div', { class: 'eyebrow' }, 'REVIEW · DRAFTS'), h('h1', null, 'Drafts waiting for approval'),
      h('p', { class: 'small muted' }, 'Least-privilege drafts that pass their safety checks, on accounts whose history is read, still waiting for a review team.')),
      h('div', { class: 'stack', style: 'align-items:flex-end;gap:8px' }, h('span', { class: 'mono small muted' }, `${num(r.total)} waiting`), viewSwitch('drafts'))),
    r.reading ? h('div', { class: 'provisional' }, h('b', null, 'PROVISIONAL'), `${r.reading} ${r.reading === 1 ? 'account is' : 'accounts are'} still being read; drafts there are previews and are not listed.`) : null,
    h('section', { class: 'card' },
      mineBox ? h('div', { class: 'filters' }, mineBox) : null,
      r.items.length ? h('div', { class: 'scroll' }, h('table', null,
        h('thead', null, h('tr', null, ['Role', 'Account', 'Risk', 'Removes', 'Approved by', 'Waiting for', 'Drafted', ''].map((x) => h('th', null, x)))), h('tbody', null, rows)))
        : h('div', { class: 'empty' }, mine ? 'Nothing waiting for your team.' : 'No drafts waiting. Ask for one from a role’s page (Recommend policy).')));
}
