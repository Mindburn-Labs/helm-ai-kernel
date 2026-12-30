import { calm, copy, h, icon, mark, put, say } from './dom.js';
import { Sheet } from './act.js';
import { Waits } from './ask.js';
import { Line } from './line.js';
import { arrange, List, matching, shows } from './list.js';
import { Rules } from './rules.js';
import { call, listen, open, store } from './store.js';
import { clientOf, count, dateOf, dayOf, figure, oddOf, outcomeOf, projectOf, stampOf, timeOf, titleOf } from './words.js';
import { tile } from './tile.js';

const app = document.getElementById('app');
const wide = matchMedia('(min-width: 1100px)');
const query = new URLSearchParams(location.search);
const view = { page: query.get('page') === 'rules' ? 'rules' : 'acts', show: Object.hasOwn(shows, query.get('show')) ? query.get('show') : 'all', find: query.get('find') || '', act: Number(query.get('act')) || 0 };

// ——— the address keeps what the page shows
function remember(push) {
  const next = new URLSearchParams();
  if (view.page !== 'acts') next.set('page', view.page);
  if (view.show !== 'all') next.set('show', view.show);
  if (view.find) next.set('find', view.find);
  if (view.act) next.set('act', view.act);
  const address = location.pathname + (next.size ? `?${next}` : '');
  if (address !== location.pathname + location.search) history[push ? 'pushState' : 'replaceState'](null, '', address);
}
addEventListener('popstate', () => {
  const past = new URLSearchParams(location.search);
  view.show = Object.hasOwn(shows, past.get('show')) ? past.get('show') : 'all'; view.find = past.get('find') || '';
  const act = Number(past.get('act')) || 0; // closeAct has to know which one is open.
  field.value = view.find;
  const page = past.get('page') === 'rules' ? 'rules' : 'acts';
  if (page !== view.page) turn(page, { keep: true });
  refresh();
  act && store.acts[act - 1] ? openAct(act, false, true) : closeAct(true);
});

// ——— the frame
const themes = ['light', 'dark'];
const theme = () => document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
const themeButton = h('button', { type: 'button', class: 'round', onclick: () => {
  document.documentElement.dataset.theme = themes[1 - themes.indexOf(theme())];
  try { localStorage.setItem('theme', theme()); } catch { /* the choice lasts as long as the page */ }
  paint();
} });
function paint() {
  themeButton.replaceChildren(icon(theme() === 'dark' ? 'sun' : 'moon'));
  themeButton.setAttribute('aria-label', theme() === 'dark' ? 'Light page' : 'Dark page');
  line?.paint();
}
try { if (themes.includes(localStorage.getItem('theme'))) document.documentElement.dataset.theme = localStorage.getItem('theme'); } catch { /* no storage */ }
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', paint);

// The computer can say that something waits while the page is out of sight. It
// names the agent and the project, never the command.
const tabSign = document.querySelector('link[rel="icon"]');
const kept = (name, value) => { try { if (value !== undefined) localStorage.setItem(name, value); return localStorage.getItem(name); } catch { return null; } };
const knocks = () => 'Notification' in window && Notification.permission === 'granted' && kept('helm-knock') === 'on';
const bell = h('button', { type: 'button', class: 'round bell', hidden: !('Notification' in window), onclick: async () => {
  if (knocks()) kept('helm-knock', 'off');
  else if (await Notification.requestPermission() === 'granted') kept('helm-knock', 'on');
  paintBell(); say(bell.title);
} }, icon('bell'));
function paintBell() {
  const refused = 'Notification' in window && Notification.permission === 'denied';
  bell.disabled = refused; bell.setAttribute('aria-pressed', String(knocks()));
  put(bell, icon(refused ? 'silent' : 'bell'));
  bell.title = refused ? 'Your browser blocks notifications from this page' : knocks() ? 'You get a notification when something waits' : 'Notify me when something waits';
  bell.setAttribute('aria-label', bell.title);
}
paintBell();
function knock(act) {
  if (!document.hidden || !knocks()) return;
  try {
    const note = new Notification(`${clientOf(act.client)} needs your yes`, { body: projectOf(act) && `In ${projectOf(act)}`, tag: 'helm-waits' });
    note.onclick = () => { window.focus(); note.close(); };
  } catch { /* some browsers show them from a worker only */ }
}

const state = h('p', { class: 'state' });
const badge = h('b', { class: 'badge', hidden: true });
const pages = Object.fromEntries(Object.entries({ acts: 'Actions', rules: 'Rules' }).map(([page, name]) => [page, h('button', { type: 'button', onclick: () => turn(page) }, name)]));
const nav = h('nav', { class: 'shows pages', 'aria-label': 'Kernel console', hidden: true }, Object.values(pages));
pages.acts.append(badge);
const header = h('header', { class: 'top' },
  h('a', { class: 'capsule brand', href: '/', onclick: (event) => { event.preventDefault(); view.show = 'all'; view.find = ''; field.value = ''; closeAct(true); turn('acts', { keep: true }); refresh(); remember(true); scrollTo({ top: 0 }); } }, mark(), 'Kernel'),
  nav,
  h('div', { class: 'capsule side' }, state, bell, themeButton));

const title = h('h1');
const lead = h('p', { class: 'lead' });
const canvas = h('canvas', { class: 'line', 'aria-hidden': 'true' });
const label = h('p', { class: 'line-label', 'aria-hidden': 'true' });
const scene = h('div', { class: 'scene', role: 'slider', tabindex: 0, 'aria-label': 'Time of the actions', 'aria-orientation': 'horizontal' }, canvas, h('span', { class: 'thumb', 'aria-hidden': 'true' }), label);

const field = h('input', { type: 'search', placeholder: 'Find an action', 'aria-label': 'Find an action', value: view.find, autocomplete: 'off', spellcheck: 'false', oninput: () => { view.find = field.value; refresh(); remember(); } });
const names = { all: 'All', waiting: 'Waiting', odd: 'Unusual', stopped: 'Stopped', missing: 'Missing' };
const only = (name) => { view.show = name; refresh(); remember(true); };
const tabs = Object.fromEntries(Object.keys(names).map((show) => [show, h('button', { type: 'button', onclick: () => only(show) })]));
const tools = h('div', { class: 'tools' }, h('label', { class: 'find' }, icon('search'), field), h('div', { class: 'shows', role: 'group', 'aria-label': 'Which actions' }, Object.values(tabs)));
const pinned = h('div', { class: 'pinned' }, scene, tools);
const none = h('p', { class: 'none' });
const fresh = h('button', { type: 'button', class: 'button fresh', onclick: () => { if (view.page === 'acts') scrollTo({ top: 0, behavior: 'smooth' }); else turn('acts'); } });

const list = new List({
  onOpen: (id, byKey) => openAct(id, !byKey, false, true),
  onFold: (key) => { if (folds.has(key)) folds.delete(key); else folds.add(key); refresh(); },
  onTop: (act) => { if (view.page !== 'acts') return; if (dayStart(act.at) !== day) { day = dayStart(act.at); drawLine(); } line.move(act.at); },
  top: () => (getComputedStyle(pinned).position === 'sticky' ? pinned.offsetHeight + parseFloat(getComputedStyle(pinned).top) : 8),
});
const onTitle = () => { title.tabIndex = -1; title.focus({ preventScroll: true }); };
const waits = new Waits({ onOpen: (id) => openAct(id, true), onStop: (act) => stopAsking(act), onDone: onTitle });
const sheet = new Sheet({ onClose: () => closeAct(), onRule: (act) => makeRule(act), onStop: (act) => stopAsking(act), onRules: () => { turn('rules'); rules.showOn(); }, onStep: (by) => { const next = list.step(view.act, by); if (next) { list.reveal(next); openAct(next, false); const act = store.acts[next - 1]; say(`${titleOf(act)}: ${outcomeOf(act).word}`); } } });
const alarm = h('div', { class: 'alarm', role: 'status' });
const main = h('main', { class: 'main' }, h('div', { class: 'hero' }, title, lead, alarm), waits.node, pinned, none, list.node);
const rules = new Rules({ onAct: (id) => openAct(id, true), onTrial: (looks) => { trying = looks; drawLine(); } });
const rulesMain = h('main', { class: 'main rules' }, rules.top, h('div', { class: 'scene-place' }), rules.result, rules.list_);
let trying = null;
const veil = h('div', { class: 'veil', onclick: () => closeAct() });
const plain = h('main', { class: 'plain' });

// ——— the line of time: one day of the acts, or the whole record for a rule on trial
const folds = new Set(); // what the person has opened in the list
const dayStart = (at) => new Date(at).setHours(0, 0, 0, 0);
let day = 0;

// describe says what stands in one place of the line.
function describe(acts, far) {
  const at = acts.at(-1).at, looks = acts.map((act) => outcomeOf(trying && view.page === 'rules' && trying.has(act.id) ? { outcome: trying.get(act.id), wait: 'open' } : act));
  const when = far ? stampOf(at) : timeOf(at);
  if (acts.length === 1) return [when, oddOf(acts[0]) || looks[0].word, titleOf(acts[0])];
  const parts = [count(acts.length, 'action', 'actions')];
  for (const [look, word] of [['waiting', 'waiting'], ['stopped', 'stopped'], ['hole', 'missing']]) { const n = looks.filter((one) => one.look === look).length; if (n) parts.push(`${figure(n)} ${word}`); }
  const odd = [...new Set(acts.map(oddOf).filter(Boolean))];
  return [when, parts.join(', '), odd.join(', ').toLowerCase()];
}

const line = new Line(scene, canvas, {
  onScrub: (act) => { if (view.page === 'acts') list.reveal(act.id, { top: true }); },
  onPick: (act) => { if (view.page === 'acts') list.reveal(act.id); openAct(act.id, true); },
  onPoint: (column, x) => {
    label.classList.toggle('line-label-on', Boolean(column));
    if (!column) return;
    const [when, what, more] = describe(column.acts, line.range.step >= 864e5);
    label.replaceChildren(h('b', {}, when), ` ${what}`, ...(more ? [h('span', {}, more)] : []));
    const half = label.offsetWidth / 2;
    label.style.transform = `translate(${Math.min(Math.max(x, half), canvas.clientWidth - half)}px, 0) translate(-50%, calc(-100% - 2px))`;
  },
  onDay: (by) => {
    const days = [...new Set(store.line.filter((act) => act?.at && !act.replaced).map((act) => dayStart(act.at)))].sort((a, b) => a - b);
    const next = days[days.indexOf(day) + by];
    const act = next && store.line.findLast((one) => one?.at && dayStart(one.at) === next);
    if (act) list.reveal(act.id, { top: true });
  },
});
line.describe = (acts, far) => describe(acts, far).filter(Boolean).join(', ');

function drawLine(fresh) {
  scene.hidden = !store.line.length;
  if (view.page === 'rules') {
    const looks = trying && new Map([...trying].map(([id, outcome]) => [id, outcomeOf({ outcome, wait: 'open' }).look]));
    line.set({ acts: store.line, tried: looks, lit: looks && new Set(looks.keys()), fresh });
    line.move(store.line.findLast((act) => act?.at)?.at || 0); // There is no list here, so the mark stands at the newest act.
    return;
  }
  const last = store.line.findLast((act) => act?.at);
  if (!day || !store.line.length) day = last ? dayStart(last.at) : 0;
  const acts = store.line.filter((act) => act?.at && dayStart(act.at) === day);
  const wanted = view.show !== 'all' || view.find ? matching(view.show, view.find) : null;
  line.set({ acts, tried: null, lit: wanted && new Set(acts.filter(wanted).map((act) => act.id)), fresh });
}

// ——— the two pages
let frame = null; // the page that is shown: acts or rules
function turn(page, { keep, judged } = {}) {
  if (view.act) closeAct(true);
  view.page = page;
  if (!keep) remember(true);
  for (const [name, button] of Object.entries(pages)) { if (name === page) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); }
  const skip = document.querySelector('.skip');
  skip.textContent = page === 'rules' ? 'Skip to your rule' : 'Skip to the actions'; skip.hash = page === 'rules' ? 'rule' : 'acts';
  if (page === 'acts' && drawn && !store.acts.length) { empty(); return; }
  if (drawn === 'empty') { draw('acts'); return; }
  if (drawn === 'acts') showPage();
  if (page === 'rules') rules.open(judged);
  scrollTo({ top: 0 });
  paintFresh();
}
// Where the screen is low or narrow the answer stands right under the sentence,
// and the line of time under both.
const small = matchMedia('(max-width: 699px), (max-height: 620px)');
function placeResult() { const place = rulesMain.querySelector('.scene-place'); if (small.matches) rules.top.after(rules.result, place); else rules.top.after(place, rules.result); }
small.addEventListener('change', placeResult);
function showPage() {
  frame = view.page === 'rules' ? rulesMain : main;
  if (view.page === 'rules') { placeResult(); rulesMain.querySelector('.scene-place').append(scene); } else pinned.prepend(scene);
  app.replaceChildren(header, frame, fresh, veil, sheet.node);
  line.paint(); drawLine();
  if (view.page === 'rules') rules.fit();
}

async function makeRule(act) {
  try {
    const judged = await call('rules/draft', { epoch: act.epoch, act: act.id });
    turn('rules', { judged });
  } catch (error) { say(error.message); sheet.note(error.message); }
}

async function stopAsking(act) {
  try {
    const judged = await call('rules/stop-asking', { epoch: act.epoch, act: act.id });
    turn('rules', { judged });
  } catch (error) { say(error.message); sheet.note(error.message); }
}

// ——— one act
let back = null;
// From the list the keyboard stays in the list on a wide page, so that it can go
// on to the next one. From anywhere else it goes into the panel, and back.
function openAct(id, push, keep, stay) {
  const act = store.acts[id - 1];
  if (!act) return;
  if (!view.act) back = document.activeElement;
  view.act = id;
  if (!keep) remember(push);
  document.body.classList.add('with-sheet');
  frame.inert = header.inert = !wide.matches;
  const fold = list.foldOf(id);
  if (fold) { folds.add(fold); refresh(); }
  list.mark(id);
  sheet.show(act, !wide.matches || push && !stay);
}
function closeAct(keep) {
  if (!view.act) return;
  const id = view.act;
  view.act = 0;
  if (!keep) remember(true);
  document.body.classList.remove('with-sheet');
  main.inert = rulesMain.inert = header.inert = false;
  list.mark(0); sheet.hide();
  if (view.page === 'acts' && list.nodes.has(String(id)) && back?.closest?.('.list')) list.focus(String(id)); else if (back?.isConnected) back.focus({ preventScroll: true });
  else onTitle();
}
wide.addEventListener('change', () => { frame.inert = header.inert = Boolean(view.act) && !wide.matches; });
addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && view.act) closeAct();
  const typing = event.target.matches?.('input, textarea, select');
  if (event.key === '/' && !typing) { event.preventDefault(); (view.page === 'rules' ? rules.field : field).focus(); }
});

// ——— what is out of sight: a call that waits first, then what is new in the list
let unseen = 0, wanting = 0;
function paintFresh() {
  const waiting = wanting > 0 && (view.page === 'acts' ? waits.node.getBoundingClientRect().bottom < 0 : scrollY > 70);
  const text = waiting ? `${count(wanting, 'action needs', 'actions need')} your yes` : view.page === 'acts' && unseen ? count(unseen, 'new action', 'new actions') : '';
  if (text && fresh.textContent !== text) fresh.textContent = text;
  fresh.classList.toggle('fresh-waits', waiting); fresh.classList.toggle('fresh-on', Boolean(text)); fresh.classList.toggle('fresh-top', view.page === 'rules');
}

// ——— what it says
function tally(acts) {
  const sum = { all: 0, odd: 0, stopped: 0, waiting: 0, missing: 0 };
  for (const act of acts) {
    if (!act || act.replaced) continue;
    if (act.outcome !== 'MISSING') sum.all++;
    for (const show of ['odd', 'stopped', 'waiting', 'missing']) if (shows[show](act)) sum[show] += act.missing || 1;
  }
  return sum;
}

function refresh(fresh) {
  const last = store.line.findLast((act) => act?.at);
  const start = last ? new Date(last.at).setHours(0, 0, 0, 0) : 0;
  const today = tally(store.line.filter((act) => act?.at >= start)), sum = tally(store.line);
  const day = last ? dayOf(last.at) : 'Today';
  const when = day === 'Today' ? 'today' : day === 'Yesterday' ? 'yesterday' : `on ${dateOf(last.at)}`;
  const seen = (n, name, word) => h('button', { type: 'button', class: 'told', onclick: () => { if (view.find) { view.find = ''; field.value = ''; } only(name); pinned.scrollIntoView({ block: 'start', behavior: calm.matches ? 'auto' : 'smooth' }); } }, `${figure(n)}\u00a0${word}`);
  const told = document.activeElement?.closest?.('h1 .told') && [...title.children].indexOf(document.activeElement);
  put(title, sum.waiting ? `${count(sum.waiting, 'action needs', 'actions need')} your yes`
    : [`${count(today.all, 'action', 'actions')} ${when}, `, today.stopped ? seen(today.stopped, 'stopped', 'stopped') : 'none\u00a0stopped', today.odd > 0 && [', ', seen(today.odd, 'odd', 'unusual')]]);
  if (told >= 0) title.children[told]?.focus({ preventScroll: true });
  wanting = sum.waiting; badge.hidden = !wanting; badge.textContent = figure(wanting);
  if (wanting) pages.acts.setAttribute('aria-label', `Actions, ${count(wanting, 'needs', 'need')} your yes`); else pages.acts.removeAttribute('aria-label');
  waits.set(store.line.filter((act) => act && !act.replaced && shows.waiting(act)));
  paintFresh();
  drawLead();

  for (const [show, tab] of Object.entries(tabs)) {
    tab.replaceChildren(names[show], h('span', {}, figure(sum[show])));
    tab.setAttribute('aria-pressed', String(view.show === show));
    tab.hidden = show !== 'all' && show !== 'stopped' && !sum[show] && view.show !== show;
  }
  const rows = arrange(store.line, view.show, view.find, folds);
  list.set(rows);
  none.hidden = rows.length > 0;
  none.replaceChildren(view.find ? `Nothing here says “${view.find}”.` : { odd: 'Nothing unusual.', stopped: 'Nothing was stopped.', waiting: 'Nothing waits for you.', missing: 'Nothing is missing.' }[view.show] || '');
  drawLine(fresh);
  document.title = sum.waiting ? `(${sum.waiting}) Kernel console` : 'Kernel console';
  const sign = new URL(sum.waiting ? 'mark-waits.svg' : 'mark.svg', import.meta.url).href;
  if (tabSign.getAttribute('href') !== sign) tabSign.setAttribute('href', sign);
}

// drawLead says how the record as a whole stands, or how much of it is checked.
function drawLead() {
  const journal = store.journal || {}, gone = [];
  if (journal.error) { lead.className = 'lead lead-broken'; put(lead, `The log cannot be read: ${journal.error}`); return; }
  if (!journal.checked) {
    lead.className = 'lead';
    put(lead, `Checking the log: ${journal.total ? Math.floor(journal.read / journal.total * 100) : 0}%`);
    return;
  }
  if (journal.unfinished) gone.push('the last line has no end');
  if (journal.missing) gone.push(count(journal.missing, 'receipt is missing', 'receipts are missing'));
  if (journal.unsound) gone.push(count(journal.unsound, 'receipt was changed', 'receipts were changed'));
  if (journal.unreadable) gone.push(count(journal.unreadable, 'line is damaged', 'lines are damaged'));
  if (journal.unrecorded) gone.push(count(journal.unrecorded, 'action has no receipt', 'actions have no receipt'));
  lead.className = gone.length ? 'lead lead-broken' : 'lead';
  put(lead, gone.length ? h('button', { type: 'button', class: 'lead-gone', onclick: () => { only('missing'); list.node.scrollIntoView({ block: 'start' }); } }, gone.join(', ')) : !journal.compared ? 'Checking the log…' : `Log complete: ${count(journal.records || 0, 'receipt', 'receipts')}, none changed.`);
}

// mend says what is wrong between an agent and HELM, and what puts it right.
function mend(agent) {
  const says = {
    fails_open: `When the Kernel cannot start, ${agent.name} runs the action anyway. Repair it:`,
    cannot_wait: `${agent.name} does not wait for your answer. Repair it:`,
    outdated: `${agent.name} has tools it does not ask the Kernel about. Repair it:`,
    trust_pending: `${agent.name} skips the Kernel until you trust the project there and approve the hook in /hooks.`,
  }[agent.repair];
  return [h('p', {}, says), agent.repair !== 'trust_pending' && connect(agent)];
}
const connect = (agent) => command(`helm-ai-kernel setup ${agent.id} --scope user --yes`);

function drawAlarm() {
  const broken = store.state?.clients?.find((agent) => agent.hooked && agent.repair);
  put(alarm, store.link === 'gone' ? [h('p', {}, 'The console has stopped. The Kernel still checks every action. Start it again:'), command('helm-ai-kernel console')] : store.state?.lost
    ? [h('p', {}, 'The Kernel cannot tell which of your rules are on. Every action is stopped.'), h('button', { type: 'button', class: 'button', onclick: () => { turn('rules'); rules.showLost(); } }, 'Put them back')]
    : broken && mend(broken));
}

// ——— pages without a list
const command = (text) => h('div', { class: 'command' }, h('pre', {}, h('code', {}, text)), h('button', { type: 'button', class: 'small', onclick: (event) => copy(text, event.currentTarget) }, 'Copy'));

function drawEmpty() {
  const agents = store.state?.clients;
  const looks = JSON.stringify([agents, store.state?.rules]);
  if (looks === plain.dataset.looks && plain.childElementCount) return;
  plain.dataset.looks = looks;
  const row = (agent) => h('li', {}, h('span', {}, agent.name), h('b', { class: agent.hooked && !agent.repair ? 'good' : '' },
    !agent.found ? 'Not on this computer' : !agent.hooked ? 'Not connected' : agent.repair ? 'Needs a repair' : agent.project ? `Connected in ${agent.project}` : 'Connected'));
  const broken = agents?.find((agent) => agent.hooked && agent.repair), bare = agents?.find((agent) => agent.found && !agent.hooked);
  const connected = agents?.find((agent) => agent.hooked && !agent.repair);
  const [head, lead] = connected ? ['Waiting for the first action', `Restart ${connected.name}, then ask it for something${connected.project ? ` in ${connected.project}` : ''}. It shows here at once.`]
    : broken ? ['Almost connected', '']
    : bare ? [`Connect ${bare.name}`, 'Run this once. Everything it asks for then shows here at once.']
    : ['Nothing recorded yet', agents ? 'Install an agent, then connect it. Everything it asks for shows here at once.' : ''];
  put(plain, tile('empty', 96), h('h1', {}, head), lead && h('p', { class: 'lead' }, lead),
    connected ? store.state?.rules && h('button', { type: 'button', class: 'button', onclick: () => turn('rules') }, 'Write your first rule')
      : broken ? mend(broken) : bare && connect(bare),
    agents && h('ul', { class: 'agents' }, agents.map(row)));
}

function drawReading() {
  const { read = 0, total = 0 } = store.journal || {};
  put(plain, h('h1', {}, 'Checking the log'), h('p', { class: 'lead' }, total ? `${Math.floor(read / total * 100)}%` : ''));
}

function drawLocked() {
  put(plain, h('h1', {}, 'Open it from the terminal'), h('p', { class: 'lead' }, 'The console answers only the page it opened itself.'), command('helm-ai-kernel console'),
    h('p', { class: 'quiet' }, 'Already running? Press Enter there for a new link.'));
}

let drawn = '';
function empty() {
  draw('empty'); drawEmpty();
  nav.hidden = !store.state?.rules;
  for (const [name, button] of Object.entries(pages)) { if (name === 'acts') button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); }
}
function draw(kind) {
  if (drawn === kind) return;
  drawn = kind;
  if (kind === 'acts') {
    nav.hidden = !store.state?.rules;
    const { act } = view; view.act = 0; // The act in the address opens on the page that is drawn here.
    turn(store.state?.rules ? view.page : 'acts', { keep: true });
    view.act = act;
  } else { delete plain.dataset.looks; app.replaceChildren(header, plain); }
  paint();
}

const SOON = 500;
function reading() { if (performance.now() > SOON) { draw('reading'); drawReading(); } }
setTimeout(() => { if (!store.loaded && !['locked', 'gone'].includes(store.link)) reading(); }, SOON + 50); // a slow start is never an empty page

listen((change) => {
  if (change.link) {
    const words = { opening: '', live: 'Live', locked: 'Locked', lost: 'Connecting', gone: 'Stopped' };
    state.className = `state state-${store.link}`;
    state.replaceChildren(words[store.link]);
    if (store.link === 'gone') { say('The console has stopped. Start it again in the terminal.'); if (drawn === 'acts') { drawAlarm(); return; } }
    if (store.link === 'locked' || store.link === 'gone') { closeAct(true); draw('locked'); nav.hidden = true; drawLocked(); return; }
  }
  if (store.link === 'locked' || store.link === 'gone') return;
  if (change.state && drawn === 'acts') { nav.hidden = !store.state.rules; drawAlarm(); }
  if (!store.loaded) { reading(); return; }
  const any = store.acts.length > 0;
  if (!store.state && (!any || view.page === 'rules')) return; // whether there are rules is not known yet
  if (!any && !(view.page === 'rules' && store.state.rules)) { empty(); return; }
  if (drawn === 'acts' && !change.acts && !change.anew) { drawLead(); return; }
  const starting = drawn !== 'acts';
  draw('acts');
  if (starting) drawAlarm();
  if (change.anew) { waits.clear(); folds.clear(); day = 0; if (view.act && !starting) closeAct(true); }
  const newest = !starting && !change.first && change.fresh?.length && change.fresh.length < 50 ? change.fresh : undefined;
  // The line goes on with the newest day while the person is at the top.
  if (newest && list.body.getBoundingClientRect().top >= 0) day = 0;
  refresh(newest);
  if (starting && view.act) { openAct(view.act, false, true); list.reveal(view.act); }
  if (!starting && change.fresh?.length && !change.first) {
    const stopped = change.fresh.filter(shows.stopped), waits = change.fresh.filter(shows.waiting);
    if (waits.length) { say(`${titleOf(waits[0])}: waits for you`); knock(waits[0]); } else if (stopped.length) say(`${titleOf(stopped[0])}: stopped`);
    if (view.page === 'acts' && list.body.getBoundingClientRect().top < 0) { unseen += change.fresh.length; paintFresh(); }
  }
  const updated = view.act && change.acts && store.acts[view.act - 1];
  if (updated && sheet.id === view.act && updated.rev !== sheet.rev) { sheet.rev = updated.rev; if (!starting) sheet.show(updated); }
});
addEventListener('scroll', () => { pinned.classList.toggle('pinned-on', scrollY > 4 && pinned.getBoundingClientRect().top <= 0); if (unseen && list.body.getBoundingClientRect().top >= 0) unseen = 0; paintFresh(); }, { passive: true });

open();
