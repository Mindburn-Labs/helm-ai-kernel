// The list of acts. Only the rows on the screen exist, so a hundred thousand
// acts scroll like ten. What repeats is one row with a count, and what an agent
// does all day folds away once its request is over.
import { h } from './dom.js';
import { tile } from './tile.js';
import { count, clientOf, dayOf, nameOf, oddOf, outcomeOf, projectOf, oneLine, timeOf, titleOf, whyOf } from './words.js';

const narrow = matchMedia('(max-width: 699px)');
const TALL = { day: 60, ask: 60, act: 48, more: 48 };
const TALL_NARROW = { day: 56, ask: 64, act: 72, more: 52 };
const SPARE = 8; // rows drawn above and below the screen
const FRESH = 5 * 6e4; // a request that is this close to the newest act is still going on
const FEW = 3; // so many routine acts stay as they are

export const shows = {
  all: () => true,
  odd: (act) => Boolean(act.odd),
  stopped: (act) => outcomeOf(act).look === 'stopped', // by a rule, by default, or by the person's own no
  waiting: (act) => act.outcome === 'WAITING' && act.wait === 'open',
  missing: (act) => act.outcome === 'MISSING' || act.outcome === 'UNREADABLE' || act.outcome === 'UNRECORDED',
};
const routine = (act) => (act.outcome === 'NO_RULE' || act.outcome === 'ALLOWED') && !act.odd;
const alone = (act) => act.odd || act.outcome === 'WAITING' || act.outcome === 'MISSING' || act.outcome === 'UNREADABLE';

export function matching(show, find) {
  const wanted = Object.hasOwn(shows, show) ? shows[show] : shows.all, needle = find.trim().toLowerCase();
  return (act) => act && !act.replaced && wanted(act) && (!needle || `${act.object || ''}\n${act.tool || ''}\n${act.asked || ''}\n${act.workspace || ''}`.toLowerCase().includes(needle));
}

// arrange puts the newest first: by day, then by what the person asked for.
// A new act joins the request it belongs to, so two agents at once do not mix.
// open holds the folds that the person has opened.
export function arrange(acts, show, find, open = new Set()) {
  const wanted = matching(show, find), whole = show === 'all' && !find.trim();
  const groups = [], byKey = new Map();
  let newest = 0;
  for (let i = 0; i < acts.length; i++) {
    let act = acts[i];
    if (!wanted(act)) continue;
    // A gap stands with the act that was recorded after it.
    if (act.outcome === 'MISSING' || act.outcome === 'UNREADABLE') { const next = acts.slice(i + 1, i + 9).find((later) => later?.seq); if (next) act = { ...act, at: act.at || next.at, client: next.client, session: next.session, asked: next.asked, workspace: next.workspace }; }
    const day = act.at ? new Date(act.at).setHours(0, 0, 0, 0) : groups.at(-1)?.day || 0;
    const key = `${day}\n${act.session || ''}\n${act.asked || ''}`;
    let group = byKey.get(key);
    if (!group) { group = { key, day, asked: act.asked, first: act, last: 0, acts: [] }; byKey.set(key, group); groups.push(group); }
    group.acts.push(act); group.last = Math.max(group.last, act.at || 0); newest = Math.max(newest, group.last);
    if (!group.first.workspace && act.workspace) group.first = act;
  }
  const rows = [];
  // The page starts with today, and its headline says so.
  let day = new Date().setHours(0, 0, 0, 0);
  for (let g = groups.length - 1; g >= 0; g--) {
    const group = groups[g];
    if (group.day !== day) { day = group.day; rows.push({ type: 'day', key: `day ${day}`, day }); }
    rows.push({ type: 'ask', key: group.key, group });
    let folded = [];
    const fold = `more ${group.key}`;
    if (whole && g !== groups.length - 1 && newest - group.last > FRESH) { folded = group.acts.filter(routine); if (folded.length <= FEW) folded = []; }
    const hidden = open.has(fold) ? new Set() : new Set(folded), repeats = new Map();
    for (let i = group.acts.length - 1; i >= 0; i--) {
      const act = group.acts[i];
      if (hidden.has(act)) continue;
      const same = alone(act) ? '' : `same ${group.key}\n${act.outcome} ${act.reason || ''}\n${act.object ? `${act.verb || ''} ${act.object}` : `${act.tool} without a command ${act.seeking || ''}`}`;
      const row = same && repeats.get(same);
      if (row) { row.acts.push(act); continue; }
      const made = { type: 'act', key: String(act.id), act, acts: [act], fold: same };
      if (same) repeats.set(same, made);
      rows.push(made);
    }
    if (repeats.size) {
      const from = rows.findLastIndex((row) => row.key === group.key) + 1;
      for (let i = rows.length - 1; i >= from; i--) {
        const row = rows[i];
        if (row.acts?.length > 1 && open.has(row.fold)) rows.splice(i + 1, 0, ...row.acts.slice(1).map((act) => ({ type: 'act', key: String(act.id), act, acts: [act], again: true })));
      }
    }
    if (folded.length) rows.push({ type: 'more', key: fold, acts: folded.toReversed(), open: open.has(fold) });
  }
  return rows;
}

const namesOf = (acts) => {
  const seen = new Map();
  for (const act of acts) { const name = nameOf(act); if (name) seen.set(name, (seen.get(name) || 0) + 1); }
  const names = [...seen].sort((a, b) => b[1] - a[1]).map(([name]) => name);
  return names.slice(0, 5).join(', ') + (names.length > 5 ? '…' : '');
};

export class List {
  // top gives how much of the screen the pinned band covers, onTop gets the act
  // that stands under it.
  constructor({ onOpen, onFold, onTop, top }) {
    Object.assign(this, { onOpen, onFold, onTop, top });
    this.rows = []; this.nodes = new Map(); this.current = ''; this.open = 0; this.topmost = 0;
    this.body = h('div', { class: 'rows', role: 'list' });
    this.node = h('div', { id: 'acts', class: 'list', tabindex: -1 }, this.body);
    this.node.addEventListener('keydown', (event) => this.key(event));
    addEventListener('scroll', () => this.draw(), { passive: true });
    new ResizeObserver(() => this.draw()).observe(document.documentElement);
    narrow.addEventListener('change', () => { this.measure(); this.redraw(); });
  }

  measure() {
    const tall = narrow.matches ? TALL_NARROW : TALL;
    this.tops = new Float64Array(this.rows.length + 1);
    this.places = new Map(); this.homes = new Map(); this.numbers = 0;
    this.rows.forEach((row, i) => {
      this.tops[i + 1] = this.tops[i] + tall[row.type];
      this.places.set(row.key, i);
      for (const act of row.acts || []) if (!this.homes.has(act.id) || row.type === 'act' && row.act === act) this.homes.set(act.id, i);
      if (row.type === 'act' || row.type === 'more') row.number = ++this.numbers;
    });
    this.body.style.height = `${this.tops[this.rows.length]}px`;
  }

  // set shows rows. A person who reads further down keeps their place.
  set(rows) {
    const from = this.body.getBoundingClientRect().top, at = this.tops && from < 0 && this.rows.length ? this.at(-from) : -1;
    const anchor = this.rows[at], before = at >= 0 ? this.tops[at] : 0;
    this.rows = rows;
    this.measure();
    if (anchor) {
      const now = this.places.get(anchor.key) ?? this.homes.get(anchor.act?.id);
      if (now >= 0 && this.tops[now] !== before) scrollBy({ top: this.tops[now] - before, behavior: 'instant' });
    }
    if (!this.places.has(this.current)) this.current = rows.find((row) => row.number)?.key || '';
    this.redraw();
  }

  at(y) { // the row at a height, by halving
    let low = 0, high = this.rows.length - 1;
    while (low < high) { const middle = (low + high + 1) >> 1; if (this.tops[middle] <= y) low = middle; else high = middle - 1; }
    return low;
  }

  redraw() {
    const held = this.body.contains(document.activeElement) && document.activeElement.closest('[data-key]'), focused = held && this.nodes.get(held.dataset.key) && held.dataset.key;
    for (const node of this.nodes.values()) node.remove();
    this.nodes.clear();
    this.draw();
    if (focused) this.focus(this.places.has(focused) ? focused : this.current);
  }

  draw() {
    if (!this.tops) return;
    const box = this.body.getBoundingClientRect();
    if (box.bottom < 0 && this.nodes.size === 0) return;
    const first = Math.max(0, this.at(Math.max(0, -box.top)) - SPARE);
    const last = Math.min(this.rows.length - 1, this.at(Math.max(0, innerHeight - box.top)) + SPARE);
    const wanted = new Set();
    for (let i = first; i <= last; i++) {
      const { key } = this.rows[i];
      wanted.add(key);
      if (!this.nodes.has(key)) {
        const node = this.make(this.rows[i]);
        node.dataset.key = key;
        this.nodes.set(key, node); this.body.append(node);
      }
      this.nodes.get(key).style.transform = `translateY(${this.tops[i]}px)`;
    }
    for (const [key, node] of this.nodes) {
      if (!wanted.has(key) && !node.contains(document.activeElement)) { node.remove(); this.nodes.delete(key); }
    }
    this.tell(box);
  }

  // tell says which act stands at the top of what a person can see.
  tell(box) {
    let i = this.at(Math.max(0, this.top() - box.top + 8));
    while (i < this.rows.length && !this.rows[i].acts) i++;
    const act = this.rows[i]?.acts[0];
    if (act?.at && act.id !== this.topmost) { this.topmost = act.id; this.onTop(act); }
  }

  make(row) {
    if (row.type === 'day') return h('div', { class: 'row-day', role: 'listitem' }, h('h2', {}, row.day ? dayOf(row.day) : 'Time unknown'));
    if (row.type === 'ask') {
      const { asked, first, acts } = row.group, project = projectOf(first);
      const from = [asked && project, first.client && clientOf(first.client)].filter(Boolean).join(', ');
      return h('div', { class: 'row-ask', role: 'listitem' },
        h('h3', { title: asked }, asked || project || (first.client ? clientOf(first.client) : 'Damaged lines')),
        h('p', {}, h('span', { class: 'ask-from', title: first.workspace }, from), h('span', { class: 'ask-count' }, count(acts.length, 'action', 'actions'))));
    }
    const place = { role: 'listitem', 'aria-posinset': row.number, 'aria-setsize': this.numbers };
    const reach = row.key === this.current ? 0 : -1;
    if (row.type === 'more') {
      return h('div', { class: 'row-act', ...place }, h('button', { type: 'button', class: 'act act-more', tabindex: reach, 'aria-expanded': String(row.open), onclick: () => { this.current = row.key; this.onFold(row.key); } },
        h('time', {}, timeOf(row.acts.at(-1).at)), h('span', { class: 'planks', 'aria-hidden': 'true' }),
        h('span', { class: 'act-text' }, row.open ? 'Fold what passed' : [`${count(row.acts.length, 'more action', 'more actions')} passed`, h('span', { class: 'act-names' }, namesOf(row.acts))])));
    }
    const { act } = row, outcome = outcomeOf(act), odd = oddOf(act), again = row.acts.length;
    const why = act.reason && shows.stopped(act) && act.reason !== 'RULE_NEVER' ? whyOf(act) : '';
    const when = h('time', { datetime: act.at ? new Date(act.at).toISOString() : undefined }, timeOf(act.at));
    const text = act.verb && act.object ? [h('span', { class: 'act-verb' }, `${act.verb} `), h('span', { class: 'act-code' }, oneLine(act.object))]
      : act.object ? h('span', { class: 'act-code' }, oneLine(act.object))
        : act.seq ? [act.tool || 'An action', h('span', { class: 'act-verb' }, act.seeking ? ', loading the command' : ', command not saved')] : titleOf(act);
    return h('div', { class: `row-act ${row.again ? 'row-again' : ''}`, ...place },
      h('button', {
        type: 'button', class: `act act-${outcome.look} ${odd ? 'act-odd' : ''} ${again > 1 ? 'act-many' : ''}`, tabindex: reach, 'aria-current': act.id === this.open ? 'true' : undefined,
        onclick: () => { this.current = row.key; this.onOpen(act.id); },
      },
      narrow.matches && why ? h('span', { class: 'act-when' }, when, ` ${why}`) : when,
      tile(outcome.look, 26, odd),
      h('span', { class: 'act-text', title: [odd, titleOf(act)].filter(Boolean).join(': ') }, odd && h('b', { class: 'act-why' }, odd), text, why && !narrow.matches && h('span', { class: 'act-reason' }, why)),
      h('span', { class: outcome.look === 'plain' && !odd ? 'act-word hidden-text' : 'act-word' }, outcome.word)),
      again > 1 && h('button', { type: 'button', class: 'act-times', tabindex: reach, 'aria-expanded': String(this.rows[this.places.get(row.key) + 1]?.again || false), 'aria-label': `${again} times, show each`, onclick: () => { this.current = row.key; this.onFold(row.fold); } }, `${again} times`));
  }

  reach(key) {
    this.current = key;
    for (const [other, node] of this.nodes) for (const button of node.querySelectorAll('button')) button.tabIndex = other === key ? 0 : -1;
  }

  mark(id) {
    this.open = id;
    const row = this.rows[this.homes?.get(id)];
    if (row) this.reach(row.key);
    for (const [key, node] of this.nodes) { const button = node.querySelector('.act'); if (!button) continue; if (id && key === row?.key) button.setAttribute('aria-current', 'true'); else button.removeAttribute('aria-current'); }
  }

  // holds says whether an act has a row, or stands in a fold.
  has(id) { return this.homes?.has(id); }
  foldOf(id) { const row = this.rows[this.homes?.get(id)]; return row?.type === 'more' && !row.open ? row.key : ''; }

  // reveal brings the row of an act to the screen: at the top when the person
  // moves along the line of time, else as near as it can.
  reveal(id, { focus, top } = {}) {
    const i = this.homes?.get(id);
    if (i === undefined) return;
    this.bring(i, top);
    if (focus) this.focus(this.rows[i].key);
  }

  bring(i, top) {
    const at = this.body.getBoundingClientRect().top + this.tops[i], high = this.top() + 12, low = innerHeight - 96;
    if (top || at < high) scrollBy({ top: at - high, behavior: 'instant' }); else if (at > low) scrollBy({ top: at - low, behavior: 'instant' });
    this.draw();
  }

  focus(key) {
    this.reach(key);
    this.nodes.get(key)?.querySelector('button')?.focus({ preventScroll: true });
  }

  // step is the act before or after one in the list.
  step(id, by) {
    for (let i = (this.homes?.get(id) ?? -1) + by; i >= 0 && i < this.rows.length; i += by) if (this.rows[i].type === 'act') return this.rows[i].act.id;
    return 0;
  }

  key(event) {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    const here = this.places.get(this.current) ?? -1, row = this.rows[here];
    const by = { ArrowDown: 1, ArrowUp: -1, j: 1, k: -1 }[event.key];
    let next = -1;
    if (by) { next = here + by; while (this.rows[next] && !this.rows[next].number) next += by; }
    else if (event.key === 'Home') next = this.rows.findIndex((one) => one.number);
    else if (event.key === 'End') next = this.rows.findLastIndex((one) => one.number);
    else if ((event.key === 'ArrowRight' || event.key === 'ArrowLeft') && row && (row.type === 'more' || row.acts?.length > 1)) {
      const open = row.type === 'more' ? row.open : Boolean(this.rows[here + 1]?.again);
      if (open !== (event.key === 'ArrowRight')) { event.preventDefault(); this.onFold(row.type === 'more' ? row.key : row.fold); }
      return;
    }
    if (!this.rows[next]) return;
    event.preventDefault();
    this.bring(next);
    this.focus(this.rows[next].key);
    if (this.open && this.rows[next].type === 'act') this.onOpen(this.rows[next].act.id, true);
  }
}
