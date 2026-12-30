// What waits for a yes: a card for each call, the ones that can do harm first and
// with the stripes of a barrier, and the answer. After the third yes to the same
// the card offers to stop asking.
import { copy, h, off, on, put, say, twice } from './dom.js';
import { call, Refused, store } from './store.js';
import { tile } from './tile.js';
import { agoOf, clientOf, count, figure, graveOf, oddOf, oneLine, projectOf, timeOf, times, titleOf } from './words.js';

const SHOWN = 3; // cards before "Show all", and calls in one card
const STILL = 700; // ms in which a press on a card that has just moved does not count

const mouse = matchMedia('(hover: hover) and (pointer: fine)');

// standing says that the agent stands at the call now and goes on with a yes.
const standing = (act) => act.held > Date.now();
const weight = (act) => (standing(act) ? 4 : 0) + (graveOf(act) ? 2 : act.odd ? 1 : 0);
const sinceOf = (acts) => (standing(acts[0]) ? `, waiting ${agoOf(acts.at(-1).at)}` : `, asked ${agoOf(acts.at(-1).at)} ago`);

// firstWords is what a person must know first about an act that waits: what it
// does, and in small whether it is new.
export function firstWords(act) {
  const { before } = act;
  const fresh = before?.first && h('small', {}, before.new?.length ? ['First time with ', before.new.map((word, i) => [i > 0 && ' ', h('code', { class: 'chip' }, word)])] : 'Not like the ones you said yes to');
  if (act.odd || fresh) return [oddOf(act) || 'Needs your yes', fresh];
  return before?.yes ? `You said yes ${times(before.yes)} to calls like this${noToo(before)}` : 'Needs your yes';
}
const noToo = (before) => (before.no || before.no_too ? ', and no to another' : '');

// give sends one answer. When the reply is lost, the record says whether the
// answer arrived. after says that this yes takes the place of a no the person
// sees; any other yes that comes after a no is refused. The answer is for the
// question on the page: when the rules or the files have changed, it is another.
async function give(act, yes, after) {
  try { act.question = (await call('acts/answer', { epoch: act.epoch, act: act.id, question: act.question, yes, after_no: after })).question; } catch (error) {
    if (error instanceof Refused) throw error;
    for (let i = 0; i < 40; i++) {
      const now = latest([act])[0], is = now?.wait;
      if (is === (yes ? 'yes' : 'no') || yes && is === 'used') { act.question = now.question; return; }
      await pause(100);
    }
    throw new Error('The console did not answer. Press again.');
  }
}

// One call can have buttons in several places: on its card, in a group and in the
// panel. sides are all of them. A no wins over a yes that was begun: from the
// press on, the buttons in the other places take their first press back and wait,
// and a yes to a group leaves this call out. noes says of each such call whether
// its no was taken.
const sides = new Set(), noes = new Map();
const idOf = (act) => `${act.epoch} ${act.id}`;
function hush(acts, from, still) {
  const ids = new Set(acts.map(idOf));
  for (const side of sides) if (!side.node.isConnected) sides.delete(side); else if (side !== from && side.asks().some((act) => ids.has(idOf(act)))) side.hush(still);
}

// answering is the person's no or yes to these acts. A no is pressed once, a yes
// twice. One answer goes out at a time. When a part of them did not get it, the
// buttons say how many are left. onDone gets the acts with this answer and the
// number of those that had the other one before.
export function answering(acts, onDone, words = ['No', 'Yes, once'], onSend) {
  const problem = h('p', { class: 'answer-problem', role: 'alert' });
  const node = h('div', { class: 'answer' });
  const given = { yes: [], no: [] };
  let left = [...acts], sending = false;
  const what = (word) => `${word}: ${left.map(titleOf).join(', ')}`;
  const send = async (yes) => {
    onSend?.(true);
    sending = true; ok.rest(); off(no); off(ok);
    problem.textContent = '';
    const asked = [...left];
    let taken;
    if (!yes) {
      const those = new Promise((done) => { taken = done; });
      for (const act of asked) noes.set(idOf(act), those.then((got) => got.includes(act)));
      hush(asked, side, true);
    }
    const kept = [], mine = given[yes ? 'yes' : 'no'], others = given[yes ? 'no' : 'yes'];
    let wrong;
    while (left.length) {
      const act = left.shift();
      if (yes && await noes.get(idOf(act))) { others.push(act); continue; }
      try { await give(act, yes); mine.push(act); } catch (error) {
        if (error.code === 'said_no') { others.push(act); continue; }
        wrong = error;
        if (error.code === 'not_waiting') continue; // It does not hold up the others.
        kept.push(act);
        if (error.status !== 409 || error.code === 'not_checked') break;
      }
    }
    left = [...kept, ...left];
    if (!yes) {
      for (const act of asked) if (!mine.includes(act)) noes.delete(idOf(act));
      taken(mine); hush(asked, side, false);
    }
    if (!wrong) {
      const is = mine.length ? yes : !yes, those = mine.length ? mine : others;
      say(`You said ${is ? 'yes' : 'no'} to ${those.map(titleOf).join(', ')}`); onDone?.(is, those, mine.length ? others.length : 0); return;
    }
    sending = false;
    const done = mine.length + others.length;
    problem.textContent = done ? `${done} of ${acts.length} answered. ${wrong.message}` : wrong.message;
    if (left.length) {
      if (left.length < acts.length) words = left.length > 1 ? [`No to ${figure(left.length)}`, `Yes to ${figure(left.length)}`] : ['No', 'Yes, once'];
      no.textContent = words[0]; no.setAttribute('aria-label', what(words[0])); ok.relabel(words[1], what(words[1]));
      for (const one of yes ? [ok, no] : [no, ok]) on(one);
    }
    onSend?.(false);
  };
  const no = h('button', { type: 'button', class: 'button button-no', 'aria-label': what(words[0]), onclick: () => send(false) }, words[0]);
  const ok = twice({ label: words[1], 'aria-label': what(words[1]), onDone: () => send(true) });
  const side = { node, asks: () => left, hush: (still) => { ok.rest(); if (!sending && left.length) no.disabled = ok.disabled = still; } };
  sides.add(side);
  put(node, no, ok, problem);
  return node;
}

// offer proposes to stop asking about calls like this one.
export const offer = (before, onStop) => h('div', { class: 'offer' },
  h('p', {}, `You said yes ${times(before.yes + 1)} to calls like this, this one included${noToo(before)}.`),
  h('button', { type: 'button', class: 'button button-quiet', onclick: onStop }, 'Stop asking'));

const lineOf = (act) => oneLine([act.verb, act.object].filter(Boolean).join(' ')) || act.tool;

// sameStart is the words with which all these calls begin.
function sameStart(acts) {
  const [first, ...rest] = acts.map((act) => lineOf(act).split(' '));
  const end = first.findIndex((word, i) => rest.some((words) => words[i] !== word));
  return first.slice(0, end < 0 ? first.length : end).join(' ');
}

// latest is what the page knows by now of these acts.
const latest = (acts) => acts.map((act) => store.epoch === act.epoch && store.acts[act.id - 1]).filter(Boolean);
const pause = (ms) => new Promise((done) => { setTimeout(done, ms); });

// tryAgain is what the person does next when the agent went on without the call.
export const tryAgain = (until, many) => [
  h('p', { class: 'card-said', role: 'status' }, h('b', {}, 'Now tell the agent: try again'), until && `${many ? 'Each works' : 'Works'} once, until ${timeOf(until)}.`),
  h('button', { type: 'button', class: 'small', onclick: (event) => copy('try again', event.currentTarget) }, 'Copy')];

// kindOf says which acts can share a card: what one rule asks again and again,
// in one folder. An unusual act stands alone, and so does one that a line cannot
// show whole: nobody says yes to what they did not see. What the agent went on
// without does not hide what it stands at now.
const kindOf = (act) => `${act.epoch} ${act.odd || !act.whole ? `act ${act.id}` : JSON.stringify([standing(act), act.rules, act.client, act.workspace, act.before?.kind])}`;

// calledBack takes a no back: a yes takes its place. When that fails it says why
// and can be pressed again.
export function calledBack(act, onDone) {
  const wrong = h('p', { class: 'answer-problem', role: 'alert' });
  const button = twice({ label: 'Say yes after all', class: 'button-quiet', 'aria-label': `Say yes after all: ${titleOf(act)}`, onDone: async () => {
    wrong.textContent = '';
    try { await give(act, true, true); } catch (error) { wrong.textContent = error.message; on(button); return; }
    noes.delete(idOf(act));
    say('You said yes');
    for (let i = 0; i < 20 && latest([act])[0]?.wait === 'no'; i++) await pause(100);
    onDone();
  } });
  return [button, wrong];
}

export class Waits {
  // onDone takes the focus when the last card with it leaves.
  constructor({ onOpen, onStop, onDone }) {
    Object.assign(this, { onOpen, onStop, onDone });
    this.cards = new Map(); this.all = false; this.wide = new Set(); this.done = 0;
    this.home = new Map(); this.rounds = new Map(); this.moved = 0; this.touched = 0;
    this.more = h('button', { type: 'button', class: 'small', onclick: () => { this.all = !this.all; this.set(this.acts, !this.all); } });
    this.box = h('ul', { class: 'cards' });
    // A press that was meant for what stood there a moment ago answers nothing,
    // and the card says so.
    this.box.addEventListener('click', (event) => { if (event.detail && performance.now() - this.moved < STILL) { event.stopPropagation(); event.preventDefault(); this.missed(event.target.closest('.card')?.querySelector('.card-end')); } }, true);
    new ResizeObserver(() => { this.moved = performance.now(); }).observe(this.box);
    addEventListener('pointerdown', () => { this.touched = performance.now(); }, true);
    this.node = h('section', { class: 'waits', 'aria-label': 'Waits for you', hidden: true }, this.box, this.more);
    setInterval(() => { if (this.acts) this.set(this.acts); for (const { acts, since } of this.cards.values()) since.textContent = sinceOf(acts); }, 10000);
  }

  // missed says for a moment that a press did not count, over the card, so that
  // nothing moves again.
  missed(end) {
    if (!end) return;
    clearTimeout(this.miss); this.over?.classList.remove('missed');
    this.over = end; end.classList.add('missed');
    say('The list just moved. Press again');
    this.miss = setTimeout(() => end.classList.remove('missed'), 2500);
  }

  // pile puts the acts together. What stands on a card stays there: a new act of
  // the same kind gets a card of its own below, so that nothing a person is about
  // to answer turns into something else. While nobody sees the page it is put in
  // order anew.
  pile(acts) {
    if (document.hidden) { this.home.clear(); this.rounds.clear(); }
    const found = new Map();
    for (const act of acts.toSorted((a, b) => weight(b) - weight(a) || b.at - a.at)) {
      const kind = kindOf(act), key = this.home.get(act.id) || `${this.rounds.get(kind) || 0} ${kind}`;
      if (found.has(key)) found.get(key).push(act); else found.set(key, [act]);
    }
    return found;
  }

  // set shows the acts that wait. A card does not change while the person
  // presses it or while their answers go out, and the one they answered stays
  // until they have read what came of it. New cards stand below the others, fewer
  // is true when the person wants only the first ones.
  set(acts, fewer) {
    this.acts = acts;
    const open = new Set(acts.map((act) => act.id)), held = new Set();
    for (const [key, card] of this.cards) {
      if (card.failed && (!card.acts.some((act) => open.has(act.id)) || latest(card.acts).some((act, i) => act.wait === 'open' && act.question !== card.acts[i].question))) this.drop(key);
      else if (card.sent) {
        // The hook can ask a second time about a call that has its answer, when
        // the files have changed. That question gets a card of its own.
        const again = new Set(latest(card.acts).filter((act) => act.wait === 'open' && act.question !== card.asked.get(act.id)).map((act) => act.id));
        if (again.size === card.acts.length) this.drop(key);
        else for (const act of card.acts) if (!again.has(act.id)) held.add(act.id);
      }
    }
    const all = this.pile(acts.filter((act) => !held.has(act.id)));
    const here = document.hidden ? [] : [...this.cards.keys()].filter((key) => all.has(key)), order = [...here, ...[...all.keys()].filter((key) => !here.includes(key))];
    const most = this.all ? order.length : fewer ? SHOWN : Math.max(SHOWN, here.length);
    // The agent stands at some of them now, so these are never behind "Show all".
    const shown = new Map(order.filter((key, i) => i < most || !fewer && standing(all.get(key)[0])).map((key) => [key, all.get(key)]));
    for (const [key, card] of this.cards) if (!card.sent && !shown.has(key)) this.drop(key);
    let place = 0;
    for (const [key, pile] of shown) {
      const round = parseInt(key, 10), kind = key.slice(key.indexOf(' ') + 1);
      this.rounds.set(kind, Math.max(this.rounds.get(kind) || 0, round + 1));
      for (const act of pile) this.home.set(act.id, key);
      const card = this.cards.get(key), mark = `${pile.map((act) => `${act.id} ${act.question} ${act.files_open}`)} ${pile[0].before?.yes || 0} ${pile[0].before?.offer} ${weight(pile[0])} ${this.wide.has(key)}`;
      if (card && (card.mark === mark || card.node.matches(':active'))) { card.place = place++; continue; }
      const next = this.make(key, pile, mark), at = card?.node.contains(document.activeElement) && document.activeElement.dataset.key;
      if (card) card.node.replaceWith(next.node); else this.box.append(next.node);
      if (at) (next.node.querySelector(`[data-key="${at}"]`) || next.node.querySelector('button')).focus({ preventScroll: true });
      next.place = place++;
      this.cards.set(key, next);
    }
    if (document.hidden) for (const key of shown.keys()) this.box.append(this.cards.get(key).node);
    this.node.hidden = this.cards.size === 0;
    this.more.hidden = all.size <= SHOWN || !this.all && shown.size === all.size;
    this.more.textContent = this.all ? 'Show fewer' : `Show all ${figure(all.size)}`;
    const top = this.box.getBoundingClientRect().top + scrollY;
    if (Math.abs(top - this.top) > 4) this.moved = performance.now();
    this.top = top;
  }

  // clear takes every card away: the acts of another journal have other numbers.
  clear() { for (const key of [...this.cards.keys()]) this.drop(key); this.wide.clear(); this.home.clear(); this.rounds.clear(); }

  drop(key) { this.cards.get(key)?.node.remove(); this.cards.delete(key); this.node.hidden = this.cards.size === 0; }

  make(key, acts, mark) {
    const [act] = acts, many = acts.length > 1, grave = graveOf(act), start = many && sameStart(acts);
    // A yes counts for the calls the person sees, never for one below the edge.
    const seen = acts.slice(0, this.wide.has(key) ? acts.length : SHOWN), rest = acts.length - seen.length;
    const since = h('span', {}, sinceOf(acts)), end = h('div', { class: 'card-end' });
    const from = [clientOf(act.client), projectOf(act) && `in ${projectOf(act)}`].filter(Boolean).join(' ');
    const said = !many ? firstWords(act) : act.before?.yes ? `${figure(acts.length)} like the ones you said yes to` : start ? [`${times(acts.length)} `.replace(/^./, (letter) => letter.toUpperCase()), h('code', { class: 'chip' }, start)] : `${count(acts.length, 'action needs', 'actions need')} your yes`;
    const about = h('p', {}, from, since, !many && act.asked && h('span', { class: 'card-asked' }, `You asked: “${oneLine(act.asked)}”`), seen.some((one) => one.files_open) && h('span', { class: 'card-files' }, notEveryFile(many)));
    const node = h('li', { class: `card ${grave ? 'card-odd' : ''} ${many ? 'card-many' : ''} ${act.whole ? '' : 'card-cut'}` },
      h('span', { class: 'card-bar', 'aria-hidden': 'true' }),
      tile('waiting', 44, grave),
      h('div', { class: 'card-what' },
        h('h2', {}, said),
        seen.map((one) => h('button', { type: 'button', class: 'card-call', 'data-key': one.id, 'aria-label': `See all about it: ${titleOf(one)}`, onclick: () => this.onOpen(one.id) }, h('code', {}, lineOf(one)))),
        rest > 0 && h('button', { type: 'button', class: 'small card-rest', 'data-key': 'rest', onclick: () => { this.wide.add(key); this.set(this.acts); } }, `and ${figure(rest)} more`),
        about),
      end);
    const card = { key, node, acts: seen, asked: new Map(seen.map((one) => [one.id, one.question])), since, about, mark, sent: false, failed: false, place: 0 };
    const whom = rest ? figure(seen.length) : seen.length === 2 ? 'both' : `all ${figure(seen.length)}`;
    put(end, act.whole ? answering(seen, (is, those, others) => this.answered(card, end, is, those, others), many ? [`No to ${whom}`, `Yes to ${whom}`] : undefined, (going) => this.send(card, going))
      : h('button', { type: 'button', class: 'button', 'data-key': 'see', onclick: () => this.onOpen(act.id) }, 'See all of it'),
      act.before?.offer && h('button', { type: 'button', class: 'small', 'data-key': 'stop', onclick: () => this.onStop(act) }, many ? 'Stop asking about these' : 'Stop asking about this'));
    return card;
  }

  // next moves the focus from an answered card to one that still asks.
  next(from) {
    const open = [...this.cards.values()].filter((card) => !card.sent).sort((a, b) => a.place - b.place)[0];
    if (open) open.node.querySelector('button').focus(); else this.stay(from);
  }

  // stay puts the focus on what became of the answer.
  stay(node) { const place = node.querySelector('.card-said'); place.tabIndex = -1; place.focus({ preventScroll: true }); }

  // send keeps a card and its acts together from the first answer on.
  send(card, going) {
    card.failed = !going;
    if (card.sent) return;
    this.cards.delete(card.key); this.wide.delete(card.key);
    card.key = `sent ${++this.done}`; card.sent = true;
    this.cards.set(card.key, card);
  }

  // busy says that the person points at the cards or at the list under them,
  // which would move away when a card leaves.
  busy() { return mouse.matches ? Boolean(document.querySelector('.waits:hover, .pinned:hover, .list:hover')) : performance.now() - this.touched < 3000; }

  // answered presses the answer into the card, says what became of it, and
  // offers what follows from it. others is how many of the card's acts got the
  // other answer before.
  async answered(card, end, yes, acts, others = 0) {
    const { node } = card, [act] = acts, many = acts.length > 1, to = others ? ` to ${figure(acts.length)}` : '';
    const inside = node.contains(document.activeElement) || document.activeElement === document.body;
    const line = h('div', { class: 'card-line' }), more = h('div', { class: 'card-more' });
    // The words change while the agent goes on, and the focus stays on them.
    const tell = (...what) => { const held = line.contains(document.activeElement); put(line, ...what); if (held) this.stay(line); };
    const show = (word, text) => tell(h('p', { class: 'card-said', role: 'status' }, h('b', {}, word), text));
    node.classList.add('card-done'); card.said = yes;
    node.querySelector('.tile').replaceWith(tile(yes ? 'allowed' : 'stopped', 44));
    card.since.remove(); // It waits no more.
    node.querySelector('.card-rest')?.remove();
    if (card.acts.length > 1) put(node.querySelector('h2'), count(card.acts.length, 'action', 'actions'), others > 0 && `, ${yes ? 'no' : 'yes'} to ${figure(others)}`); else node.querySelector('h2')?.remove();
    show(`You said ${yes ? 'yes' : 'no'}${to}`, yes ? '' : others ? `The Kernel stops ${many ? 'them' : 'it'} for 24 hours.` : `${many ? 'None of them ran' : 'It did not run'}, and the Kernel stops ${many ? 'them' : 'it'} for 24 hours.`);
    put(end, line, more);
    if (!yes && card.acts.length === 1) put(more, ...calledBack(act, () => { put(more); this.answered(card, end, true, acts); }));
    // The buttons are gone: the keyboard goes on with the next card.
    if (inside) this.next(node);
    const stays = () => this.cards.get(card.key) === card;
    if (yes) {
      const offered = call(`acts/${act.epoch}/${act.id}`).then(({ before }) => {
        if (!before?.offer || !stays()) return;
        say('The Kernel can stop asking about calls like this');
        put(more, offer(before, () => this.onStop(act)), h('button', { type: 'button', class: 'small', onclick: () => this.drop(card.key) }, 'Keep asking'));
      }).catch(() => { /* the answer stands without it */ });
      // A hook that still holds the call lets it through within a moment.
      const held = acts.some(standing);
      const went = () => latest(acts).every((one) => one.wait === 'used');
      for (let i = 0; i < (held ? 30 : 8) && !went() && stays(); i++) await pause(100);
      if (!stays()) return;
      if (!went()) {
        tell(tryAgain(latest(acts)[0]?.until, many));
        say('Now tell the agent to try again');
        while (stays() && latest(acts).some((one) => one.wait === 'yes')) await pause(500);
      }
      if (stays() && went()) {
        const through = `${many ? 'They' : 'It'} went through once, and the agent goes on.`;
        show(`You said yes${to}`, through); say(`You said yes${to}. ${through}`);
      }
      await offered;
      if (more.childElementCount) return;
    }
    const leave = () => {
      if (!stays() || card.said !== yes) return;
      const held = node.contains(document.activeElement);
      // Nor does it leave while a button asks, sends or says what went wrong.
      if (node.querySelector('.asks, button:disabled, .answer-problem:not(:empty)') || this.busy() || held && document.activeElement.matches('button')) { setTimeout(leave, 1500); return; }
      this.drop(card.key);
      if (held) this.onDone();
    };
    setTimeout(leave, 6000);
  }
}

// notEveryFile stands where the call can use a file that a yes is not bound to.
export const notEveryFile = (many) => `Your yes covers the ${many ? 'commands' : 'command'}, not every file ${many ? 'they use' : 'it uses'}.`;

// waitsNow says whether the agent still stands at the call, or went on.
export const waitsNow = (act) => (standing(act) ? `The agent has been waiting for ${agoOf(act.at)}. Say yes and it goes on.` : `The agent asked ${agoOf(act.at)} ago and went on. Say yes, then tell it to try again.`);
