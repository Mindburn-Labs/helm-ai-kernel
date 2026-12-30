// The controls that carry a person's answer, without a browser: at every moment
// the number, the state, the label and what the next press does say the same.
// Usage: node controls.mjs <folder of the page's files>
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

// A clock that moves only when the test moves it.
let now = 1_800_000_000_000, timers = [], ids = 0;
const settle = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };
globalThis.setTimeout = (fn, ms = 0) => { timers.push({ id: ++ids, at: now + ms, fn }); return ids; };
globalThis.clearTimeout = (id) => { timers = timers.filter((timer) => timer.id !== id); };
globalThis.setInterval = () => 0;
Date.now = () => now;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now } });
async function pass(ms) {
  await settle();
  for (const end = now + ms; ;) {
    const next = timers.filter((timer) => timer.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
    if (!next) { now = end; return; }
    timers.splice(timers.indexOf(next), 1);
    now = Math.max(now, next.at); next.fn(); await settle();
  }
}

// As much of a page as these controls touch.
class Node {
  constructor(tag) { Object.assign(this, { tag, kids: [], attrs: {}, on: {}, dataset: {}, style: {}, parent: null, own: '', disabled: false, offsetWidth: 90, childElementCount: 0 }); }
  get classList() {
    const all = () => (this.attrs.class || '').split(/\s+/).filter(Boolean), set = (list) => { this.attrs.class = list.join(' '); };
    return { add: (...names) => set([...new Set([...all(), ...names])]), remove: (...names) => set(all().filter((name) => !names.includes(name))), contains: (name) => all().includes(name), toggle: (name, on) => set(on ? [...new Set([...all(), name])] : all().filter((one) => one !== name)) };
  }
  setAttribute(name, value) { this.attrs[name] = String(value); if (name.startsWith('data-')) this.dataset[name.slice(5)] = String(value); }
  getAttribute(name) { return this.attrs[name] ?? null; }
  addEventListener(name, fn) { (this.on[name] ||= []).push(fn); }
  append(...kids) { for (const kid of kids) { const node = kid instanceof Node ? kid : Object.assign(new Node('#text'), { own: String(kid) }); node.remove(); node.parent = this; this.kids.push(node); } this.childElementCount = this.kids.filter((kid) => kid.tag !== '#text').length; }
  remove() { if (this.parent) { this.parent.kids = this.parent.kids.filter((kid) => kid !== this); this.parent.childElementCount = this.parent.kids.filter((kid) => kid.tag !== '#text').length; this.parent = null; } }
  replaceChildren(...kids) { for (const kid of [...this.kids]) kid.remove(); this.append(...kids); }
  replaceWith(node) { const { parent } = this, at = parent.kids.indexOf(this); node.remove(); parent.kids[at] = node; node.parent = parent; this.parent = null; }
  get textContent() { return this.own + this.kids.map((kid) => kid.textContent).join(''); }
  set textContent(text) { for (const kid of [...this.kids]) kid.remove(); this.own = ''; if (text) this.append(text); }
  contains(node) { for (let at = node; at; at = at.parent) if (at === this) return true; return false; }
  matches(selector) {
    return selector.split(',').some((one) => {
      const [, tag, names, state] = /^\s*([\w-]*)((?:\.[\w-]+)*)(:[\w-]+(?:\(:empty\))?)?\s*$/.exec(one) || [];
      if (tag === undefined || !tag && !names && !state || state && state !== ':disabled' && state !== ':not(:empty)') return false;
      return (!tag || tag === this.tag) && names.split('.').filter(Boolean).every((name) => this.classList.contains(name)) && (state !== ':disabled' || this.disabled) && (state !== ':not(:empty)' || this.kids.length > 0);
    });
  }
  querySelectorAll(selector) { return this.kids.flatMap((kid) => [...(kid.matches(selector) ? [kid] : []), ...kid.querySelectorAll(selector)]); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  getBoundingClientRect() { return { top: 0 }; }
  focus() { document.activeElement = this; }
  press() { if (!this.disabled) for (const fn of this.on.click || []) fn({ currentTarget: this }); }
  get parentElement() { return this.parent; }
  get isConnected() { return body.contains(this); }
  closest(selector) { for (let at = this; at; at = at.parent) if (at.matches(selector)) return at; return null; }
}
// What a real button keeps as a string or a flag, and what cannot be set at all:
// a method put there is lost without a word, as in a browser.
class Button extends Node {
  #own = {};
  static {
    for (const name of ['name', 'type', 'value', 'title', 'id', 'lang', 'dir', 'formAction', 'formMethod', 'formTarget', 'popoverTargetAction', 'accessKey', 'slot', 'className', 'nonce', 'role', 'ariaLabel', 'innerText', 'outerText'])
      Object.defineProperty(Button.prototype, name, { get() { return this.#own[name] ?? ''; }, set(value) { this.#own[name] = String(value); } });
    for (const name of ['hidden', 'inert', 'draggable', 'autofocus', 'spellcheck', 'translate', 'formNoValidate'])
      Object.defineProperty(Button.prototype, name, { get() { return this.#own[name] ?? false; }, set(value) { this.#own[name] = Boolean(value); } });
    for (const name of ['form', 'labels', 'validity', 'validationMessage', 'willValidate', 'children', 'attributes'])
      Object.defineProperty(Button.prototype, name, { get() { return null; }, set() {} });
  }
}
const body = new Node('body');
globalThis.document = { body, activeElement: body, hidden: false, createElement: (tag) => (tag === 'button' ? new Button(tag) : new Node(tag)), createElementNS: (_, tag) => new Node(tag), getElementById: () => new Node('div'), querySelector: (selector) => body.querySelector(selector) };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {} });
globalThis.ResizeObserver = class { observe() {} };
const heard = {}; // what the page listens for on its window
globalThis.addEventListener = (name, fn) => { (heard[name] ||= []).push(fn); };
globalThis.scrollY = 0;
globalThis.sessionStorage = { getItem: () => 'key' };
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText: async () => {} } } });

// The console on the other side. An answer is taken, refused, lost on the way
// there, lost on the way back, or not sent yet.
const sent = [], waits = [];
let answers = () => 'taken';
globalThis.fetch = async (path, { body: text }) => {
  const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
  if (!path.endsWith('/answer')) return reply(200, {});
  const asked = JSON.parse(text), how = answers(asked);
  sent.push([asked.act, asked.yes]);
  if (how === 'held') await new Promise((go) => { waits.push(go); });
  if (typeof how === 'object') return reply(409, how);
  // As the console does: a no holds against every yes that does not say that it takes the no back.
  if (asked.yes && !asked.after_no && store.acts[asked.act - 1].wait === 'no') return reply(409, { error: 'said_no', text: 'You said no to this call.' });
  if (how !== 'lost') store.acts[asked.act - 1] = { ...store.acts[asked.act - 1], wait: asked.yes ? 'yes' : 'no' };
  if (how === 'lost' || how === 'unheard') throw new TypeError('Failed to fetch');
  return reply(200, {});
};

const from = (name) => import(new URL(name, pathToFileURL(`${process.argv[2]}/`)));
const { answering, calledBack, Waits } = await from('ask.js');
const { copy, twice: twicePressed } = await from('dom.js');
const { store } = await from('store.js');
const { outcomeOf } = await from('words.js');
const { Sheet } = await from('act.js');

let journals = 0;
function acts(count, wait = 'open') {
  store.epoch = ++journals; body.replaceChildren(); document.activeElement = body; sent.length = 0; waits.length = 0; answers = () => 'taken'; timers = [];
  store.acts = Array.from({ length: count }, (_, i) => ({ id: i + 1, epoch: store.epoch, wait, whole: true, tool: 'Bash', verb: '', object: `deploy ${i + 1}`, client: 'claude-code', outcome: 'WAITING', at: now, until: now + 3_600_000, answered: now, rules: ['r'], seq: i + 1 }));
  return [...store.acts];
}
const buttons = (node) => node.querySelectorAll('button');
const button = (node, words) => { const found = buttons(node).find((one) => one.textContent.includes(words)); assert.ok(found, `no button "${words}" among ${buttons(node).map((one) => `"${one.textContent}"`)}`); return found; };
const twice = async (one) => { one.press(); await pass(400); one.press(); await settle(); };

const checks = {
  async 'one answer goes out, whatever is pressed beside it'() {
    const node = answering(acts(1));
    const [no, yes] = buttons(node);
    answers = () => 'held';
    yes.press(); await pass(400);
    no.press(); await settle();
    yes.press(); await pass(400); yes.press(); await settle();
    assert.deepEqual(sent, [[1, false]]);
    assert.ok(no.disabled && yes.disabled, 'a button can be pressed while an answer is on its way');
    assert.equal(yes.textContent, 'Yes, once', 'the yes still asks for a second press');
  },
  async 'a button that asks for a second press has that name too'() {
    const [, yes] = buttons(answering(acts(1))), name = yes.getAttribute('aria-label');
    yes.press();
    assert.equal(yes.textContent, 'Press again'); assert.match(yes.getAttribute('aria-label'), /^Press again/);
    await pass(5000);
    assert.equal(yes.textContent, 'Yes, once'); assert.equal(yes.getAttribute('aria-label'), name);
    yes.press(); await settle();
    assert.deepEqual(sent, [], 'one press after the time was over sent a yes');
  },
  async 'after a part of the answers the buttons count what is left'() {
    const all = acts(5), done = [], node = answering(all, (yes, those) => done.push([yes, those.map((act) => act.id)]), ['No to all 5', 'Yes to all 5']);
    answers = ({ act }) => (act === 3 ? 'lost' : 'taken');
    await twice(button(node, 'Yes to')); await pass(6000);
    assert.match(node.textContent, /2 of 5 answered/);
    const [no, yes] = buttons(node);
    assert.deepEqual([no.textContent, yes.textContent], ['No to 3', 'Yes to 3']);
    assert.match(no.getAttribute('aria-label'), /deploy 3, deploy 4, deploy 5$/);
    assert.doesNotMatch(no.getAttribute('aria-label'), /deploy 1/);
    answers = () => 'taken'; sent.length = 0;
    no.press(); await settle();
    assert.deepEqual(sent, [[3, false], [4, false], [5, false]]);
    assert.deepEqual(done, [[false, [3, 4, 5]]], 'the answer names calls that had another one');
  },
  async 'what a button can do is still there once it is a real button'() {
    const one = twicePressed({ label: 'Yes', onDone() {} });
    for (const name of ['rest', 'relabel']) assert.equal(typeof one[name], 'function', `a button has its own "${name}"`);
  },
  async 'after a refused no both buttons can be pressed again'() {
    const node = answering(acts(2), undefined, ['No to both', 'Yes to both']);
    answers = ({ act }) => (act === 2 ? { error: 'not_checked', text: 'Try again in a moment.' } : 'taken');
    button(node, 'No').press(); await settle();
    assert.match(node.textContent, /1 of 2 answered\. Try again in a moment/);
    const [no, yes] = buttons(node);
    assert.deepEqual([no.textContent, no.disabled, yes.textContent, yes.disabled], ['No', false, 'Yes, once', false]);
    answers = () => 'taken'; no.press(); await settle();
    assert.deepEqual(sent.at(-1), [2, false]);
  },
  async 'a no wins over a yes that was begun in another place, however slow the answers are'() {
    for (const slow of [0, 60, 400]) {
      const all = acts(1), card = answering(all), panel = answering(all);
      body.replaceChildren(card, panel);
      const [, yes] = buttons(card), [no] = buttons(panel);
      yes.press(); await pass(600);
      answers = () => (slow ? 'held' : 'taken');
      no.press(); await pass(20);
      assert.equal(yes.textContent, 'Yes, once', 'the yes still asks for its second press');
      if (slow) assert.ok(yes.disabled, 'the yes can be pressed while the no is on its way');
      yes.press(); await pass(slow); waits.shift()?.(); await settle();
      answers = () => 'taken';
      await twice(yes); await pass(6000);
      assert.deepEqual(sent, [[1, false]], `answers ${slow} ms slow`);
      assert.equal(store.acts[0].wait, 'no');
    }
  },
  async 'a no that fails gives the other buttons back'() {
    const all = acts(1), card = answering(all), panel = answering(all);
    body.replaceChildren(card, panel);
    answers = () => ({ error: 'not_checked', text: 'Try again in a moment.' });
    buttons(panel)[0].press(); await settle();
    assert.ok([...buttons(card), ...buttons(panel)].every((one) => !one.disabled));
    answers = () => 'taken'; await twice(buttons(card)[1]);
    assert.deepEqual(sent.at(-1), [1, true]);
  },
  async 'a yes to many leaves out the one that got a no meanwhile'() {
    const all = acts(3), done = [], group = answering(all, (yes, those, others) => done.push([yes, those.map((act) => act.id), others]), ['No to all 3', 'Yes to all 3']), panel = answering([all[2]]);
    body.replaceChildren(group, panel);
    answers = () => 'held';
    await twice(button(group, 'Yes to')); await pass(100);
    buttons(panel)[0].press(); await settle();
    for (let i = 0; i < 6; i++) { waits.shift()?.(); await settle(); }
    assert.deepEqual(sent.filter(([act]) => act === 3), [[3, false]], 'the call with a no got a yes too');
    assert.deepEqual(done, [[true, [1, 2], 1]]);
  },
  async 'a yes in a window that does not know of the no yet is no yes'() {
    const all = acts(1), done = [], node = answering(all, (yes, those, others) => done.push([yes, those.length, others]));
    store.acts[0] = { ...store.acts[0], wait: 'no' };
    await twice(buttons(node)[1]); await settle();
    assert.equal(store.acts[0].wait, 'no'); assert.deepEqual(done, [[false, 1, 0]]);
  },
  async 'a no can be taken back, and then it is a yes'() {
    const [act] = acts(1), card = answering([act]);
    body.replaceChildren(card); buttons(card)[0].press(); await settle();
    const [again] = calledBack(act, () => {});
    await twice(again); await pass(100);
    assert.deepEqual(sent, [[1, false], [1, true]]); assert.equal(store.acts[0].wait, 'yes');
  },
  async 'the keyboard stays where the answer was given'() {
    const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
    body.replaceChildren(list.node); list.set(acts(1));
    const yes = button(list.node, 'Yes'); yes.focus();
    await twice(yes); await pass(3500);
    assert.ok(document.activeElement !== body && list.node.contains(document.activeElement), 'the focus is lost after a yes');
    const failing = answering(acts(1)); body.replaceChildren(failing);
    answers = () => 'lost'; buttons(failing)[1].focus();
    await twice(buttons(failing)[1]); await pass(6000);
    assert.equal(document.activeElement, buttons(failing)[1], 'the focus does not come back to the button');
  },
  async 'a card says where a yes does not cover every file'() {
    const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} }), said = () => list.node.querySelector('.card-files')?.textContent;
    body.replaceChildren(list.node); list.set(acts(1));
    assert.equal(said(), undefined);
    store.acts[0].files_open = true; list.set([...store.acts]);
    assert.equal(said(), 'Your yes covers the command, not every file it uses.');
  },
  async 'a press that does not count says so'() {
    const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
    body.replaceChildren(list.node); list.set(acts(1)); list.moved = now;
    const no = button(list.node, 'No'); let stopped = 0;
    for (const fn of list.box.on.click) fn({ detail: 1, target: no, stopPropagation() { stopped++; }, preventDefault() {} });
    assert.equal(stopped, 1); assert.ok(list.node.querySelector('.missed'), 'nothing shows that the press did not count');
    await pass(2600); assert.ok(!list.node.querySelector('.missed'));
  },
  async 'a call that nobody can say yes to can still get a no'() {
    const node = answering(acts(1));
    answers = ({ yes }) => (yes ? { error: 'not_sound', text: 'The record of this call is not sound.' } : 'taken');
    await twice(button(node, 'Yes'));
    const [no] = buttons(node);
    assert.ok(!no.disabled, 'the no stays switched off');
    no.press(); await settle();
    assert.deepEqual(sent.at(-1), [1, false]);
    assert.doesNotMatch(node.textContent, /not sound/, 'an old error stays beside a new answer');
  },
  async 'an answer that arrived counts, also when its reply was lost'() {
    const done = [], node = answering(acts(1), (yes) => done.push(yes));
    answers = () => 'unheard';
    await twice(button(node, 'Yes')); await pass(6000);
    assert.deepEqual(done, [true]);
    assert.deepEqual(sent, [[1, true]]);
  },
  async 'an answer that did not arrive says so and can be given again'() {
    const node = answering(acts(1));
    answers = () => 'lost';
    await twice(button(node, 'Yes')); await pass(6000);
    assert.match(node.textContent, /The console did not answer/); assert.doesNotMatch(node.textContent, /Failed to fetch/);
    assert.ok(buttons(node).every((one) => !one.disabled));
  },
  async 'a no that was taken back is a yes, also when the reply was lost'() {
    const [act] = acts(1, 'no'); let done = 0;
    const [again] = calledBack(act, () => { done++; });
    answers = () => 'unheard';
    await twice(again); await pass(6000);
    assert.equal(done, 1);
  },
  async 'a no that could not be taken back can be pressed again'() {
    const [act] = acts(1, 'no'); let done = 0;
    const [again, wrong] = calledBack(act, () => { done++; });
    answers = () => 'lost';
    await twice(again); await pass(6000);
    assert.match(wrong.textContent, /The console did not answer/); assert.ok(!again.disabled); assert.equal(again.textContent, 'Say yes after all');
    answers = () => 'taken';
    await twice(again); await pass(100);
    assert.equal(done, 1); assert.equal(wrong.textContent, '');
  },
  async 'a card does not leave while its button asks or its answer is on the way'() {
    const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
    body.replaceChildren(list.node);
    list.set(acts(1));
    button(list.node, 'No').press(); await pass(4000);
    document.activeElement = body;
    const again = button(list.node, 'Say yes after all');
    again.press(); await pass(4000);
    assert.equal(again.textContent, 'Press again'); assert.ok(list.node.contains(again), 'the card left under the finger');
    answers = () => 'held';
    again.press(); await pass(9000);
    assert.ok(list.node.contains(again), 'the card left with its answer on the way');
    waits.shift()(); await pass(100);
    assert.match(list.node.textContent, /You said yes/); assert.doesNotMatch(list.node.textContent, /You said no/);
  },
  async 'a card with two answers names both'() {
    const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
    body.replaceChildren(list.node);
    list.set(acts(3));
    answers = ({ act }) => (act === 2 ? 'lost' : 'taken');
    await twice(button(list.node, 'Yes to all 3')); await pass(6000);
    answers = () => 'taken';
    button(list.node, 'No to').press(); await pass(100);
    assert.match(list.node.textContent, /You said no to 2/); assert.match(list.node.textContent, /yes to 1/);
    assert.doesNotMatch(list.node.textContent, /None of them ran/);
  },
  async 'after a yes the card says who said it'() {
    for (const [count, press, went] of [[1, 'Yes', 'It'], [2, 'Yes to both', 'They']]) {
      const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
      body.replaceChildren(list.node); list.set(acts(count));
      await twice(button(list.node, press));
      store.acts = store.acts.map((act) => ({ ...act, wait: 'used' })); await pass(1000);
      const { textContent } = list.node.querySelector('.card-said');
      assert.equal(textContent, `You said yes${went} went through once, and the agent goes on.`);
    }
  },
  // The hook asks a second time in the name of the same call when its script has
  // changed since the person saw it. That question is a new card with buttons.
  async 'a second question about the same call can be answered'() {
    for (const seen of [1500, 5000]) { // while the first yes is still followed, and after "try again"
      const list = new Waits({ onOpen() {}, onStop() {}, onDone() {} });
      body.replaceChildren(list.node);
      acts(1); body.replaceChildren(list.node);
      store.acts[0] = { ...store.acts[0], question: 'q1', held: now + 60_000 }; list.set([...store.acts]);
      await twice(button(list.node, 'Yes')); assert.equal(store.acts[0].wait, 'yes');
      list.set([]); await pass(seen);
      store.acts[0] = { ...store.acts[0], wait: 'open', question: 'q2', held: now + 60_000 }; list.set([...store.acts]); await settle();
      assert.doesNotMatch(list.node.textContent, /You said yes|try again/, 'the answer to the first question still stands there');
      sent.length = 0;
      await pass(1000);
      await twice(button(list.node, 'Yes'));
      assert.deepEqual(sent, [[1, true]]);
      store.acts[0] = { ...store.acts[0], wait: 'used' }; list.set([]); await pass(4000);
      assert.match(list.node.textContent, /It went through once/);
    }
  },
  async 'the panel of an open question shows no answer to an earlier one'() {
    const sheet = new Sheet({ onClose() {}, onStep() {}, onRule() {}, onRules() {}, onStop() {} });
    await sheet.show(acts(1, 'yes')[0]); await settle();
    assert.match(sheet.node.textContent, /You said/);
    await sheet.show(acts(1)[0]); await settle();
    assert.doesNotMatch(sheet.node.textContent, /You said/);
  },
  async 'what went through says who decided'() {
    const said = (act) => { const { word, says } = outcomeOf({ outcome: 'ALLOWED', ...act }); return `${word}. ${says}`; };
    assert.equal(said({ rules: ['r'], yes: true }), 'You said yes. It went through, once.');
    assert.equal(said({ rules: ['r'] }), 'Allowed. Your rule allows it.');
    assert.equal(said({}), 'Allowed. The Kernel allowed it.');
  },
  async 'an answer does not bring back a panel the person has left'() {
    const all = acts(2, 'no');
    const sheet = new Sheet({ onClose() {}, onStep() {}, onRule() {}, onRules() {}, onStop() {} });
    await sheet.show(all[0]); await settle();
    answers = () => 'held';
    await twice(button(sheet.node, 'Say yes after all'));
    sheet.hide(); waits.shift()(); await pass(3000);
    assert.equal(sheet.id, 0, 'the closed panel opened again');
  },
  async 'a button that copies gets its own name back after two presses'() {
    const one = new Node('button'); one.textContent = 'Copy';
    copy('x', one); await pass(500); copy('x', one); await settle();
    assert.equal(one.textContent, 'Copied');
    await pass(3000);
    assert.equal(one.textContent, 'Copy');
  },
  // The address is anybody's text, and every object has names of its own such
  // as "constructor". None of those is a filter. This one opens the whole page,
  // so it stands last.
  async 'a filter in the address that the list does not have shows everything'() {
    const inherited = ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty'];
    const { matching } = await from('list.js');
    const [act] = acts(1);
    for (const show of inherited) assert.equal(Boolean(matching(show, '')(act)), true, `?show=${show}`);

    Object.assign(Node.prototype, {
      getContext: () => ({}),
      removeAttribute(name) { delete this.attrs[name]; },
      prepend(...kids) { const rest = [...this.kids]; this.replaceChildren(...kids, ...rest); },
    });
    Object.defineProperty(Node.prototype, 'children', { get() { return this.kids; }, configurable: true });
    Object.assign(document, { documentElement: new Node('html'), querySelector: (selector) => body.querySelector(selector) || new Node('a') });
    Object.assign(globalThis, { window: {}, requestAnimationFrame: () => 0, cancelAnimationFrame() {}, devicePixelRatio: 1, innerHeight: 768, scrollTo() {}, scrollBy() {}, getComputedStyle: () => ({ getPropertyValue: () => '' }), history: { pushState() {}, replaceState() {} }, location: { pathname: '/', search: '', hash: '' } });
    const { know } = await from('store.js');
    const app = new Node('div');
    document.getElementById = () => app;
    sessionStorage.getItem = () => null; // no key, so the page asks the console for nothing
    body.replaceChildren(app);
    let opened = 0;
    const pressed = () => app.querySelectorAll('.shows').flatMap((group) => (group.getAttribute('aria-label') === 'Which actions' ? buttons(group) : []))
      .filter((tab) => tab.getAttribute('aria-pressed') === 'true').map((tab) => tab.textContent.replace(/\d+$/, ''));
    async function open(search) {
      delete heard.popstate;
      location.search = search;
      await from(`app.js?${++opened}`);
      Object.assign(store, { link: 'live', loaded: true, state: { opened: 0 }, line: store.acts });
      know({ opened });
    }
    for (const show of inherited) {
      await open(`?show=${show}`);
      assert.deepEqual(pressed(), ['All'], `opened with ?show=${show}`);
    }
    await open('?show=waiting');
    assert.deepEqual(pressed(), ['Waiting']);
    for (const show of inherited) {
      location.search = `?show=${show}`;
      for (const back of heard.popstate) back();
      assert.deepEqual(pressed(), ['All'], `back to ?show=${show}`);
    }
  },
};

let failed = 0;
for (const [name, check] of Object.entries(checks)) {
  try { await check(); console.log(`ok ${name}`); } catch (error) { failed++; console.log(`FAIL ${name}: ${error.message.split('\n').slice(0, 6).join(' ')}`); }
}
process.exit(failed ? 1 : 0);
