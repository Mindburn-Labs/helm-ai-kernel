// The person's rules: one sentence, what the Kernel makes of it, what it would
// have done to the calls already recorded, and a button to turn it on.
import { calm, h, icon, meaningOf, put, ruleOf, say, shortOf, twice } from './dom.js';
import { call, know, store } from './store.js';
import { tryAgain } from './ask.js';
import { tile } from './tile.js';
import { count, figure, oddOf, outcomeOf, stampOf, times, titleOf } from './words.js';

const kinds = {
  never: { word: 'Never', look: 'stopped', did: 'would have been stopped', turn: 'Turn on' },
  ask: { word: 'Ask me', look: 'waiting', did: 'would have waited for you', turn: 'Turn on' },
  allow: { word: 'Allow', look: 'allowed', did: 'would have run', turn: 'Allow this' },
};
const lookOutcome = { never: 'DENIED', ask: 'WAITING', allow: 'ALLOWED' };
const starters = ['Never push to main', 'Ask me before anything is published', 'Never read my secrets'];
const SHOWN = 5;
const fields = { args_all: 'With all of', args_any: 'With one of', hosts: 'Address', paths: 'File', workspaces: 'Project' };

const capital = (text) => text[0].toUpperCase() + text.slice(1);
// inSight brings what was just opened above the bar that stays at the bottom.
const inSight = (node) => { if (node.open) (node.lastElementChild || node).scrollIntoView({ block: 'nearest', behavior: calm.matches ? 'auto' : 'smooth' }); };
const saidOf = (rule) => rule.meaning.map((part) => part.text).join('');

const kept = (name, value) => { try { if (value === undefined) return sessionStorage.getItem(name) || ''; sessionStorage.setItem(name, value); } catch { /* kept as long as the page */ } return value || ''; };

export class Rules {
  // onTrial gets the acts as they would look under the draft, or null.
  constructor({ onTrial, onAct }) {
    Object.assign(this, { onTrial, onAct });
    this.on = null; this.judged = null; this.models = []; this.key = '';
    this.field = h('textarea', { id: 'rule', class: 'say-field', rows: 1, 'aria-label': 'Your rule, in a sentence', placeholder: 'For example: never push to main', spellcheck: 'false', autocomplete: 'off', maxlength: 600,
      oninput: () => { this.widen([]); this.fit(); kept('helm-rule', this.field.value); this.plain ? this.draftSoon() : this.wait(); },
      onkeydown: (event) => { if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); this.draft(); } } });
    this.field.value = kept('helm-rule');
    this.by = h('select', { class: 'by-select', 'aria-label': 'Who reads the sentence', onchange: () => this.choose() });
    this.ask = h('button', { type: 'button', class: 'button', onclick: () => (this.asking ? this.asking.abort() : this.draft()) }, 'Draft it');
    this.goes = h('p', { class: 'quiet by-goes' });
    this.server = {
      base: h('input', { type: 'url', placeholder: 'https://…/v1', autocomplete: 'off', spellcheck: 'false',
        // A key belongs to the address it was typed for.
        oninput: () => { this.server.key.value = ''; this.server.model.value = ''; this.server.names.replaceChildren(); }, onchange: () => this.list() }),
      key: h('input', { type: 'password', autocomplete: 'off', onchange: () => this.list() }),
      model: h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', list: 'server-models' }),
      names: h('datalist', { id: 'server-models' }),
    };
    this.serverBox = h('div', { class: 'server' },
      h('label', {}, 'Address', this.server.base), h('label', {}, 'Key', this.server.key), h('label', {}, 'Model', this.server.model), this.server.names,
      h('p', { class: 'quiet' }, 'Any server that speaks the OpenAI format. The key stays in this page until you close it.'));
    this.ideas = h('ul', { class: 'ideas' });
    this.widths = h('div', { class: 'shows widths', role: 'group', 'aria-label': 'How wide the rule is', hidden: true });
    this.top = h('div', { class: 'say' }, h('h1', {}, 'Write a rule for your agents'), this.field, this.widths, this.ideas,
      h('div', { class: 'say-bar' }, h('label', { class: 'by' }, h('span', {}, 'Read by'), this.by, icon('down')), this.ask, this.goes), this.serverBox);
    this.result = h('section', { class: 'draft', 'aria-label': 'The draft' });
    this.list_ = h('section', { class: 'on-now', 'aria-label': 'Rules that are on' });
    this.fillModels();
  }

  // open readies the page, with a draft that was made of an act, if there is one.
  async open(judged) {
    this.widen([]);
    this.given = new Set([judged?.words, ...(judged?.widths || [])]);
    if (judged) { const words = judged.instead ? '' : judged.words; this.field.value = words; kept('helm-rule', words); }
    this.fit();
    this.load();
    call('models').then(({ models }) => { this.models = models; this.fillModels(); if (this.judged && !this.judged.rule) this.show(this.judged); }).catch(() => {});
    if (judged) { this.widen(judged.widths || [], judged.words); this.show(judged); }
    else if (this.field.value.trim() && this.plain) this.draft(); else this.clear();
  }

  // widen offers the sentences about the same act, from the widest to the very call.
  widen(widths, words) {
    this.widths.hidden = widths.length < 2;
    put(this.widths, widths.map((said) => h('button', { type: 'button', 'aria-pressed': String(said === words), onclick: () => { this.widen(widths, said); this.write(said, true); }, title: said.replaceAll('`', '') }, said.replaceAll('`', '').replace(/ \/\S+(?=\/[^/\s]+\/[^/\s]+$)/, ' …'))));
  }

  // suggest names what ran on this computer without a rule.
  suggest() {
    const on = new Set(this.on?.rules.map((rule) => rule.words));
    const ideas = this.on?.ideas?.length ? this.on.ideas : starters.filter((words) => !on.has(words)).map((words) => ({ words }));
    put(this.ideas, ideas.map(({ words, acts }) => h('li', {}, h('button', { type: 'button', class: 'idea', onclick: () => this.write(words) }, words, acts && h('span', {}, `seen ${times(acts)}`)))));
  }

  write(words, stay) { if (!stay) this.widen([]); this.field.value = words; kept('helm-rule', words); this.fit(); this.field.focus({ preventScroll: true }); this.draft(); }
  fit() { this.field.style.height = 'auto'; this.field.style.height = `${this.field.scrollHeight}px`; }

  // ——— who reads the sentence
  get choice() { return this.options?.[this.by.value]; }
  get plain() { return !this.choice?.way; }

  fillModels() {
    const chosen = kept('helm-reader') || 'words';
    this.options = { words: {} };
    const here = [], signed = [];
    for (const model of this.models) {
      if (model.way === 'server') for (const name of model.models) { const id = `${model.base} ${name}`; this.options[id] = { way: 'server', base: model.base, model: name, title: 'a model on this computer', here: true }; here.push(h('option', { value: id }, `${name}, ${model.name}`)); }
      else { this.options[model.way] = { way: model.way, title: model.name }; signed.push(h('option', { value: model.way }, model.name)); }
    }
    this.options.other = { way: 'server', other: true, title: 'your server' };
    this.by.replaceChildren(h('option', { value: 'words' }, 'The Kernel, no AI'),
      ...(here.length ? [h('optgroup', { label: 'Models on this computer' }, here)] : []),
      ...(signed.length ? [h('optgroup', { label: 'Agents you are signed in to' }, signed)] : []),
      h('optgroup', { label: 'Elsewhere' }, h('option', { value: 'other' }, 'Another model…')));
    this.by.value = chosen in this.options ? chosen : 'words';
    this.showReader();
  }

  choose() { kept('helm-reader', this.by.value); this.showReader(); this.plain && this.field.value.trim() ? this.draft() : this.wait(); }

  showReader() {
    const { way, here, other, title } = this.choice || {};
    this.ask.hidden = !way; this.serverBox.hidden = !other;
    this.goes.replaceChildren(!way ? '' : here ? 'Nothing leaves this computer.' : `${capital(title)} gets this sentence and the names of your programs and tools.`);
  }

  async list() {
    if (!this.server.base.value) return;
    try {
      const { models } = await call('models/list', { base: this.server.base.value, key: this.server.key.value });
      this.server.names.replaceChildren(...models.map((name) => h('option', { value: name })));
      if (!this.server.model.value && models.length === 1) this.server.model.value = models[0];
    } catch { /* the draft says what is wrong */ }
  }

  // ——— the draft
  draftSoon() { clearTimeout(this.soon); this.typed = performance.now(); this.soon = setTimeout(() => this.draft(), 140); }

  // wait shows that the draft on the page is not of this sentence.
  wait() { this.asking?.abort(); if (this.judged) { this.judged = null; this.clear(); } }

  clear(problem) {
    this.asking = null; this.judged = null; this.onTrial(null);
    this.ask.replaceChildren('Draft it');
    this.ideas.hidden = Boolean(this.field.value.trim());
    put(this.result, problem && h('p', { class: 'draft-problem' }, problem));
    if (problem) say(problem);
  }

  async draft(rule) {
    clearTimeout(this.soon);
    this.asking?.abort();
    const words = this.field.value.trim();
    if (!words) { this.clear(); return; }
    const asking = this.asking = new AbortController();
    const by = this.plain || rule ? undefined : this.choice.other
      ? { way: 'server', base: this.server.base.value, model: this.server.model.value, key: this.server.key.value }
      : { way: this.choice.way, base: this.choice.base || '', model: this.choice.model || '' };
    let ticking;
    if (by) {
      this.clear(); this.asking = asking;
      this.ask.replaceChildren('Stop');
      const from = performance.now(), name = this.choice.title;
      const tick = () => put(this.result, h('p', { class: 'draft-wait' }, `${capital(name)} is reading. ${Math.round((performance.now() - from) / 1000)} s`));
      tick(); say(`${capital(name)} is reading`); ticking = setInterval(tick, 1000);
    } else if (!this.judged) {
      ticking = setTimeout(() => put(this.result, h('p', { class: 'draft-wait' }, store.journal?.checked ? `Trying it on ${count(store.acts.length, 'action', 'actions')}.` : 'Checking the log first.')), 350);
    }
    try {
      const judged = await call(rule ? 'rules/try' : 'rules/draft', rule || { words, by }, asking.signal);
      if (this.asking !== asking) return;
      // Half a sentence is not a mistake: nothing is said about it before the person stops typing.
      for (let left; !judged.rule && !by && (left = (this.typed || 0) + 900 - performance.now()) > 0;) {
        clearTimeout(ticking);
        if (this.judged?.rule) { this.clear(); this.asking = asking; }
        await new Promise((done) => { setTimeout(done, left); });
        if (this.asking !== asking) return;
      }
      this.asking = null;
      // What was not understood of the sentence stays true while the rule is changed by hand.
      if (rule) { judged.unsure = this.judged?.unsure || []; judged.notes = this.judged?.notes || []; }
      this.show(judged);
    } catch (error) {
      if (this.asking === asking) this.clear(error.name === 'AbortError' ? '' : error.message);
    } finally {
      clearInterval(ticking);
      if (!this.asking) this.ask.replaceChildren('Draft it');
    }
  }

  change(edit) {
    const rule = structuredClone(this.judged.rule);
    edit(rule);
    rule.any = rule.any.filter((match) => match.program || match.tool || match.hosts.length || match.paths.length);
    if (rule.any.length) this.draft(rule);
  }

  // readers offers one model on this computer and one agent the person is signed
  // in to, as far as they are there, to read what HELM by itself did not.
  readers() {
    const ready = Object.entries(this.options).filter(([, { way, other }]) => way && !other);
    return h('div', { class: 'readers' }, [ready.find(([, { here }]) => here), ready.find(([, { here }]) => !here)].filter(Boolean).map(([id, { title, here }]) => h('button', { type: 'button', class: 'button button-quiet', onclick: () => { this.by.value = id; this.choose(); this.draft(); } },
      h('span', {}, `Let ${title} read it`, h('small', {}, here ? 'nothing leaves this computer' : 'it gets this sentence and the names of your programs')))));
  }

  show(judged) {
    this.judged = judged; this.ideas.hidden = true;
    const { rule, instead } = judged, kind = rule && (instead ? { ...kinds.allow, did: 'would have run without asking' } : kinds[rule.kind]);
    if (!rule) {
      this.onTrial(null);
      put(this.result, h('div', {}, h('p', { class: 'draft-problem' }, judged.foreign ? 'The Kernel by itself reads English only.' : judged.question || judged.problem || 'No program, address or file found in this sentence.'),
        !judged.problem && !judged.foreign && !judged.question && h('p', { class: 'draft-hint' }, 'Name one, like ', h('code', { class: 'chip' }, 'git push'), '.'),
        !judged.problem && this.plain && this.readers()));
      this.tell([...this.result.querySelectorAll('p')].map((node) => node.textContent).join(' '));
      return;
    }
    if (this.said?.of !== this.field.value) this.said = { of: this.field.value, kind: rule.kind, words: rule.words };
    const hits = judged.trial.hits, changed = hits.filter((hit) => hit.changes);
    if (judged.trial.epoch === store.epoch) this.onTrial(new Map(changed.map((hit) => [hit.act, instead ? 'ALLOWED' : lookOutcome[rule.kind]])));
    const focus = document.activeElement?.dataset?.focus;
    put(this.result, h('div', { class: 'draft-rule' },
      judged.widens && h('p', { class: 'widens' }, icon('open', 22), instead ? 'The Kernel stops asking you about these.' : 'This gives agents more freedom.'),
      h('div', { class: judged.meaning.filter((part) => part.code).length > 9 ? 'meaning meaning-long' : 'meaning' }, meaningOf(judged.meaning, { open: this.waysOpen, ontoggle: (event) => { if (this.waysOpen === event.target.open) return; this.waysOpen = event.target.open; inSight(event.target); } })),
      !judged.kind_given && h('p', { class: 'quiet' }, 'You did not say whether to stop it, so the Kernel asks you.'),
      judged.unsure.length > 0 && h('p', { class: 'unsure' }, icon('unknown', 22), h('span', {}, 'Not in the rule: ', judged.unsure.map((words, i) => [i > 0 && ', ', `“${words}”`]))),
      judged.notes.map((note) => h('p', { class: 'unsure' }, icon('unknown', 22), h('span', {}, note))),
      !instead && this.parts(rule),
      judged.around.filter((way) => way.also).map((way) => h('p', { class: 'gap' }, icon('unknown', 22), h('span', {}, h('code', { class: 'chip' }, way.call), ' gets past this rule'),
        h('button', { type: 'button', class: 'small', 'data-focus': `also ${way.call}`, onclick: () => this.change((next) => { next.any.push(...way.also); }) }, rule.kind === 'ask' ? 'Ask about merges too' : 'Stop merges too'))),
      h('div', { class: 'decide' },
        !instead && h('div', { class: 'shows kinds', role: 'group', 'aria-label': 'What happens to these calls' }, Object.entries(kinds).map(([name, { word }]) =>
          h('button', { type: 'button', 'data-focus': `kind ${name}`, 'aria-pressed': String(rule.kind === name), onclick: () => this.change((next) => { next.kind = name; next.words = name === this.said.kind ? this.said.words : ''; }) /* a rule never quotes the person saying the opposite */ }, word))),
        judged.on ? h('p', { class: 'is-on' }, icon('tick', 22), 'This rule is on.')
          : this.turn({ label: instead ? 'Stop asking' : kind.turn, 'aria-label': `${instead ? 'Stop asking' : kind.turn}: ${shortOf(judged.meaning)}`, onDone: () => this.turnOn(rule, false, instead) }, judged.widens))),
    h('div', { class: 'trial' }, this.trial(judged, changed, kind), this.around(judged)));
    if (focus) this.result.querySelector(`[data-focus="${focus}"]`)?.focus({ preventScroll: true });
    this.tell([saidOf(judged), ...[...this.result.querySelectorAll('.unsure, .gap > span, .trial > h2, .trial > .quiet')].map((node) => node.textContent.replace(/[^.]$/, '$&.'))].join(' '));
  }

  // turn is one press for a rule that stops more, two for one that lets more through.
  turn({ label, onDone, ...props }, widens) {
    if (widens) return twice({ label, onDone, ...props, class: 'turn' });
    const node = h('button', { type: 'button', ...props, class: 'button turn', onclick: () => { node.disabled = true; onDone(); } }, label);
    return node;
  }

  // tell speaks once the person has stopped typing.
  tell(text) { clearTimeout(this.telling); this.telling = setTimeout(() => say(text), 700); }

  // parts lets a person take a condition out of the rule.
  parts(rule) {
    const rows = rule.any.map((match, i) => {
      const drop = (field, text) => this.change((next) => { next.any[i][field] = next.any[i][field].filter((other) => other !== text); });
      return h('li', {}, rule.any.length > 1 && (match.program || match.tool) && h('button', { type: 'button', class: 'part part-main', 'data-focus': `match ${i}`, 'aria-label': `Take out ${match.program || match.tool || 'this'}`, onclick: () => this.change((next) => { next.any.splice(i, 1); }) }, match.program || match.tool, icon('close', 16)),
        rule.any.length === 1 && (match.program || match.tool) && h('span', { class: 'part part-fixed' }, match.program || match.tool),
        Object.keys(fields).flatMap((field) => match[field].map((text) => h('button', { type: 'button', class: 'part', title: fields[field], 'aria-label': `Take out ${text}`, onclick: () => drop(field, text) }, text, icon('close', 16)))));
    });
    return h('details', { class: 'parts', open: this.partsOpen, ontoggle: (event) => { if (this.partsOpen === event.target.open) return; this.partsOpen = event.target.open; inSight(event.target); } }, h('summary', {}, 'Change it'), h('ul', {}, rows));
  }

  trial({ trial, rule, instead }, changed, kind) {
    const still = trial.hits.filter((hit) => hit.still).length, same = trial.hits.length - changed.length - still, all = this.all, frees = rule.kind === 'allow' || instead;
    if (!trial.of) return [h('h2', {}, 'Nothing to try it on yet'), h('p', { class: 'quiet' }, trial.untried ? `The commands of ${count(trial.untried, 'action', 'actions')} are not on this computer any more.` : 'The Kernel tries a rule on what your agents did before.')];
    // The same call is one row with a count, what is out of the ordinary first.
    const kindsOf = new Map();
    // A rule that changes nothing still shows what it is about.
    const kept = !changed.length && !frees && same > 0;
    for (const hit of kept ? trial.hits : changed) {
      const act = store.acts[hit.act - 1], title = act && titleOf(act);
      if (!act) continue;
      const row = kindsOf.get(title);
      if (row) { row.n++; row.odd ||= act.odd; } else kindsOf.set(title, { act, hit, title, n: 1, odd: act.odd });
    }
    const calls = [...kindsOf.values()].sort((a, b) => Boolean(b.odd) - Boolean(a.odd) || b.n - a.n), odd = calls.filter((row) => row.odd);
    const rows = calls.slice(0, all ? 200 : SHOWN).map(({ act, hit, title, n }) => h('li', {}, h('button', { type: 'button', class: `act act-${kept ? outcomeOf(act).look : kind.look}`, onclick: () => this.onAct(act.id) },
      tile(kept ? outcomeOf(act).look : kind.look, 26, (frees || kept) && act.odd), h('span', { class: 'act-text' }, act.odd && h('b', { class: 'act-why' }, oddOf(act)), h('span', { class: 'act-code' }, title), !hit.certain && h('em', { class: 'maybe' }, 'it may do this')),
      h('span', { class: 'hit-n' }, n > 1 ? times(n) : stampOf(act.at)))));
    const worst = frees && odd.length > 0 && h('p', { class: 'unsure worst' }, icon('unknown', 22), h('span', {}, 'It lets through: ', [...new Set(odd.map(({ act }) => oddOf(act).toLowerCase()))].join(', '), `, ${times(odd.reduce((sum, row) => sum + row.n, 0))}.`));
    return [
      h('h2', {}, kept ? `${figure(same)} like this ${same === 1 ? 'was' : 'were'} stopped. This rule keeps it so.` : changed.length ? `${figure(changed.length)} of ${count(trial.of, 'action', 'actions')} ${kind.did}` : frees || trial.of === 1 ? `It changes nothing for your last ${trial.of === 1 ? 'action' : `${figure(trial.of)} actions`}` : `None of your last ${figure(trial.of)} actions ${kind.did}`),
      still > 0 && h('p', { class: 'unsure' }, icon('unknown', 22), h('span', {}, `The Kernel would still stop ${still === 1 ? 'one of them' : figure(still)}. No rule opens that.`)),
      !changed.length && same > 0 && !kept && h('p', { class: 'quiet' }, `${figure(same)} like this ${same === 1 ? 'is' : 'are'} already ${frees ? 'allowed' : 'stopped or waiting'}.`),
      worst,
      h('ul', { class: 'hits' }, rows),
      calls.length > SHOWN && h('button', { type: 'button', class: 'small', 'data-focus': 'all', onclick: () => { this.all = !all; this.show(this.judged); } }, all ? 'Show fewer' : `Show all ${figure(Math.min(calls.length, 200))}`),
      kept && trial.of > same && h('p', { class: 'quiet' }, `It would have stopped none of the other ${figure(trial.of - same)} actions.`),
      same > 0 && changed.length > 0 && h('p', { class: 'quiet' }, `${figure(same)} more ${same === 1 ? 'is' : 'are'} already ${frees ? 'allowed' : 'stopped or waiting'}.`),
      trial.untried > 0 && h('p', { class: 'quiet' }, `${count(trial.untried, 'action', 'actions')} could not be tried: ${trial.untried === 1 ? 'the command is' : 'their commands are'} not on this computer any more.`),
    ];
  }

  around({ around, rule, instead }) {
    if (!around.length) return null;
    const allow = rule.kind === 'allow' || instead, open = around.some((way) => !way.holds && !way.also);
    return h('div', { class: 'around' }, h('h3', {}, instead ? 'What comes next' : allow ? 'Still not allowed' : 'Other ways to run it'),
      h('ul', {}, around.toSorted((a, b) => Boolean(b.also) - Boolean(a.also)) /* what asks for a decision is seen first */.map((way) => h('li', { class: way.holds ? 'way' : 'way way-open' }, h('code', {}, way.call), h('span', {}, allow ? (way.holds ? (instead ? 'Asks you' : 'Still stopped') : 'Would run') : way.holds ? (rule.kind === 'ask' ? 'Asks you' : 'Stopped') : 'Gets past this rule')))),
      open && !allow && h('p', { class: 'quiet' }, 'A rule reads the command, not what is inside a folder.'));
  }

  // ——— the rules that are on
  async load() { try { this.setOn(await call('rules')); } catch (error) { if (error.name !== 'AbortError') this.setOn({ rules: [], problem: error.message }); } }

  setOn(answer, off) {
    this.on = answer;
    this.suggest();
    know({ lost: Boolean(answer.problem) });
    const row = (rule) => h('li', { class: 'rule' }, tile(kinds[rule.kind].look, 34),
      h('div', {}, ruleOf(rule)),
      h('button', { type: 'button', class: 'small', 'aria-label': `Turn off: ${shortOf(rule.meaning)}`, onclick: () => this.turnOff(rule) }, 'Turn off'));
    put(this.list_, h('h2', {}, 'On now'),
      answer.problem && h('div', { class: 'rules-lost', role: 'alert' }, h('p', { class: 'draft-problem' }, 'Every action is stopped until you put your rules back.'), h('p', { class: 'quiet' }, answer.problem),
        this.turn({ label: answer.rules.length ? 'Turn these on again' : 'Go on without rules', onDone: () => this.turnLastOn() }, !answer.rules.length)),
      off && h('p', { class: 'undo', role: 'status' }, 'Turned off.', h('button', { type: 'button', class: 'small', onclick: () => this.turnOn(off, true) }, 'Undo')),
      answer.rules.length ? h('ul', {}, answer.rules.toReversed().map(row)) : !answer.problem && h('p', { class: 'quiet' }, 'No rules yet.'));
  }

  bare(rule) { const { meaning, ...bare } = rule; return bare; }

  async turnOn(rule, again, instead) {
    const said = saidOf(rule.meaning ? rule : this.judged);
    if (!instead && this.given?.has(rule.words)) rule = { ...rule, words: '' }; // HELM wrote that sentence, not the person.
    try {
      this.setOn(await call('rules/on', { rule: this.bare(rule), instead: instead || '', digest: this.on?.digest || '' }));
      say(`The rule is on: ${said}`);
      this.widen([]);
      if (again) { if (this.judged) this.draft(this.judged.rule); return; }
      this.field.value = ''; kept('helm-rule', ''); this.fit(); this.clear();
      this.list_.querySelector('.rule')?.classList.add('rule-new');
      const title = this.list_.querySelector('h2');
      title.tabIndex = -1; title.focus({ preventScroll: true });
      if (rule.kind === 'allow') title.after(h('div', { class: 'next-step' }, tryAgain()));
      (this.list_.querySelector('.rule') || this.list_).scrollIntoView({ block: 'nearest', behavior: calm.matches ? 'auto' : 'smooth' });
    } catch (error) { await this.failed(error); }
  }

  async turnOff(rule) {
    try {
      this.setOn(await call('rules/off', { id: rule.id, digest: this.on?.digest || '' }), rule);
      this.list_.querySelector('.undo button')?.focus({ preventScroll: true });
      if (this.judged) this.draft(this.judged.rule);
    } catch (error) { await this.failed(error); }
  }

  async showOn() { await this.load(); this.list_.scrollIntoView({ block: 'center' }); }

  async showLost() {
    await this.load();
    this.list_.querySelector('.rules-lost')?.scrollIntoView({ block: 'center' });
  }

  async turnLastOn() {
    try { this.setOn(await call('rules/last', { digest: this.on?.digest || '' })); say('Your rules are on again.'); } catch (error) { await this.failed(error); }
  }

  async failed(error) {
    await this.load();
    this.list_.append(h('p', { class: 'draft-problem', role: 'alert' }, error.message));
  }
}
