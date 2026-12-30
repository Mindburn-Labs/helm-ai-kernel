// One act: what was asked, the answer, and what stands behind it.
import { answering, calledBack, firstWords, notEveryFile, offer, tryAgain, waitsNow } from './ask.js';
import { calm, copy, h, icon, put, ruleOf } from './dom.js';
import { call, store } from './store.js';
import { tile } from './tile.js';
import { byDefault, clientOf, effectOf, graveOf, momentOf, oddOf, outcomeOf, plainly, projectOf, reasonOf, stampOf, timeOf, times, titleOf } from './words.js';

const checks = {
  signature: { holds: 'Signed with this computer’s key', fails: 'The signature does not hold' },
  link: { holds: 'Linked to the receipt before it', fails: 'Not linked to the receipt before it' },
  words: { holds: 'This is the exact command the Kernel checked', fails: 'The Kernel checked another command than this one', unknown: 'The command is not on this computer any more' },
  decisions: { holds: 'The decision is signed and unchanged', fails: 'The decision was changed or is gone' },
};
const signs = { holds: 'tick', fails: 'cross', unknown: 'unknown' };

function inputOf(input) {
  const entries = Object.entries(input || {});
  const main = ['command', 'code', 'file_path', 'path', 'url', 'pattern'].find((name) => typeof input?.[name] === 'string');
  const rest = entries.filter(([name, value]) => name !== main && name !== 'description' && value !== '' && value !== null);
  return { main: main && input[main], more: rest.length > 0 };
}

// everything shows what else the call sent. It stands open when the person is
// asked about the call.
const everything = (full, open) => full && h('details', { class: 'more', open }, h('summary', {}, 'Full input'),
  h('pre', { tabindex: 0, 'aria-label': 'The input of the call' }, h('code', {}, plainly(full))));

export class Sheet {
  constructor({ onClose, onStep, onRule, onRules, onStop }) {
    Object.assign(this, { onClose, onStep, onRule, onRules, onStop });
    this.id = 0;
    this.body = h('div', { class: 'sheet-body' });
    this.grip = h('div', { class: 'sheet-grip', 'aria-hidden': 'true' }, h('span'));
    this.node = h('section', { class: 'sheet', 'aria-label': 'One action', inert: true },
      this.grip,
      h('div', { class: 'sheet-bar' },
        h('button', { type: 'button', class: 'round', 'aria-label': 'Newer action', onclick: () => onStep(-1) }, icon('up')),
        h('button', { type: 'button', class: 'round', 'aria-label': 'Older action', onclick: () => onStep(1) }, icon('down')),
        h('button', { type: 'button', class: 'round sheet-close', 'aria-label': 'Close', onclick: onClose }, icon('close'))),
      this.body);
    this.drag();
  }

  // drag lets a finger pull the sheet down. While it is down the sheet is the
  // finger; on release it goes on from where it is.
  drag() {
    let from = null, last = 0, when = 0, speed = 0;
    this.grip.addEventListener('pointerdown', (event) => {
      from = event.clientY; last = from; when = event.timeStamp; speed = 0;
      this.grip.setPointerCapture(event.pointerId);
      this.node.style.transition = 'none';
    });
    this.grip.addEventListener('pointermove', (event) => {
      if (from === null) return;
      const by = event.clientY - from;
      this.node.style.transform = `translateY(${by > 0 ? by : by / 5}px)`;
      if (event.timeStamp > when) speed = (event.clientY - last) / (event.timeStamp - when);
      last = event.clientY; when = event.timeStamp;
    });
    const end = (event) => {
      if (from === null) return;
      const by = event.clientY - from;
      from = null;
      this.node.style.transition = ''; this.node.style.transform = '';
      if (event.type === 'pointerup' && (by > this.node.offsetHeight * 0.4 || (speed > 0.5 && by > 20))) this.onClose();
    };
    this.grip.addEventListener('pointerup', end);
    this.grip.addEventListener('pointercancel', end);
  }

  async show(act, focus) {
    this.id = act.id;
    this.node.inert = false;
    this.node.classList.add('sheet-open');
    this.draw(act);
    if (focus && !this.node.contains(document.activeElement)) this.title.focus({ preventScroll: true });
    this.asking?.abort();
    this.asking = new AbortController();
    try {
      const proof = await call(`acts/${act.epoch}/${act.id}`, undefined, this.asking.signal);
      if (this.id === act.id) this.draw(act, proof);
    } catch (error) {
      if (error.name !== 'AbortError' && this.id === act.id) this.draw(act, null, error.message);
    }
  }

  // note says why something did not work.
  note(text) { this.body.querySelector('.note')?.remove(); this.body.querySelector('.button-quiet')?.after(h('p', { class: 'quiet note' }, text)); }

  hide() {
    this.id = 0;
    this.asking?.abort();
    this.node.inert = true;
    this.node.classList.remove('sheet-open');
  }

  draw(act, proof, problem) {
    const outcome = outcomeOf(act), focused = this.body.contains(document.activeElement);
    const { main, more } = inputOf(proof?.input), full = more && proof.full;
    const command = main ?? act.object, noWords = act.seq && !act.words && !command;
    const reason = act.reason && reasonOf(act);
    const decisions = proof?.decisions || [];
    const open = act.wait === 'open', before = proof?.before || act.before, odd = graveOf(act);
    const first = open ? (act.odd || before?.first) && firstWords(act) : oddOf(act);
    const answered = act.outcome === 'WAITING' && !open && act.answered, yes = act.wait === 'yes';
    const byRule = act.rules?.length > 0;
    // The person's no, to this very call or to the same one before.
    const said = act.refused ? store.acts[act.refused - 1] : act.wait === 'no' ? act : null, stands = said?.wait === 'no' && said.until > Date.now();
    this.title = h('h2', { tabindex: -1, class: `verdict verdict-${outcome.look}` }, act.outcome === 'MISSING' ? titleOf(act) : outcome.word);
    put(this.body,
      first && h('p', { class: 'sheet-first' }, first),
      h('header', { class: 'sheet-head' }, tile(outcome.look, 72, odd), h('div', {}, this.title, h('p', {}, (open ? [reason, waitsNow(act)] : act.outcome === 'WAITING' ? [outcome.says] : reason && act.outcome !== 'ALLOWED' ? [reason] : [reason, outcome.says]).filter(Boolean).join(' ')))),
      yes && h('div', { class: 'next-step' }, tryAgain(act.until)),
      stands && h('div', { class: 'offer' }, h('p', {}, `You said no at ${timeOf(said.answered)}. It stands until ${stampOf(said.until)}.`), calledBack(said, () => { if (this.id === act.id) this.show(store.acts[act.id - 1]); })),
      act.refused && said?.wait === 'yes' && h('div', { class: 'next-step' }, tryAgain(said.until)),
      proof?.computed && h('p', { class: 'quiet' }, `The Kernel cannot tell what this command becomes when it runs, so your rule ${act.outcome === 'WAITING' ? 'asks about' : 'stops'} it.`),
      command && h('div', { class: 'command' },
        act.verb && h('p', { class: 'command-verb' }, act.verb),
        h('pre', { tabindex: 0, 'aria-label': 'The call' }, h('code', {}, plainly(command))),
        h('button', { type: 'button', class: 'small', onclick: (event) => copy(command, event.currentTarget) }, 'Copy')),
      open && !act.whole && proof?.input && everything(full, true),
      open && act.files_open && h('p', { class: 'quiet' }, notEveryFile()),
      open && (act.whole || proof?.input) && answering([act]),
      !open && before?.offer && offer(before, () => this.onStop(act)),
      noWords && (act.seeking || proof) && h('p', { class: 'quiet' }, act.seeking ? 'Loading the command…' : 'The Kernel keeps a fingerprint of each command, never the command itself. The agent’s own history does not have it any more.'),
      h('dl', { class: 'facts' }, [
        ['You asked', act.asked],
        ['You said', answered && `${act.wait === 'no' ? 'No' : 'Yes'}, at ${timeOf(answered)}`],
        ['Before this', before?.yes ? `You said yes ${times(before.yes)} to calls like this, last on ${stampOf(before.last)}.${before.no || before.no_too ? ' You also said no to another.' : ''}` : before?.first && 'You never said yes to such a call'],
        [proof?.decided?.length > 1 ? 'Your rules' : 'Your rule', proof?.decided?.map((rule) => h('div', { class: 'fact-rule' }, ruleOf(rule)))],
        ['Where', act.empties?.place],
        ['Agent', act.client && clientOf(act.client) + (act.helper ? ', a helper of it' : '')],
        ['Tool', act.tool],
        ['Project', projectOf(act), act.workspace],
        ['Time', act.at && momentOf(act.at)],
        ['Effect', act.effects?.map(effectOf).filter((word, i, all) => all.indexOf(word) === i).join(', ')],
      ].filter(([, value]) => value).map(([name, value, title]) => h('div', {}, h('dt', {}, name), h('dd', { title }, value)))),
      byRule ? h('button', { type: 'button', class: 'button button-quiet', onclick: () => this.onRules() }, 'See your rules')
        : act.object && act.seq && h('button', { type: 'button', class: 'button button-quiet', onclick: () => this.onRule(act) }, byDefault(act) ? 'Allow this' : 'Make a rule from it'),
      act.seq && h('section', { class: 'receipt', 'aria-label': 'Receipt' },
        h('div', { class: 'receipt-stub', 'aria-hidden': 'true' }),
        h('h3', {}, `Receipt ${act.seq}`),
        problem ? h('p', { class: 'receipt-problem' }, problem)
          : h('ul', { class: 'checks' }, (proof?.checks || []).map((check) => h('li', { class: `check check-${check.state}` }, icon(signs[check.state], 20),
            h('span', {}, checks[check.name][check.state] || check.name, check.text && h('small', {}, check.text))))),
        proof?.record && h('details', {}, h('summary', {}, 'Show raw JSON'),
          h('pre', { tabindex: 0, 'aria-label': 'The receipt' }, h('code', {}, JSON.stringify(proof.says, null, 2))),
          h('pre', { tabindex: 0, 'aria-label': 'The signed envelope' }, h('code', {}, JSON.stringify(proof.record, null, 2))),
          decisions.map((decision) => decision.receipt && h('pre', { tabindex: 0, 'aria-label': 'A decision' }, h('code', {}, JSON.stringify(decision.receipt, null, 2)))),
          h('button', { type: 'button', class: 'small', onclick: (event) => copy(JSON.stringify(proof.record), event.currentTarget) }, 'Copy JSON'))),
      proof?.raw && h('pre', { tabindex: 0, class: 'raw', 'aria-label': 'The damaged line' }, h('code', {}, proof.raw)),
      (act.whole || !open) && everything(full),
    );
    this.body.querySelectorAll('.check').forEach((node, i) => { node.style.setProperty('--turn', calm.matches ? 0 : i); });
    if (focused && !this.body.contains(document.activeElement)) this.title.focus({ preventScroll: true });
  }
}

