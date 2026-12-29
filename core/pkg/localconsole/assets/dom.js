// Small helpers to build the page. Text always goes in as text, never as HTML.
const SVG = 'http://www.w3.org/2000/svg';

const present = (children) => children.flat(Infinity).filter((child) => child !== undefined && child !== null && child !== false && child !== 0 && child !== '');
// put replaces what a node holds.
export const put = (node, ...children) => node.replaceChildren(...present(children));

function fill(node, props, children) {
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'class') node.setAttribute('class', value);
    else if (name === 'value' || name === 'inert' || name === 'disabled' || name === 'checked' || name === 'hidden' || name === 'open') node[name] = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...present(children));
  return node;
}

export const h = (tag, props, ...children) => fill(document.createElement(tag), props, children);
export const s = (tag, props, ...children) => fill(document.createElementNS(SVG, tag), props, children);

export const calm = matchMedia('(prefers-reduced-motion: reduce)');

const said = document.getElementById('said');
let sayTimer;
const saying = [];
// say tells a screen reader what changed. Quick changes become one message.
export function say(text) {
  if (text && !saying.includes(text)) saying.push(text);
  clearTimeout(sayTimer);
  sayTimer = setTimeout(() => { said.textContent = ''; said.append(saying.splice(0).map((part) => part.replace(/[.\s]+$/, '')).join('. ')); }, 250);
}

export async function copy(text, button, done = 'Copied') {
  const before = button.dataset.name ||= button.textContent; // not the "Copied" of a press before
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = done;
  } catch {
    button.textContent = 'Not copied';
  }
  say(button.textContent);
  setTimeout(() => { button.textContent = before; }, 1600);
}

// meaningOf shows a rule as the Kernel says it, with what is taken from it marked.
const wordsOf = (parts) => parts.map((part) => (part.code ? h('code', { class: 'chip' }, part.text) : part.text));

// ways are the kinds of call a rule names, when they are too many for one sentence.
function waysOf(parts) {
  const but = parts.findIndex((part) => !part.code && part.text === ', but not before ');
  const said = but < 0 ? parts.slice(0, -1) : parts.slice(0, but), ways = [[]];
  for (const part of said) if (!part.code && part.text.startsWith(';')) ways.push([]); else ways.at(-1).push(part);
  const lead = ways[0].splice(0, ways[0].findIndex((part) => part.code));
  return { lead: lead.map((part) => part.text).join('').trim(), ways, but: but < 0 ? null : parts.slice(but + 1) };
}
const FIRST = 3, list = (ways) => h('ul', { class: 'ways' }, ways.map((way) => h('li', {}, wordsOf(way))));
// meaningOf is a sentence, or for many ways a list with the first three in sight.
export function meaningOf(parts, props = {}) {
  const { lead, ways, but } = waysOf(parts);
  if (ways.length < FIRST) return wordsOf(parts);
  return [h('span', { class: 'ways-lead' }, lead), list(ways.slice(0, FIRST)),
    ways.length > FIRST && h('details', props, h('summary', {}, `and ${ways.length - FIRST} more ${ways.length === FIRST + 1 ? 'way' : 'ways'}`), list(ways.slice(FIRST))),
    but && h('span', { class: 'ways-but' }, 'But not before ', wordsOf(but))];
}
// ruleOf is a rule in a list: what it means, and what the person wrote. When it
// has many ways, their own words come first and the ways open under them.
export function ruleOf({ meaning, words }) {
  const { lead, ways } = waysOf(meaning), said = words && `“${words}”`;
  if (ways.length < FIRST || !words) return [h('div', { class: 'rule-meaning' }, meaningOf(meaning)), said && h('p', { class: 'quiet' }, said)];
  return [h('p', { class: 'rule-meaning' }, said), h('details', {}, h('summary', {}, `${lead}: ${ways.length} ways`), list(ways))];
}
// shortOf names a rule in a few words, for the name of a button.
export function shortOf(parts) {
  const { lead, ways } = waysOf(parts), text = (some) => some.map((part) => part.text).join('');
  return ways.length < FIRST ? text(parts) : `${lead} ${text(ways[0])} and ${ways.length - 1} more ways`;
}

// off switches a button off and on switches it on again. The focus waits beside
// it meanwhile, or the keyboard would start again from the top of the page.
export function off(button) {
  const beside = document.activeElement === button && button.parentElement;
  button.disabled = true;
  if (beside) { beside.tabIndex = -1; beside.focus({ preventScroll: true }); }
}
export function on(button) {
  button.disabled = false;
  if (button.parentElement && document.activeElement === button.parentElement) button.focus({ preventScroll: true });
}

const DOUBLE = 300, OPEN = 5000;
// twice is a button for a yes that lets something through: the first press asks
// for a second one in the same place, for five seconds. The second half of a
// double click, or a key that is held down, is no second press. The button has
// two ways to change it from outside: rest takes the first press back, and
// relabel gives it another label. A real button has a name of its own, which is
// a string, so no method may be called that.
export function twice({ label, onDone, ...props }) {
  let since = 0, back;
  const words = h('span', {}, label);
  const relabel = (text, spoken) => { label = words.textContent = text; props['aria-label'] = spoken; if (spoken) node.setAttribute('aria-label', spoken); };
  const rest = () => { clearTimeout(back); since = 0; relabel(label, props['aria-label']); node.classList.remove('asks'); };
  const press = () => {
    if (since && performance.now() - since < DOUBLE) return;
    if (since) { rest(); off(node); onDone(); return; }
    since = performance.now(); back = setTimeout(rest, OPEN);
    node.style.minWidth = `${node.offsetWidth}px`; words.textContent = 'Press again'; node.classList.add('asks');
    if (props['aria-label']) node.setAttribute('aria-label', `Press again. ${props['aria-label']}`);
    say('Press again to confirm');
  };
  const node = h('button', { type: 'button', ...props, class: `button twice ${props.class || ''}`, onclick: press, onkeydown: (event) => { if (event.repeat) event.preventDefault(); } }, h('span', { class: 'twice-left', 'aria-hidden': 'true' }), words);
  return Object.assign(node, { rest, relabel });
}

const wheel = 'M256 181L256 21M309 203L422.2 89.8M331 256L491 256M309 309L422.2 422.2M256 331L256 491M203 309L89.8 422.2M181 256L21 256M203 203L89.8 89.8';
export const mark = () => s('svg', { viewBox: '0 0 512 512', class: 'mark', 'aria-hidden': 'true' },
  s('g', { fill: 'none', stroke: 'currentColor', 'stroke-width': 42, 'stroke-linecap': 'round' }, s('circle', { cx: 256, cy: 256, r: 169 }), s('path', { d: wheel })),
  s('path', { fill: 'currentColor', 'fill-rule': 'evenodd', d: 'M181 256a75 75 0 1 0 150 0a75 75 0 1 0-150 0zM227 256a29 29 0 1 0 58 0a29 29 0 1 0-58 0z' }),
  s('circle', { cx: 256, cy: 256, r: 29, class: 'mark-hole' }));

const icons = {
  search: 'M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14zM16.2 16.2L20.5 20.5',
  close: 'M6 6l12 12M18 6L6 18',
  up: 'M6 14.5l6-6l6 6',
  down: 'M6 9.5l6 6l6-6',
  sun: 'M12 8a4 4 0 1 0 0 8a4 4 0 0 0 0-8zM12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4',
  moon: 'M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10z',
  silent: 'M6 17h12M7.5 17v-6a4.5 4.5 0 0 1 9 0v6M10.5 20h3M12 6.5V5M4 4l16 16',
  open: 'M7 11V8a5 5 0 0 1 9.6-2M5.5 11h13v9h-13z',
  tick: 'M5.5 12.5l4.2 4.2L18.5 8',
  bell: 'M6 17h12M7.5 17v-6a4.5 4.5 0 0 1 9 0v6M10.5 20h3M12 6.5V5',
  cross: 'M7.5 7.5l9 9M16.5 7.5l-9 9',
  unknown: 'M12 17.6v.2M9.3 9.3a2.8 2.8 0 1 1 3.8 2.9c-.8 .4-1.1 .9-1.1 1.8v.3',
};
export const icon = (name, size = 20) => s('svg', { viewBox: '0 0 24 24', width: size, height: size, class: 'icon', 'aria-hidden': 'true' },
  s('path', { d: icons[name], fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
