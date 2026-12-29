// The one line of time. Every act is a plank on it, one on top of the other
// where they came close together. What ran stands above the line, what was
// stopped hangs below it, a missing record is an empty frame. A pin marks what
// waits for a yes and what is out of the ordinary. A rule on trial moves the
// planks from where they were to where it would have put them.
import { calm } from './dom.js';
import { outcomeOf, shortDay, timeOf } from './words.js';

const BIN = 8, PLANK = 6, MOVE = 420, DROP = 320;
const minute = 6e4, day = 864e5;
const steps = [10, 15, 30, 60, 120, 180, 360, 720].map((n) => n * minute).concat([1, 2, 7, 14, 30].map((n) => n * day));
const order = { plain: 0, allowed: 0, hole: 1, waiting: 2, stopped: 0 };
const ease = (t) => 1 - (1 - t) ** 3;
const midnight = (at) => new Date(at).setHours(0, 0, 0, 0);

// rangeOf rounds the time from the first act to the last one to whole steps.
function rangeOf(first, last) {
  const step = steps.find((one) => (last - first) / one <= 7) || steps.at(-1), start = midnight(first);
  return { step, from: start + Math.floor((first - start) / step) * step, to: start + (Math.floor((last - start) / step) + 1) * step };
}

export class Line {
  // onScrub gets the act nearest to where the person moves, onPick the act they
  // press, onPoint the acts under the pointer.
  constructor(node, canvas, { onScrub, onPick, onPoint, onDay }) {
    Object.assign(this, { node, canvas, onScrub, onPick, onPoint, onDay });
    this.pen = canvas.getContext('2d');
    this.thumb = node.querySelector('.thumb');
    this.acts = []; this.columns = []; this.falls = new Map(); this.range = null; this.time = 0;
    new ResizeObserver(() => this.lay()).observe(node);
    this.listen();
    this.paint();
  }

  paint() {
    const style = getComputedStyle(document.documentElement), color = (name) => style.getPropertyValue(name).trim();
    this.ink = { page: color('--page'), wood: color('--wood'), tile: color('--tile'), block: color('--block'), hot: color('--hot'), bad: color('--bad'), ink: color('--ink'), mute: color('--mute'), line: color('--edge') };
    this.draw();
  }

  // set shows acts in the order in which they happened. tried says how a rule
  // would have ended some of them, lit which ones to look at.
  set({ acts, tried, lit, fresh }) {
    const seen = acts.filter((act) => act?.at && !act.replaced), now = performance.now();
    const moved = tried !== this.tried && !calm.matches;
    this.acts = seen; this.lit = lit;
    if (moved) { this.before = this.tried; this.turned = now; }
    this.tried = tried;
    if (fresh && !calm.matches) for (const act of fresh) this.falls.set(act.id, now);
    this.lay();
  }

  // look gives the kind of plank for an act, before the trial or in it.
  look(act, tried) { return tried?.get(act.id) || outcomeOf(act).look; }

  lay() {
    const width = this.canvas.clientWidth, height = this.canvas.clientHeight, dots = Math.min(devicePixelRatio || 1, 3);
    if (!width || !height) return;
    if (this.canvas.width !== Math.round(width * dots) || this.canvas.height !== Math.round(height * dots)) { this.canvas.width = Math.round(width * dots); this.canvas.height = Math.round(height * dots); }
    this.width = width; this.dots = dots;
    this.axis = Math.round((height - 20) * 0.66); this.low = height - 20 - this.axis - 3; this.high = this.axis - 16;
    const { acts } = this;
    this.columns = Array.from({ length: Math.ceil(width / BIN) }, () => null);
    this.range = acts.length ? rangeOf(acts[0].at, acts.reduce((last, act) => Math.max(last, act.at), 0)) : null;
    if (this.range) for (const act of acts) {
      const i = Math.max(0, Math.min(this.columns.length - 1, Math.floor(this.xOf(act.at) / BIN)));
      (this.columns[i] ||= { x: i * BIN, acts: [] }).acts.push(act);
    }
    let up = 1, down = 1;
    for (const column of this.columns) {
      if (!column) continue;
      const place = (tried) => {
        const looks = column.acts.map((act) => this.look(act, tried)), sorted = looks.map((_, i) => i).sort((a, b) => order[looks[a]] - order[looks[b]] || a - b);
        const spots = []; let above = 0, below = 0;
        for (const i of sorted) spots[i] = { look: looks[i], at: looks[i] === 'stopped' ? -(++below) : ++above };
        up = Math.max(up, above); down = Math.max(down, below);
        return Object.assign(spots, { above });
      };
      column.now = place(this.tried);
      column.was = this.turned ? place(this.before) : column.now;
    }
    this.unit = Math.min(5, this.high / up); this.unitLow = Math.min(5, this.low / down);
    this.move(this.time);
    this.draw();
  }

  xOf(at) { return (at - this.range.from) / (this.range.to - this.range.from) * this.width; }

  draw() {
    if (this.wanted) return;
    this.wanted = requestAnimationFrame((now) => { this.wanted = 0; if (this.stroke(now)) this.draw(); });
  }

  // stroke draws one picture and reports whether something still moves.
  stroke(now) {
    const { pen, ink, axis, range } = this;
    if (!this.width) return false;
    pen.setTransform(this.dots, 0, 0, this.dots, 0, 0);
    pen.clearRect(0, 0, this.canvas.width, this.canvas.height);
    pen.fillStyle = ink.line; pen.fillRect(0, axis, this.width, 1);
    if (!range) return false;
    this.ticks();
    const part = this.turned ? Math.min(1, (now - this.turned) / MOVE) : 1, moved = ease(part);
    if (part === 1) this.turned = 0;
    let moving = part < 1;
    const colors = { plain: ink.wood, allowed: ink.wood, stopped: ink.block, waiting: ink.hot };
    const y = (at) => (at > 0 ? axis - at * this.unit : axis + 1 + (-at - 1) * this.unitLow);
    const pins = [];
    for (const column of this.columns) {
      if (!column) continue;
      let pin = null;
      for (let i = 0; i < column.acts.length; i++) {
        const act = column.acts[i], spot = column.now[i], from = column.was[i] || spot;
        let top = from === spot ? y(spot.at) : y(from.at) + (y(spot.at) - y(from.at)) * moved;
        const size = spot.at > 0 ? this.unit : this.unitLow, tall = Math.max(size > 2.4 ? size - 1 : size, 0.7);
        const fell = this.falls.get(act.id);
        const dim = this.lit && !this.lit.has(act.id);
        pen.globalAlpha = dim ? 0.2 : 1;
        if (fell !== undefined) {
          const t = Math.min(1, (now - fell) / DROP);
          if (t < 1) { moving = true; top -= (1 - ease(t)) * 26; pen.globalAlpha *= t; } else this.falls.delete(act.id);
        }
        const look = moved < 0.5 ? from.look : spot.look;
        if (look === 'hole') {
          pen.strokeStyle = ink.bad; pen.lineWidth = 1; pen.strokeRect(column.x + 0.5, top + 0.5, PLANK - 1, Math.max(tall - 1, 1));
        } else {
          pen.fillStyle = colors[look]; pen.fillRect(column.x, top, PLANK, tall);
          if (tall > 3 && (look === 'plain' || look === 'allowed')) { pen.fillStyle = ink.tile; pen.fillRect(column.x, top, PLANK, 1); }
        }
        if (!dim && (look === 'waiting' && act.wait === 'open' && !this.tried || act.odd && look !== 'stopped' && look !== 'hole')) pin = { act, odd: Boolean(act.odd) || pin?.odd, waits: look === 'waiting' || pin?.waits };
      }
      if (pin) pins.push({ ...pin, x: column.x + PLANK / 2, y: Math.max(8, y(column.now.above) - 10) });
    }
    pen.globalAlpha = 1;
    this.pins = [];
    for (const pin of pins) {
      const last = this.pins.at(-1);
      if (last && pin.x - last.x < 13 && last.odd === pin.odd) continue;
      this.pins.push(pin); this.pin(pin);
    }
    return moving;
  }

  ticks() {
    const { pen, ink, range, axis } = this, { step, from, to } = range, foot = this.canvas.clientHeight - 5;
    pen.font = '500 13px "Hanken Grotesk", system-ui, sans-serif'; pen.fillStyle = ink.mute; pen.textBaseline = 'alphabetic';
    let free = 0;
    for (let at = from; at <= to; at += step) {
      const x = Math.min(this.xOf(at), this.width - 1), words = step >= day ? shortDay(at + day / 24) : timeOf(at), size = pen.measureText(words).width;
      pen.fillRect(Math.round(x), axis - 2, 1, 5);
      const left = Math.max(0, Math.min(x - size / 2, this.width - size));
      if (left >= free) { pen.fillText(words, left, foot); free = left + size + 18; }
    }
  }

  // pin draws the small six-sided sign on a stem.
  pin({ x, y, odd }) {
    const { pen, ink } = this, r = 7;
    pen.beginPath();
    for (let i = 0; i < 6; i++) { const turn = Math.PI / 3 * i - Math.PI / 2; pen[i ? 'lineTo' : 'moveTo'](x + r * Math.cos(turn), y + r * Math.sin(turn)); }
    pen.closePath();
    pen.fillStyle = ink.hot; pen.fill();
    if (odd) {
      pen.save(); pen.clip(); pen.strokeStyle = ink.block; pen.lineWidth = 2.6;
      pen.beginPath(); for (let by = -12; by <= 12; by += 6) { pen.moveTo(x + by - 8, y + 8); pen.lineTo(x + by + 8, y - 8); } pen.stroke(); pen.restore();
    }
    pen.strokeStyle = ink.page; pen.lineWidth = 1.5; pen.stroke();
  }

  // ——— the hand
  columnAt(x) { // the nearest one that holds acts
    const i = Math.max(0, Math.min(this.columns.length - 1, Math.floor(x / BIN)));
    for (let by = 0; by < this.columns.length; by++) { const found = this.columns[i - by] || this.columns[i + by]; if (found) return found; }
    return null;
  }

  // best is the act to look at in a column: one with a pin, one that is lit,
  // or the newest.
  best(column, x) {
    const pin = this.pins?.find((one) => Math.abs(one.x - x) < 9);
    return pin?.act || column.acts.findLast((act) => this.lit?.has(act.id)) || column.acts.at(-1);
  }

  // move puts the thumb where the list is.
  move(time) {
    this.time = time;
    const shown = this.range && time >= this.range.from && time <= this.range.to;
    this.thumb.hidden = !shown;
    if (!shown) return;
    if (!this.held) this.thumb.style.transform = `translateX(${this.xOf(time)}px)`;
    const column = this.columnAt(this.xOf(time)), said = column ? this.say(column) : '';
    this.node.setAttribute('aria-valuemin', 0); this.node.setAttribute('aria-valuemax', 100);
    this.node.setAttribute('aria-valuenow', Math.round(this.xOf(time) / this.width * 100));
    this.node.setAttribute('aria-valuetext', said);
  }

  say(column) { return this.describe(column.acts, this.range.step >= day); }

  listen() {
    const { node } = this;
    const spot = (event) => Math.max(0, Math.min(this.width, event.clientX - this.canvas.getBoundingClientRect().left));
    let from = 0, dragged = false;
    const point = (event) => {
      const x = spot(event), column = this.range && this.columnAt(x);
      this.onPoint(column && Math.abs(column.x - x) < 60 ? column : null, column?.x + PLANK / 2);
      return { x, column };
    };
    node.addEventListener('pointerdown', (event) => {
      if (event.button !== 0 || !this.range) return;
      from = event.clientX; dragged = false; this.held = true; node.setPointerCapture(event.pointerId);
    });
    node.addEventListener('pointermove', (event) => {
      const { x, column } = point(event);
      if (!this.held || !column) return;
      dragged ||= Math.abs(event.clientX - from) > 4;
      if (!dragged || !this.onScrub) return;
      this.thumb.style.transform = `translateX(${x}px)`;
      this.onScrub(column.acts.at(-1));
    });
    const end = (event) => {
      if (!this.held) return;
      this.held = false;
      if (event.type === 'pointerup' && !dragged) {
        const x = spot(event), column = this.columnAt(x);
        if (column) { const pinned = this.pins?.some((one) => Math.abs(one.x - x) < 9), act = this.best(column, x); pinned || !this.onScrub || this.tried ? this.onPick(act) : this.onScrub(act); }
      }
      this.move(this.time);
      if (event.pointerType === 'touch') this.onPoint(null);
    };
    node.addEventListener('pointerup', end); node.addEventListener('pointercancel', end);
    node.addEventListener('pointerleave', () => this.onPoint(null));
    node.addEventListener('keydown', (event) => {
      if (!this.range || event.metaKey || event.ctrlKey || event.altKey) return;
      const full = this.columns.filter(Boolean), here = full.indexOf(this.columnAt(this.xOf(this.time || this.range.to)));
      const to = { ArrowLeft: here - 1, ArrowDown: here - 1, ArrowRight: here + 1, ArrowUp: here + 1, Home: 0, End: full.length - 1, Enter: here, ' ': here }[event.key];
      if (event.key === 'PageDown' || event.key === 'PageUp') { event.preventDefault(); this.onDay?.(event.key === 'PageDown' ? -1 : 1); return; }
      if (to === undefined) return;
      event.preventDefault();
      const column = full[Math.max(0, Math.min(full.length - 1, to))];
      if (!column) return;
      const act = this.best(column, column.x + PLANK / 2);
      if (event.key === 'Enter' || event.key === ' ') { this.onPick(act); return; }
      if (this.onScrub) this.onScrub(act);
      this.move(act.at);
    });
  }
}
