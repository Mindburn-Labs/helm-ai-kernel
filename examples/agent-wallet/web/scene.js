// The model: a vault inside two walls. HELM is the outer wall, the contract on
// the chain is the inner one. Every coin is one dollar the chain reports, and
// every note at a wall is one try that stopped there.

const PAPER = {
  paper: ['#fffdf9', '#f8f3eb', '#e3dacd'],
  card: ['#f5ede1', '#ebe0cf', '#d3c5b1'],
  kraft: ['#dfcbac', '#d0b993', '#b29a76'],
  ink: ['#4a545c', '#323c44', '#1f282f'],
  hot: ['#f8733a', '#e85d1c', '#c44a0f'],
  calm: ['#3f9465', '#1f6b40', '#15502f'],
};
const LINE = '#5b5046';
const OUTER = 4.3, INNER = 2.35, GATE = 0.68, HOME = 6.75, PLINTH = 0.5;
// Where everyone is: the direction from the vault, in ground coordinates.
const SIDES = { hosting: [1, 0], translator: [0, -1], design: [-1, 0], thief: [0, 1] };
const PENNY = [5.25, 5.25], OWNER = [-5.35, -5.35];

const ease = (t) => 1 - (1 - t) ** 3;
const spring = (t) => 1 - Math.exp(-6 * t) * Math.cos(11 * t);
const mix = (a, b, t) => a + (b - a) * t;

export function createScene(canvas, onFrame) {
  const g = canvas.getContext('2d');
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const s = {
    vault: 0, signed: 0, lid: 0,
    piles: { hosting: 0, translator: 0, design: 0, thief: 0 },
    doors: {}, shake: {}, flying: [], notes: [], marks: { outer: 0, inner: 0 },
  };
  let unit = 40, cx = 0, cy = 0, ratio = 1, wanted = 0, running = new Set();

  const at = (x, y, z = 0) => [cx + (x - y) * 0.7071 * unit, cy + (x + y) * 0.3536 * unit - z * 0.866 * unit];
  const spot = (side, d, across = 0) => { const [x, y] = SIDES[side]; return [x * d + y * across, y * d + x * across]; };

  // --- time -------------------------------------------------------------
  function draw() { if (!wanted) wanted = requestAnimationFrame(frame); }
  function frame(now) {
    wanted = 0;
    for (const a of running) a(now);
    paint();
    if (running.size) draw();
  }
  function play(ms, step) {
    if (still.matches || document.hidden) { step(1); draw(); return Promise.resolve(); }
    return new Promise((done) => {
      let start;
      const a = (now) => {
        start ??= now;
        const t = Math.min(1, (now - start) / ms);
        step(t);
        if (t === 1) { running.delete(a); done(); }
      };
      running.add(a); draw();
    });
  }
  const wait = (ms) => play(ms, () => {});
  const tween = (o, k, to, ms, curve = ease) => { const from = o[k] ?? 0; return play(ms, (t) => { o[k] = mix(from, to, curve(t)); }); };

  // --- drawing ----------------------------------------------------------
  function face(points, fill, line = 1) {
    g.beginPath(); points.forEach(([x, y], i) => (i ? g.lineTo(x, y) : g.moveTo(x, y))); g.closePath();
    g.fillStyle = fill; g.fill();
    if (line) { g.lineWidth = line; g.strokeStyle = LINE; g.stroke(); }
  }
  const box = (x, y, z, w, d, h, paper = 'paper', extra) => ({
    x0: x, y0: y, z0: z, x1: x + w, y1: y + d, z1: z + h,
    shadow: h > 0.12, paint() {
      const [top, left, right] = PAPER[paper];
      const [a, b, c, e] = [at(x, y, z + h), at(x + w, y, z + h), at(x + w, y + d, z + h), at(x, y + d, z + h)];
      const [b0, c0, e0] = [at(x + w, y, z), at(x + w, y + d, z), at(x, y + d, z)];
      g.globalAlpha = 1;
      face([e, c, c0, e0], left, 0.8); face([c, b, b0, c0], right, 0.8); face([a, b, c, e], top, 0.8);
      face([a, b, b0, c0, e0, e], 'transparent', 1.7);
      extra?.(at);
    },
  });
  // Words on a wall that looks to the lower left (y) or the lower right (x).
  function wordOn(text, side, x, y, z, size, colour) {
    const [px, py] = at(x, y, z);
    g.save(); g.setTransform(ratio * 0.7071, ratio * (side === 'y' ? 0.3536 : -0.3536), 0, ratio * 0.866, px * ratio, py * ratio);
    g.font = `650 ${size * unit}px Hanken, sans-serif`; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillStyle = colour;
    g.fillText(text, 0, 0); g.restore();
  }
  function disc(x, y, z, r, h, tone) {
    const [px, py] = at(x, y, z), up = h * 0.866 * unit, rx = r * unit, ry = r * unit * 0.5;
    const [top, side, dark] = tone;
    g.beginPath(); g.ellipse(px, py, rx, ry, 0, 0, Math.PI); g.lineTo(px - rx, py - up); g.ellipse(px, py - up, rx, ry, 0, Math.PI, 0, true); g.closePath();
    const shade = g.createLinearGradient(px - rx, 0, px + rx, 0); shade.addColorStop(0, side); shade.addColorStop(1, dark);
    g.fillStyle = shade; g.fill(); g.lineWidth = 1; g.strokeStyle = LINE; g.stroke();
    g.beginPath(); g.ellipse(px, py - up, rx, ry, 0, 0, 7); g.fillStyle = top; g.fill(); g.stroke();
  }
  const R = 0.27, H = 0.088;
  const stack = (x, y, z, n, tone) => ({
    x0: x - R, y0: y - R, z0: z, x1: x + R, y1: y + R, z1: z + Math.max(1, n) * H, shadow: false,
    paint() { for (let i = 0; i < n; i++) disc(x, y, z + i * H, R, H, tone(i)); },
  });
  const pawn = (x, y, z, dark) => ({
    x0: x - 0.25, y0: y - 0.25, z0: z, x1: x + 0.25, y1: y + 0.25, z1: z + 1.25, shadow: true, round: true,
    paint() {
      const [px, py] = at(x, y, z), k = unit * 0.92;
      const shade = g.createLinearGradient(px - 0.3 * k, 0, px + 0.3 * k, 0);
      const [a, b] = dark ? ['#4a545c', '#1f282f'] : ['#fffdf9', '#d9cfc1'];
      shade.addColorStop(0.15, a); shade.addColorStop(1, b);
      g.fillStyle = shade; g.lineWidth = 1.6; g.strokeStyle = dark ? '#14191d' : LINE;
      g.beginPath(); g.moveTo(px - 0.24 * k, py - 0.04 * k);
      g.bezierCurveTo(px - 0.36 * k, py - 0.45 * k, px - 0.2 * k, py - 0.72 * k, px - 0.13 * k, py - 0.84 * k);
      g.lineTo(px + 0.13 * k, py - 0.84 * k);
      g.bezierCurveTo(px + 0.2 * k, py - 0.72 * k, px + 0.36 * k, py - 0.45 * k, px + 0.24 * k, py - 0.04 * k);
      g.ellipse(px, py - 0.04 * k, 0.24 * k, 0.11 * k, 0, 0, Math.PI); g.closePath(); g.fill(); g.stroke();
      g.beginPath(); g.arc(px, py - 0.98 * k, 0.19 * k, 0, 7); g.fill(); g.stroke();
    },
  });
  const note = (n) => box(n.x - 0.21, n.y - 0.21, n.z, 0.42, 0.42, 0.09, n.dark ? 'ink' : n.signed ? 'calm' : 'paper');

  // Boxes that do not touch have an order in this view. Sort by it.
  function behind(a, b) {
    if (a.x1 <= b.x0 + 1e-4 || a.y1 <= b.y0 + 1e-4 || a.z1 <= b.z0 + 1e-4) return true;
    if (b.x1 <= a.x0 + 1e-4 || b.y1 <= a.y0 + 1e-4 || b.z1 <= a.z0 + 1e-4) return false;
    return a.x0 + a.y0 + a.x1 + a.y1 + a.z0 < b.x0 + b.y0 + b.x1 + b.y1 + b.z0;
  }
  const over = (a) => { const p = [at(a.x0, a.y1, a.z0), at(a.x1, a.y0, a.z0), at(a.x0, a.y0, a.z1), at(a.x1, a.y1, a.z0)]; return [p[0][0], p[1][0], p[2][1], p[3][1]]; };
  function sorted(list) {
    const frames = list.map(over), seen = new Array(list.length).fill(0), out = [];
    const visit = (i) => {
      if (seen[i]) return;
      seen[i] = 1;
      const [l, r, t, b] = frames[i];
      for (let j = 0; j < list.length; j++) {
        if (j === i || seen[j]) continue;
        const [L, R2, T, B] = frames[j];
        if (L < r && l < R2 && T < b && t < B && behind(list[j], list[i])) visit(j);
      }
      out.push(list[i]);
    };
    for (let i = 0; i < list.length; i++) visit(i);
    return out;
  }

  function wall(half, thick, high, paper, name) {
    const out = [], arm = half - GATE;
    for (const side of Object.keys(SIDES)) {
      const [dx, dy] = SIDES[side], lift = s.doors[name + side] ?? 0, push = s.shake[name + side] ?? 0;
      if (dx) {
        const x = dx > 0 ? half - thick : -half;
        // Corners belong to the x sides, so no two boxes share a volume.
        out.push(box(x, -half, 0, thick, arm, high, paper), box(x, GATE, 0, thick, arm, high, paper));
        out.push(box(x + thick * 0.25 - push * dx, -GATE, -high * 0.86 * lift, thick * 0.5, GATE * 2, high * 0.86, 'ink'));
      } else {
        const y = dy > 0 ? half - thick : -half;
        const name0 = dy > 0 && (() => wordOn(name === 'outer' ? 'Kernel' : 'Chain', 'y', (-half + thick - GATE) / 2, half, high / 2, name === 'outer' ? 0.56 : 0.44, name === 'outer' ? '#a53c07' : '#5b4c33'));
        out.push(box(-half + thick, y, 0, arm - thick, thick, high, paper, name0 || undefined), box(GATE, y, 0, arm - thick, thick, high, paper));
        out.push(box(-GATE, y + thick * 0.25 - push * dy, -high * 0.86 * lift, GATE * 2, thick * 0.5, high * 0.86, 'ink'));
      }
    }
    return out.filter((b) => b.z1 > 0.02).map((b) => (b.z0 < 0 ? box(b.x0, b.y0, 0, b.x1 - b.x0, b.y1 - b.y0, b.z1, 'ink') : b));
  }

  const slots = Array.from({ length: 12 }, (_, i) => [((i % 4) - 1.5) * 0.6, (Math.floor(i / 4) - 1) * 0.62]);
  const signedTone = (i) => (i < s.signed ? PAPER.hot : PAPER.paper);
  function coins(x, y, z, n, tone = () => PAPER.hot, grid = slots) {
    const out = [];
    for (let k = 0; n > 0 && k < grid.length; k++, n -= 10) {
      const base = k * 10;
      out.push(stack(x + grid[k][0], y + grid[k][1], z, Math.min(10, Math.round(n)), (i) => tone(base + i)));
    }
    return out;
  }
  const tray = Array.from({ length: 10 }, (_, i) => [((i % 3) - 1) * 0.58, (Math.floor(i / 3) - 0.5) * 0.58]);

  function homes() {
    const [hx, hy] = spot('hosting', HOME), [tx, ty] = spot('translator', HOME), [dx, dy] = spot('design', HOME), [rx, ry] = spot('thief', HOME);
    const out = [
      box(hx - 1, hy - 1.05, 0, 2, 2.1, 0.14, 'card'),
      box(hx - 0.85, hy - 0.95, 0.14, 1.1, 0.75, 1.7, 'paper', () => {
        for (let i = 0; i < 5; i++) face([[0.05, 1.5], [0.95, 1.5], [0.95, 1.34], [0.05, 1.34]].map(([u, v]) => at(hx - 0.85 + u, hy - 0.2, 0.14 + v - i * 0.29)), PAPER.ink[1], 0);
      }),
      box(tx - 1.05, ty - 1, 0, 2.1, 2, 0.14, 'card'),
      box(tx - 0.95, ty - 0.9, 0.14, 0.95, 0.8, 0.26, 'ink'), box(tx - 0.9, ty - 0.86, 0.4, 0.86, 0.7, 0.22, 'paper'), box(tx - 0.94, ty - 0.9, 0.62, 0.9, 0.76, 0.28, 'kraft'),
      box(dx - 1, dy - 1.05, 0, 2, 2.1, 0.14, 'card'),
      box(dx - 0.8, dy - 0.85, 0.14, 0.62, 0.62, 0.62, 'kraft'), box(dx - 0.74, dy - 0.38, 0.76, 0.12, 0.12, 0.7, 'ink'), box(dx - 0.55, dy - 0.6, 0.76, 0.12, 0.12, 0.95, 'paper'), box(dx - 0.34, dy - 0.8, 0.76, 0.12, 0.12, 0.55, 'kraft'),
      // The thief's crate: open, and empty.
      box(rx - 1.05, ry - 0.95, 0, 1.9, 1.9, 0.12, 'kraft'),
      box(rx - 1.05, ry - 0.95, 0.12, 1.9, 0.12, 0.42, 'kraft'), box(rx - 1.05, ry - 0.83, 0.12, 0.12, 1.66, 0.42, 'kraft'),
      box(rx + 0.73, ry - 0.83, 0.12, 0.12, 1.66, 0.42, 'kraft'), box(rx - 1.05, ry + 0.83, 0.12, 1.9, 0.12, 0.42, 'kraft'),
      pawn(rx + 1.35, ry + 0.15, 0, true), pawn(...PENNY, 0, false), pawn(...OWNER, 0, false),
    ];
    out.push(...coins(hx + 0.35, hy + 0.35, 0.14, s.piles.hosting, undefined, tray.map(([a, b]) => [a * 0.9, b])));
    out.push(...coins(tx + 0.3, ty + 0.35, 0.14, s.piles.translator, undefined, tray));
    out.push(...coins(dx + 0.35, dy + 0.35, 0.14, s.piles.design, undefined, tray.map(([a, b]) => [a * 0.9, b])));
    out.push(...coins(rx - 0.1, ry, 0.12, s.piles.thief, undefined, tray));
    return out;
  }

  function ground() {
    // A square with its left and right corners cut, so its edges run with the walls.
    const e = 8.1, c = 6.5, hex = [[-e, -e], [e - c, -e], [e, c - e], [e, e], [c - e, e], [-e, e - c]];
    const top = hex.map(([x, y]) => at(x, y)), low = hex.map(([x, y]) => at(x, y, -0.55));
    const shade = g.createLinearGradient(top[4][0], 0, top[2][0], 0); shade.addColorStop(0, '#f4eee5'); shade.addColorStop(1, '#ddd3c5');
    face([top[4], top[3], top[2], low[2], low[3], low[4]], shade, 0.8);
    face([top[3], low[3]], '#0000', 0.8);
    face(top, '#fffdf9', 0.8);
    face([top[0], top[1], top[2], low[2], low[3], low[4], top[4], top[5]], 'transparent', 1.8);
  }
  function shadows(list) {
    g.fillStyle = 'rgb(28 24 20 / 0.075)'; g.beginPath();
    for (const b of list) {
      if (!b.shadow) continue;
      const k = (b.z1) * 0.5, lift = b.z0 * 0.5;
      if (b.round) { const [px, py] = at((b.x0 + b.x1) / 2 + 0.3, (b.y0 + b.y1) / 2 - 0.3); g.moveTo(px + 0.5 * unit, py); g.ellipse(px, py, 0.5 * unit, 0.16 * unit, 0, 0, 7); continue; }
      const p = [[b.x0, b.y1], [b.x0, b.y0], [b.x1, b.y1]].map(([x, y]) => at(x + lift, y - lift));
      const q = [[b.x0, b.y0], [b.x1, b.y0], [b.x1, b.y1]].map(([x, y]) => at(x + k, y - k));
      const hull = [p[0], p[1], q[0], q[1], q[2], p[2]];
      hull.forEach(([x, y], i) => (i ? g.lineTo(x, y) : g.moveTo(x, y))); g.closePath();
    }
    g.fill('nonzero');
  }

  function paint() {
    g.setTransform(ratio, 0, 0, ratio, 0, 0); g.clearRect(0, 0, canvas.width, canvas.height); g.lineJoin = 'round';
    ground();
    const list = [
      ...wall(OUTER, 0.34, 0.86, 'paper', 'outer'), ...wall(INNER, 0.34, 1.02, 'card', 'inner'),
      box(-1.3, -1.12, 0, 2.6, 2.24, PLINTH, 'ink'), ...coins(0, 0, PLINTH, s.vault, signedTone), ...homes(),
    ];
    if (s.lid > 0.01) list.push(box(-1.42, -1.24, mix(5, Math.max(PLINTH + 0.02, PLINTH + Math.min(10, s.vault) * H + 0.02), s.lid), 2.84, 2.48, 0.22, 'kraft'));
    for (const n of s.notes) list.push(note(n));
    for (const c of s.flying) list.push(stack(c.x, c.y, c.z, c.n, () => PAPER.hot));
    for (const [name, half] of [['outer', OUTER], ['inner', INNER]]) {
      for (let i = 0; i < Math.min(12, s.marks[name]); i++) list.push(note({ x: -1.15 - (i % 4) * 0.5, y: half + 0.32 + Math.floor(i / 4) * 0.48, z: 0, dark: true }));
    }
    shadows(list);
    for (const b of sorted(list)) b.paint();
    onFrame?.(anchors());
  }
  const anchors = () => {
    const p = {};
    for (const side of Object.keys(SIDES)) { const [x, y] = spot(side, HOME); p[side] = at(x + 0.95, y + 0.95); }
    p.penny = at(PENNY[0] + 0.25, PENNY[1] + 0.25); p.owner = at(...OWNER, 1.6);
    return p;
  };

  // --- what happens -------------------------------------------------------
  const door = (name, side, open) => tween(s.doors, name + side, open ? 1 : 0, 220);
  async function hop(n, path, ms) {
    for (const [x, y, high = 0.35, end = 0] of path) {
      const from = [n.x, n.y, n.z], far = Math.hypot(x - n.x, y - n.y);
      await play(Math.max(160, ms * far), (t) => { n.x = mix(from[0], x, t); n.y = mix(from[1], y, t); n.z = mix(from[2], end, t) + Math.sin(Math.PI * t) * high; });
    }
  }
  async function bounce(n, name, side) {
    const half = name === 'outer' ? OUTER : INNER, [x, y] = spot(side, half + 0.9 + Math.random() * 0.3, (Math.random() - 0.5) * 0.8);
    const from = [n.x, n.y];
    play(420, (t) => { s.shake[name + side] = 0.14 * Math.exp(-7 * t) * Math.cos(26 * t) * (1 - t); });
    await play(420, (t) => { n.x = mix(from[0], x, ease(t)); n.y = mix(from[1], y, ease(t)); n.z = Math.abs(Math.sin(Math.PI * 2 * t)) * 0.45 * (1 - t); });
    s.shake[name + side] = 0;
    await wait(260);
    s.notes.splice(s.notes.indexOf(n), 1); s.marks[name]++; draw();
  }
  function request(from) {
    const dark = from === 'thief', [x, y] = dark ? spot('thief', HOME - 1.2) : [PENNY[0] - 0.3, PENNY[1] - 0.3];
    const n = { x, y, z: 0.4, dark }; s.notes.push(n); return n;
  }
  const lane = (from, side) => (from === 'thief' || side === 'thief' ? (from === 'thief' ? [] : [spot('thief', OUTER + 1.1)]) : side === 'hosting' ? [spot(side, OUTER + 1.1)] : [spot('hosting', OUTER + 1.1)]);
  const entry = (from, side) => (from === 'thief' || side === 'thief' ? 'thief' : 'hosting');

  // Someone asks for money, and the wall named in `stop` says no.
  async function refuse({ from, side, stop, over: jump }) {
    const n = request(from), gate = entry(from, side);
    await hop(n, lane(from, side), 85);
    if (stop === 'chain') {
      if (jump) await hop(n, [[...spot(gate, OUTER + 0.7), 0.1], [...spot(gate, INNER + 1), 1.7]], 130);
      else { await door('outer', gate, true); await hop(n, [spot(gate, INNER + 0.9)], 90); door('outer', gate, false); }
      await hop(n, [[...spot(gate, INNER + 0.22), 0.05]], 60); await bounce(n, 'inner', gate);
    } else { await hop(n, [[...spot(gate, OUTER + 0.22), 0.05]], 60); await bounce(n, 'outer', gate); }
  }
  // Someone asks, and the ask waits at HELM's gate for the owner.
  async function hold({ from, id }) {
    const n = request(from); n.id = id;
    await hop(n, [...lane(from, 'hosting'), [...spot('hosting', OUTER + 0.4), 0.1]], 85);
  }
  async function send({ from, side, amount, id, over: jump }) {
    let n = s.notes.find((x) => x.id && x.id === id);
    const gate = entry(from, side);
    if (!n) { n = request(from); await hop(n, lane(from, side), 85); }
    if (jump) await hop(n, [[...spot(gate, OUTER + 0.7), 0.1], [...spot(gate, INNER + 1), 1.7]], 130);
    else { await door('outer', gate, true); await hop(n, [spot(gate, INNER + 0.9)], 90); door('outer', gate, false); }
    await door('inner', gate, true); await hop(n, [spot(gate, 1.5)], 90); door('inner', gate, false);
    s.notes.splice(s.notes.indexOf(n), 1);
    await pay(side, amount);
  }
  async function pay(side, amount) {
    const whole = Math.round(amount); if (!whole) return;
    const parts = []; for (let left = whole; left > 0; left -= 5) parts.push(Math.min(5, left));
    await Promise.all([door('outer', side, true), door('inner', side, true)]);
    await Promise.all(parts.map(async (n, i) => {
      await wait(i * 130);
      const c = { x: 0, y: 0, z: PLINTH + 0.5, n }; s.vault -= n; s.flying.push(c);
      await play(760, (t) => {
        const e = t < 0.5 ? 2 * t * t : 1 - (2 - 2 * t) ** 2 / 2, d = e * (HOME - 0.2);
        [c.x, c.y] = spot(side, d);
        c.z = d < 1.9 ? mix(PLINTH + 0.6, 0.04, (d / 1.9) ** 1.5) : d < 5.2 ? 0.04 : mix(0.04, 0.14, (d - 5.2) / 1.35) + Math.sin(Math.PI * Math.min(1, (d - 5.2) / 1.35)) * 0.9;
      });
      s.flying.splice(s.flying.indexOf(c), 1); s.piles[side] += n;
    }));
    door('outer', side, false); door('inner', side, false);
  }

  function size() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    ratio = Math.min(2.5, devicePixelRatio || 1); canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio);
    unit = Math.min(w / 14, h / 12.3); cx = w / 2; cy = h / 2 - unit * 0.1; draw();
  }
  new ResizeObserver(size).observe(canvas); document.fonts.ready.then(draw); size();

  return {
    refuse, hold, send, wait,
    preview(n) { s.signed = 0; s.lid = 0; tween(s, 'vault', n, 160); },
    // One signature reaches both walls, and the coins become money.
    async open(n) {
      s.lid = 0; s.vault = n;
      const slip = { x: OWNER[0] + 0.4, y: OWNER[1] + 0.4, z: 0.7, signed: true }, twin = { ...slip };
      s.notes.push(slip, twin);
      await Promise.all([hop(slip, [[-OUTER + 0.17, -OUTER + 0.17, 1.6, 0.86]], 240), hop(twin, [[-INNER + 0.17, -INNER + 0.17, 2.6, 1.02]], 150)]);
      await tween(s, 'signed', 130, 700, (t) => t * t);
      await wait(500); s.notes = s.notes.filter((x) => x !== slip && x !== twin); draw();
    },
    async approve(id) {
      const ask = s.notes.find((x) => x.id === id), slip = { x: OWNER[0] + 0.4, y: OWNER[1] + 0.4, z: 0.7, signed: true };
      if (!ask) return;
      s.notes.push(slip); await hop(slip, [[ask.x, ask.y, 3.2, 0.1]], 60);
      s.notes.splice(s.notes.indexOf(slip), 1); ask.signed = true; draw();
    },
    close() { return tween(s, 'lid', 1, 620, spring); },
    set({ left, piles, open }) { s.vault = left; s.signed = open || left ? 130 : 0; Object.assign(s.piles, piles); draw(); },
    drop(id) { s.notes = s.notes.filter((n) => n.id !== id); draw(); },
  };
}
