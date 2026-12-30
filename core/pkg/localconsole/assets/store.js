// What the page knows: the acts as the console sends them, and how it stands
// with the console itself.
const KEY = 'helm-console-key';

export const store = {
  acts: [], // act.id is its place + 1; an act that has not come yet leaves its place empty
  line: [], // the same acts in the order in which they happened
  epoch: 0, rev: 0, journal: null, state: null,
  link: 'opening', // opening, live, locked, lost or gone
  loaded: false,
};

const listeners = new Set();
export const listen = (fn) => { listeners.add(fn); };
const tell = (change) => { for (const fn of listeners) fn(change); };

export class Refused extends Error {
  constructor(status, body) { super(body?.text || 'The console did not answer.'); this.status = status; this.code = body?.error; }
}

// call asks the console for something.
export async function call(path, body, signal) {
  const key = sessionStorage.getItem(KEY);
  if (!key && path !== 'open') throw new Refused(0, { text: 'The console has stopped. Start it again in the terminal.' });
  const headers = { Authorization: `Bearer ${key || ''}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const answer = await fetch(`/api/${path}`, { method: body === undefined ? 'GET' : 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body), signal });
  const data = await answer.json().catch(() => null);
  if (!answer.ok) {
    if (answer.status === 401 && path !== 'open') link('locked');
    throw new Refused(answer.status, data);
  }
  return data;
}

function link(value) {
  if (store.link === value) return;
  store.link = value;
  tell({ link: true });
}

// open spends the code in the address for this page's key.
export async function open() {
  const code = location.hash.slice(1);
  if (/^[\w-]{40,}$/.test(code)) {
    history.replaceState(null, '', location.pathname + location.search);
    try { sessionStorage.setItem(KEY, (await call('open', { code })).key); } catch (error) {
      if (!(error instanceof Refused)) { link('lost'); return; }
      if (!sessionStorage.getItem(KEY)) { link('locked'); return; }
    }
  }
  if (!sessionStorage.getItem(KEY)) { link('locked'); return; }
  follow();
  look();
}

// inLine puts the calls that have no record, which are found later, among the
// others by their time. The record keeps its own order.
function inLine(acts) {
  const late = acts.filter((act) => act.outcome === 'UNRECORDED').sort((a, b) => a.at - b.at), line = [];
  if (!late.length) return acts;
  let next = 0;
  for (const act of acts) {
    if (!act || act.outcome === 'UNRECORDED') continue;
    while (next < late.length && act.at > late[next].at) line.push(late[next++]);
    line.push(act);
  }
  return line.concat(late.slice(next));
}

const pause = (ms) => new Promise((done) => { setTimeout(done, ms); });

// follow takes in every act there is and then waits for each new one.
async function follow() {
  let waiting = false, misses = 0;
  while (store.link !== 'locked') {
    try {
      const batch = await call(`acts?epoch=${store.epoch}&rev=${store.rev}${waiting ? '&wait=1' : ''}`);
      const anew = batch.epoch !== store.epoch;
      if (anew) { store.acts = []; store.epoch = batch.epoch; }
      const fresh = [];
      for (const act of batch.acts) {
        if (!store.acts[act.id - 1]) fresh.push(act);
        act.epoch = batch.epoch; // An answer names the journal that the person saw.
        store.acts[act.id - 1] = act;
      }
      if (anew || batch.acts.length) store.line = inLine(store.acts);
      store.rev = batch.rev; store.journal = batch.journal;
      waiting = batch.acts.length === 0; misses = 0;
      const first = !store.loaded;
      if (waiting && batch.journal.ready) store.loaded = true;
      link('live');
      tell({ acts: batch.acts.length > 0 || (first && store.loaded), anew, fresh, first });
    } catch (error) {
      if (error instanceof Refused && error.status === 401) return;
      // A console that is started again has other keys, and another program can
      // take its place. So the page gives its key up and sends nothing more.
      if (!(error instanceof Refused) && ++misses > 1) { sessionStorage.removeItem(KEY); link('gone'); return; }
      link('lost');
      waiting = false;
      await pause(1500);
    }
  }
}

// know takes in what an answer said of the state, before look asks again.
export function know(news) {
  if (!store.state || Object.entries(news).every(([name, value]) => store.state[name] === value)) return;
  store.state = { ...store.state, ...news };
  tell({ state: true });
}

// look asks which agents are on this computer until one of them is recorded.
async function look() {
  while (store.link !== 'locked' && store.link !== 'gone') {
    try {
      const state = await call('state');
      if (JSON.stringify(state) !== JSON.stringify(store.state)) { store.state = state; tell({ state: true }); }
    } catch { /* follow says that the console is gone */ }
    await pause(!store.state?.clients ? 700 : store.acts.length ? 15000 : 2000);
  }
}
