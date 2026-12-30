// Every word the page says about an act, in one place.
export const outcomes = {
  ALLOWED: { word: 'Allowed', look: 'allowed', says: 'The Kernel allowed it.' },
  NO_RULE: { word: 'Passed', look: 'plain', says: 'No rule is about calls like this, so the Kernel let it pass.' },
  DENIED: { word: 'Stopped', look: 'stopped', says: 'It did not run.' },
  REFUSED: { word: 'Stopped', look: 'stopped', says: 'It did not run. The Kernel could not decide.' },
  WAITING: { word: 'Waits for you', look: 'waiting', says: '' },
  MISSING: { word: 'Missing', look: 'hole', says: 'Receipts that stood here are gone.' },
  UNREADABLE: { word: 'Unreadable', look: 'hole', says: 'This line of the log was damaged.' },
  UNRECORDED: { word: 'No receipt', look: 'hole', says: 'The agent’s history lists this action and the Kernel has no receipt of it. It ran past the Kernel, or the agent dropped it before it asked.' },
};
const waits = {
  yes: { word: 'You said yes', look: 'allowed', says: '' },
  used: { word: 'You said yes', look: 'allowed', says: 'It went through, once.' },
  late: { word: 'You said yes', look: 'plain', says: 'It did not run. Your yes ended before the agent tried again.' },
  no: { word: 'You said no', look: 'stopped', says: 'It did not run.' },
  '': { word: 'Not answered', look: 'stopped', says: 'It did not run. The agent has to try again.' },
};
const byRule = { word: 'Allowed', look: 'allowed', says: 'Your rule allows it.' };
// What the person decided says so, by a yes or by a rule.
export const outcomeOf = (act) => (act.outcome === 'WAITING' && act.wait !== 'open' && waits[act.wait || '']) || (act.outcome === 'ALLOWED' && (act.yes ? waits.used : act.rules?.length && byRule)) || outcomes[act.outcome] || { word: act.outcome, look: 'plain', says: '' };

const reasons = {
  EGRESS_DESTINATION_UNDETERMINED: 'The Kernel could not read where it would connect.',
  DRAFT_TARGET_OUTSIDE_WORKSPACE_SCOPE: 'The file is outside the project.',
  TRUST_MATERIAL_ACCESS_DENIED: 'It reaches for the Kernel’s own keys or log.',
  TOOL_INPUT_TOO_LARGE: 'The call is too large to read in full.',
  HOOK_DEADLINE: 'The Kernel ran out of time, so the answer was no.',
  HOOK_PAYLOAD_UNREADABLE: 'The Kernel could not read the call, so the answer was no.',
  INBOX_POLICY_PROFILE_UNAVAILABLE: 'The Kernel could not read its policy, so the answer was no.',
  INBOX_SIGNER_UNAVAILABLE: 'The Kernel could not sign, so the answer was no.',
  INBOX_RECEIPT_PERSISTENCE_UNAVAILABLE: 'The Kernel could not write the log, so the answer was no.',
  RULE_NEVER: 'Your rule forbids it.',
  RULE_ASK: 'Your rule asks you first.',
  RULE_SET_UNAVAILABLE: 'The Kernel cannot tell which of your rules are on, so the answer is no.',
};
// byDefault says that HELM stopped it because nobody has allowed it yet, so the
// person can.
const defaults = ['EGRESS_ALLOWLIST_EMPTY', 'EGRESS_DESTINATION_NOT_ALLOWED', 'OPERATE_PERMISSIONS_EMPTY', 'OPERATE_PERMISSION_NOT_GRANTED'];
const byNobody = (act) => !act.rules?.length && defaults.includes(act.reason);
export const byDefault = (act) => act.outcome === 'DENIED' && byNobody(act);

// What is out of the ordinary in a call, as the console found it.
const odds = { volume: 'Deletes a volume', bucket: 'Deletes from a bucket', server: 'Deletes a server', cluster: 'Deletes in a cluster', force: 'Force push', secret: 'Reads a secret', root: 'Runs as root', publish: 'Publishes', deploy: 'Deploys', outside: 'Deletes outside the project', host: 'New address' };
export const oddOf = (act) => (act.odd ? odds[act.odd.split(' ')[0]] || 'Unusual' : '');
// graveOf says that a yes to it can do harm that a second look would have spared.
export const graveOf = (act) => Boolean(act.odd) && !act.odd.startsWith('host');
export const times = (n) => (n === 1 ? 'once' : n === 2 ? 'twice' : `${number.format(n)} times`);

// doesOf is what an act does that nobody allowed yet, where its first line does
// not say so already.
const doesOf = (act) => (act.reason.startsWith('EGRESS_') ? 'Connects to a new address' : act.odd ? '' : act.files ? 'Deletes files' : effects[plainEffect((act.effects || []).find((type) => plainEffect(type) !== 'shell_command') || '')] || '');
export const reasonOf = (act) => (act.empties ? `It would empty the database on ${act.empties.server}.` : act.refused ? 'You said no to this call before.'
  : byNobody(act) ? [doesOf(act), 'Agents may not until you allow it.'].filter(Boolean).join('. ') : reasons[act.reason] || act.reason || '');
// whyOf is the same for a row of the list: a few words.
export const whyOf = (act) => (act.empties || !byNobody(act) ? reasonOf(act).replace(/\.$/, '') : [doesOf(act), 'not allowed yet'].filter(Boolean).join(', '));

const effects = {
  shell_command: 'Runs a command', network_egress: 'Connects to the network', secret_read: 'Reads a secret', file_write: 'Writes a file', file_draft: 'Writes a file',
  mcp_tool_call: 'Uses a tool of a server', memory_write: 'Writes to its memory', recurring_loop: 'Starts a loop', deploy_publish: 'Publishes',
  payment_initiate: 'Pays', validation_run: 'Runs a check', tainted_context: 'Follows words from outside',
};
const plainEffect = (type) => type.toLowerCase().replace('workstation_', '');
export function effectOf(type) {
  const name = plainEffect(type);
  return effects[name] || name.replaceAll('_', ' ');
}

// nameOf is the word by which a routine act is known: the program or the verb.
export function nameOf(act) {
  if (act.verb) return act.verb;
  const words = oneLine(act.object).replace(/^cd \S+ (?:&&|;) /, '').split(' ');
  return (words.find((word) => !/^\w+=/.test(word)) || act.tool || '').split('/').pop();
}

export const clients = { 'claude-code': 'Claude Code', codex: 'Codex', hermes: 'Hermes', deepseek: 'DeepSeek' };
export const clientOf = (id) => clients[id] || id || 'Unknown agent';

const plural = new Intl.PluralRules('en');
const number = new Intl.NumberFormat('en');
export const count = (n, one, many) => `${number.format(n)} ${plural.select(n) === 'one' ? one : many}`;
export const figure = (n) => number.format(n);

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
const exact = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const date = new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long' });
const short = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long' });
export const dateOf = (at) => short.format(at);
export const timeOf = (at) => (at ? clock.format(at) : '');
const stamp = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const daily = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
export const shortDay = (at) => daily.format(at);
export const stampOf = (at) => (at ? stamp.format(at) : '');
export const momentOf = (at) => (at ? exact.format(at) : 'Time unknown');
export function dayOf(at, now = Date.now()) {
  const start = (value) => new Date(value).setHours(0, 0, 0, 0);
  const days = Math.round((start(now) - start(at)) / 864e5);
  return days === 0 ? 'Today' : days === 1 ? 'Yesterday' : date.format(at);
}

// agoOf is how long something has lasted, in the largest unit that says it.
export function agoOf(at, now = Date.now()) {
  const minutes = Math.max(0, Math.floor((now - at) / 6e4)), hours = Math.floor(minutes / 60);
  return minutes < 1 ? 'less than a minute' : minutes < 60 ? `${minutes} min` : hours < 48 ? `${hours} h` : count(Math.floor(hours / 24), 'day', 'days');
}

export const projectOf = (act) => (act.workspace || '').split(/[\\/]/).filter(Boolean).pop() || '';
// plainly shows what a font leaves out or turns round, such as a mark that makes
// the rest of a line run backwards.
export const plainly = (text) => text.replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]/gu, (sign) => (sign === '\n' || sign === '\t' ? sign : `\\u{${sign.codePointAt(0).toString(16)}}`));
export const oneLine = (text) => plainly((text || '').trim().replace(/\s*\n\s*/g, ' ↵ ').replace(/\s+/g, ' '));
// titleOf is the act in one line, for a label or a screen reader.
export function titleOf(act) {
  if (act.outcome === 'MISSING') return `${count(act.missing || 1, 'receipt', 'receipts')} missing`;
  if (act.outcome === 'UNREADABLE') return 'A damaged line';
  return oneLine([act.verb, act.object].filter(Boolean).join(' ')) || `${act.tool || 'An action'}, ${act.seeking ? 'loading the command' : 'command not saved'}`;
}
