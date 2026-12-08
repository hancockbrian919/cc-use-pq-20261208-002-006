import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { sealJournal, compareJournal } from '../lib/journal/checkpoint.js';
import { dailyReconciliation, explainRequest } from '../lib/dispatch/recover.js';
import { estimateRequest } from '../lib/intake/profile.js';
import { openDesk } from '../lib/database.js';
import { initialize, activatePolicy } from '../lib/policy/activate.js';
import { previewPolicy } from '../lib/policy/preview.js';
import { ingestResults } from '../lib/dispatch/import-results.js';
import { operationsQueue } from '../lib/dispatch/worklist.js';
import { stage, cancel, sweep } from '../lib/dispatch/stage.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { flagUncertain, settle } from '../lib/dispatch/closeout.js';
import { auditDesk } from '../lib/journal/audit.js';
import { examineEvidence, exportEvidence } from '../lib/journal/evidence.js';
import { listRequests, policyIdentity, quotaStatus, readEventPage, requestStatus } from '../lib/journal/inspect.js';
import { attestSyntheticChannel } from '../lib/relay/observe.js';
import { claimPacket, installRelay, openRelay, recordRelayResult } from '../lib/relay/hub.js';
import { installReceiver, listReceiverRecords, openReceiver, recordReceiverDelivery } from '../lib/receiver/registry.js';
import { closeTakeover, takeoverStatus } from '../lib/takeover/close.js';
import { explainSignatures } from '../lib/takeover/explain.js';
import { grantTakeover, listTakeoverGrants } from '../lib/takeover/grant.js';
import { packSupplement, submitSupplement } from '../lib/takeover/submit.js';
import { check, readJson } from '../lib/format.js';
import { generateIdentity } from '../lib/signature.js';

function keys(path) {
  const { privateKey, publicKey } = generateIdentity();
  mkdirSync(path, { mode: 0o700 });
  const privatePath = join(path, 'private.json');
  const publicPath = join(path, 'public.json');
  writeFileSync(privatePath, JSON.stringify({ privateKey }), { mode: 0o600, flag: 'wx' });
  writeFileSync(publicPath, JSON.stringify({ publicKey }), { mode: 0o644, flag: 'wx' });
  return { privatePath, publicPath };
}

const commands = {
  'keygen': [null, ['path'], [], a => keys(a.path)],
  'init': [openDesk, ['input'], ['now'], (a, db) => initialize(db, a.input, a.now)],
  'activate': [openDesk, ['input'], ['now'], (a, db) => activatePolicy(db, a.input, a.now)],
  'preview': [openDesk, ['input'], ['now'], (a, db) => previewPolicy(db, a.input, a.now)],
  'estimate': [openDesk, ['input'], ['now'], (a, db) => estimateRequest(db, a.input, a.now)],
  'reserve': [openDesk, ['input'], ['now'], (a, db) => stage(db, a.input, a.now)],
  'cancel': [openDesk, ['id'], ['now'], (a, db) => cancel(db, a.id, a.now)],
  'sweep': [openDesk, [], ['now'], (a, db) => sweep(db, a.now)],
  'depart': [openDesk, ['id','input','key'], ['now'], (a, db) => dispatch(db, a.id, a.input, a.key, a.now)],
  'settle': [openDesk, ['id','input'], ['now'], (a, db) => settle(db, a.id, a.input, a.now)],
  'collect': [openDesk, ['input'], ['now'], (a, db) => ingestResults(db, a.input, a.now)],
  'worklist': [openDesk, [], ['route','limit','now'], (a, db) => operationsQueue(db, a.now, a)],
  'uncertain': [openDesk, ['id'], ['now'], (a, db) => flagUncertain(db, a.id, a.now)],
  'status': [openDesk, ['id'], ['now'], (a, db) => requestStatus(db, a.id, a.now)],
  'quota': [openDesk, [], ['now'], (a, db) => quotaStatus(db, a.now)],
  'list': [openDesk, [], ['state','route','after-id','limit'], (a, db) =>
    listRequests(db, { state: a.state, route: a.route, after: a['after-id'], limit: a.limit })],
  'events': [openDesk, [], ['id','after','limit'], (a, db) => readEventPage(db, a)],
  'seal': [openDesk, ['key'], ['now'], (a, db) => sealJournal(db, a.key, a.now)],
  'compare-seal': [openDesk, ['input','trust'], [], (a, db) => compareJournal(db, a.input, readJson(a.trust).issuerKey)],
  'day-report': [openDesk, ['day'], ['route','limit','after-id'], (a, db) =>
    dailyReconciliation(db, a.day, { route: a.route, limit: a.limit, after: a['after-id'] })],
  'as-of': [openDesk, ['id','now'], [], (a, db) => explainRequest(db, a.id, a.now)],
  'audit': [openDesk, [], [], (_, db) => auditDesk(db)],
  'evidence': [openDesk, ['id'], [], (a, db) => exportEvidence(db, a.id)],
  'policy-identity': [openDesk, ['version'], [], (a, db) => policyIdentity(db, a.version)],
  'verify': [null, ['input','trust'], [], a => examineEvidence(a.input, readJson(a.trust))],
  'relay-init': [openRelay, ['input'], [], (a, db) => installRelay(db, a.input)],
  'relay-attest': [openRelay, ['input','key'], ['now'], (a, db) => attestSyntheticChannel(db, a.input, a.key, a.now)],
  'relay-claim': [openRelay, ['input','channel'], ['now'], (a, db) => claimPacket(db, a.input, a.channel, a.now)],
  'relay-record': [openRelay, ['id','input','key'], ['now'], (a, db) => recordRelayResult(db, a.id, a.input, a.key, a.now)],
  'receiver-init': [openReceiver, ['input'], [], (a, db) => installReceiver(db, a.input)],
  'receiver-record': [openReceiver, ['input','key'], ['now'], (a, db) => recordReceiverDelivery(db, a.input, a.key, a.now)],
  'receiver-list': [openReceiver, [], [], (_, db) => listReceiverRecords(db)],
  'takeover-grant': [openDesk, ['input','key'], ['now'], (a, db) => grantTakeover(db, a.input, a.key, a.now)],
  'takeover-pack': [null, ['input','key'], [], a => packSupplement(a.input, a.key)],
  'takeover-submit': [openDesk, ['input'], ['key','now'], (a, db) => submitSupplement(db, a.input, a.key ?? null, a.now)],
  'takeover-close': [openDesk, ['id'], ['now'], (a, db) => closeTakeover(db, a.id, a.now)],
  'takeover-status': [openDesk, ['id'], ['now'], (a, db) => takeoverStatus(db, a.id, a.now)],
  'takeover-list': [openDesk, [], ['route','limit','now'], (a, db) => listTakeoverGrants(db, { route: a.route ?? null, limit: a.limit ?? 50 })],
  'signatures': [openDesk, ['id'], ['now'], (a, db) => explainSignatures(db, a.id, a.now)]
};

// 业务动词别名：同一套办理逻辑，兼容按中文语义/参考命名调用。
const aliases = {
  'takeover-assign': 'takeover-grant',
  'assign-takeover': 'takeover-grant',
  'grant-takeover': 'takeover-grant',
  'assign-old': 'takeover-grant',
  'old-assign': 'takeover-grant',
  'takeover-delegate': 'takeover-grant',
  'takeover-evidence': 'takeover-submit',
  'takeover-supplement': 'takeover-submit',
  'takeover-collect': 'takeover-submit',
  'submit-takeover': 'takeover-submit',
  'supplement-pack': 'takeover-pack',
  'pack-takeover': 'takeover-pack',
  'close-takeover': 'takeover-close',
  'close-old': 'takeover-close',
  'case-close': 'takeover-close',
  'close-case': 'takeover-close',
  'signature-explain': 'signatures',
  'explain-signatures': 'signatures',
  'signature-list': 'signatures',
  'receiver-receipt': 'receiver-record',
  'receiver-records': 'receiver-list',
  'receiver-export': 'receiver-list',
  'takeovers': 'takeover-list'
};

function settings(spec) {
  const [open, required, optional] = spec;
  return { required: open ? ['db', ...required] : required, optional };
}

function help() {
  process.stdout.write('遥测外发台\n');
  for (const [name, spec] of Object.entries(commands)) {
    const { required, optional } = settings(spec);
    const fields = [...required.map(k => '--' + k + ' <值>'), ...optional.map(k => '[--' + k + ' <值>]')];
    process.stdout.write(name + ' ' + fields.join(' ') + '\n');
  }
}

function run(argv) {
  const [requested, ...flags] = argv;
  if (requested === undefined || requested === '--help') {
    help();
    return;
  }
  const name = aliases[requested] ?? requested;
  check(Object.hasOwn(commands, name), 'usage', '无此命令');
  const spec = commands[name];
  const { required, optional } = settings(spec);
  const options = Object.fromEntries([...required, ...optional].map(f => [f, { type: 'string', multiple: true }]));
  const { values } = parseArgs({ options, args: flags });
  for (const field of required) check(values[field]?.[0], 'usage', '缺少 --' + field);
  const input = Object.create(null);
  for (const [field, items] of Object.entries(values)) {
    check(items.length === 1, 'usage', '不能重复指定 --' + field);
    const [value] = items;
    if (['now','version','after','limit','day'].includes(field)) {
      check(/^\d+$/u.test(value), 'usage', '需要十进制整数 --' + field);
      input[field] = Number(value);
    } else if (field === 'input') {
      input[field] = readJson(value);
    } else if (field === 'key') {
      input[field] = readJson(value, 4096).privateKey;
    } else {
      input[field] = value;
    }
  }
  if (optional.includes('now') && input.now === undefined) input.now = Date.now();
  const db = spec[0]?.(input.db);
  try {
    const result = spec[3](input, db);
    process.stdout.write(JSON.stringify(result) + '\n');
    if (name === 'audit' && !result.ok) process.exitCode = 2;
  } finally {
    db?.close();
  }
}

try {
  run(process.argv.slice(2));
} catch (error) {
  process.stderr.write(JSON.stringify({ code: error.code ?? 'failed', message: error.message }) + '\n');
  process.exitCode = 1;
}
