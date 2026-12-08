import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../lib/format.js';
import { spkiFingerprint } from '../lib/signature.js';

const root = mkdtempSync(join(tmpdir(), 'egress-demo-'));
const file = fileURLToPath(new URL('../bin/egress.js', import.meta.url));
const source = JSON.parse(readFileSync(new URL('../examples/sample.json', import.meta.url), 'utf8'));
const baseline = source.measurements[0].at;

function jsonFile(name, content) {
  const path = join(root, name + '.json');
  writeFileSync(path, JSON.stringify(content));
  return path;
}

function run(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function runFail(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.notEqual(result.status, 0, `命令应当失败：${command}\n${result.stdout}\n${result.stderr}`);
  const line = result.stderr.split('\n').find(item => item.startsWith('{'));
  return { status: result.status, ...JSON.parse(line) };
}

function key(name) {
  const paths = run('keygen', '--path', join(root, name));
  return {
    publicKey: JSON.parse(readFileSync(paths.publicPath)).publicKey,
    path: paths.privatePath
  };
}

function sample() {
  const deskKey = key('desk');
  const witness = key('relay');
  const control = ['--db', join(root, 'desk.sqlite')];
  const local = ['--db', join(root, 'relay.sqlite')];
  const now = offset => ['--now', String(baseline + offset)];
  const route = {
    id: 'analysis', zone: 'line-a', purpose: 'forecast', endpoint: 'predictor.example.invalid',
    port: 443, pin: digest('forecast-host'), witness: witness.publicKey,
    fields: [{ name: 'heat', use: 'rounded', places: 1 }, { name: 'pressure', use: 'copy', places: 0 }],
    startMinute: 0, endMinute: 1440, dailyBytes: 50000, permitMinutes: 2, maxSampleAgeMinutes: 30
  };
  run('init', ...control, ...now(0), '--input', jsonFile('desk-profile', { issuerKey: deskKey.publicKey }));
  run('relay-init', ...local, '--input',
    jsonFile('relay-profile', { issuerKey: deskKey.publicKey, witnessKey: witness.publicKey }));
  run('activate', ...control, ...now(0), '--input', jsonFile('policy-one', { version: 1, routes: [route] }));
  const trust = run('policy-identity', ...control, '--version', '1');
  const reserved = run('reserve', ...control, ...now(10), '--input', jsonFile('batch', source));
  assert.deepEqual(reserved.removed, ['internal']);
  const pending = run('reserve', ...control, ...now(20), '--input', jsonFile('other', { ...source, id: 'trend-batch-b' }));
  const channel = digest('single-connection');
  const witnessBody = {
    id: reserved.id, route: route.id, version: 1, payloadHash: reserved.payloadHash,
    endpoint: route.endpoint, port: route.port, pin: route.pin, tls: '1.3', verified: true,
    observedAt: baseline + 25, channel
  };
  const proof = run('relay-attest', ...local, ...now(26), '--input', jsonFile('observed', witnessBody), '--key', witness.path);
  const { permit, payload } = run('depart', ...control, ...now(26), '--id', reserved.id, '--key', deskKey.path,
    '--input', jsonFile('channel', proof));
  assert.equal(payload.samples[0].metrics.heat, 10.1);
  assert.equal(Object.hasOwn(payload.samples[0].metrics, 'internal'), false);
  const packet = jsonFile('packet', { permit, payload });
  const claim = run('relay-claim', ...local, ...now(30), '--input', packet, '--channel', channel);
  assert.deepEqual(claim.payload, payload);
  const repeat = run('relay-claim', ...local, ...now(35), '--input', packet, '--channel', channel);
  assert.equal(repeat.replayed, true);
  assert.equal(Object.hasOwn(repeat, 'payload'), false);

  const next = jsonFile('policy-two', { version: 2, routes: [{ ...route, dailyBytes: reserved.bytes }] });
  const preview = run('preview', ...control, ...now(40), '--input', next);
  assert.equal(preview.routes[0].willCancel, 1);
  assert.equal(preview.routes[0].proposedHeadroom, 0);
  run('activate', ...control, ...now(40), '--input', next);
  const removed = run('status', ...control, ...now(50), '--id', pending.id);
  assert.equal(removed.state, 'cancelled');
  const unknown = run('uncertain', ...control, ...now(130000), '--id', reserved.id);
  assert.equal(unknown.charged, reserved.bytes);
  const body = jsonFile('observation', { result: 'delivered', observedAt: baseline + 60 });
  const result = run('relay-record', ...local, ...now(131000), '--id', reserved.id, '--input', body, '--key', witness.path);
  const settled = run('collect', ...control, ...now(131000), '--input', jsonFile('result', { observations: [result] }));
  assert.equal(settled.applied[0].state, 'delivered');
  const evidence = run('evidence', ...control, '--id', reserved.id);
  const verified = run('verify', '--input', jsonFile('evidence', evidence), '--trust', jsonFile('trust', trust));
  assert.equal(verified.observation, 'delivered');
  const audit = run('audit', ...control);
  assert.equal(audit.ok, true);
  return {
    removed: reserved.removed, olderReservation: removed.state, heldDuringUncertainty: unknown.charged,
    lateOutcome: verified.observation, audit: audit.ok
  };
}

// 第006题演练：原搬运方失联后，值守台把指定旧件补证接管给新搬运方；
// 接收端确证可核对原授权与载荷；检索未命中不放额；原回执迟到要过一致性审查；
// 新搬运方在自己有权线路上的普通新业务不受影响。
function takeoverAct() {
  const tb = Date.UTC(2026, 11, 8, 10);
  const at = offset => String(tb + offset);
  const desk2 = ['--db', join(root, 'desk-takeover.sqlite')];
  const relayOld = ['--db', join(root, 'relay-old.sqlite')];
  const relayNew = ['--db', join(root, 'relay-new.sqlite')];
  const receiverDb = join(root, 'receiver-takeover.sqlite');

  const deskKey = key('tk-desk');
  const oldCarrier = key('tk-old');
  const newCarrier = key('tk-new');
  const receiver = key('tk-rec');
  const receiverPin = spkiFingerprint(receiver.publicKey);

  const legacyRoute = {
    id: 'legacy-line', zone: 'plant-a', purpose: 'forecast',
    endpoint: 'predictor.example.invalid', port: 443, pin: receiverPin,
    witness: oldCarrier.publicKey,
    fields: [{ name: 'heat', use: 'rounded', places: 1 }, { name: 'pressure', use: 'copy', places: 0 }],
    startMinute: 0, endMinute: 1440, dailyBytes: 100000, permitMinutes: 2, maxSampleAgeMinutes: 60
  };
  const freshRoute = {
    id: 'new-line', zone: 'plant-b', purpose: 'forecast',
    endpoint: 'fresh.example.invalid', port: 8443, pin: digest('fresh-peer-pin'),
    witness: newCarrier.publicKey,
    fields: [{ name: 'heat', use: 'rounded', places: 1 }],
    startMinute: 0, endMinute: 1440, dailyBytes: 50000, permitMinutes: 5, maxSampleAgeMinutes: 60
  };
  run('init', ...desk2, '--now', at(0), '--input', jsonFile('tk-desk-profile', { issuerKey: deskKey.publicKey }));
  run('activate', ...desk2, '--now', at(0),
    '--input', jsonFile('tk-policy', { version: 1, routes: [legacyRoute, freshRoute] }));
  run('receiver-init', '--db', receiverDb, '--input',
    jsonFile('tk-receiver-profile', { issuerKey: deskKey.publicKey, receiverKey: receiver.publicKey }));
  run('relay-init', ...relayOld, '--input',
    jsonFile('tk-relay-old-profile', { issuerKey: deskKey.publicKey, witnessKey: oldCarrier.publicKey }));
  run('relay-init', ...relayNew, '--input',
    jsonFile('tk-relay-new-profile', { issuerKey: deskKey.publicKey, witnessKey: newCarrier.publicKey }));

  const legacyRequest = (id, sensor) => ({
    id, route: 'legacy-line', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor, at: tb, metrics: { heat: 42.56, pressure: 9.1 } }]
  });
  const reserveA = run('reserve', ...desk2, '--now', at(10), '--input', jsonFile('tk-batch-a', legacyRequest('legacy-a', 'sensor-a')));
  const reserveB = run('reserve', ...desk2, '--now', at(11), '--input', jsonFile('tk-batch-b', legacyRequest('legacy-b', 'sensor-b')));

  const sendLegacy = (id, reserve, offsets) => {
    const channel = digest('conn-' + id);
    const observedAt = tb + offsets.observed;
    const observation = {
      id, route: 'legacy-line', version: 1, payloadHash: reserve.payloadHash,
      endpoint: legacyRoute.endpoint, port: legacyRoute.port, pin: legacyRoute.pin,
      tls: '1.3', verified: true, observedAt, channel
    };
    const proof = run('relay-attest', ...relayOld, '--now', at(offsets.attest),
      '--input', jsonFile(`tk-channel-${id}`, observation), '--key', oldCarrier.path);
    const envelope = run('depart', ...desk2, '--now', at(offsets.depart), '--id', id,
      '--key', deskKey.path, '--input', jsonFile(`tk-proof-${id}`, proof));
    run('relay-claim', ...relayOld, '--now', at(offsets.claim),
      '--input', jsonFile(`tk-packet-${id}`, { permit: envelope.permit, payload: envelope.payload }), '--channel', channel);
    return { permit: envelope.permit, payload: envelope.payload };
  };
  const envA = sendLegacy('legacy-a', reserveA, { observed: 15, attest: 20, depart: 20, claim: 21 });
  const envB = sendLegacy('legacy-b', reserveB, { observed: 17, attest: 22, depart: 22, claim: 23 });

  run('uncertain', ...desk2, '--now', at(130000), '--id', 'legacy-a');
  run('uncertain', ...desk2, '--now', at(130001), '--id', 'legacy-b');

  // 旧件划归：一次资格只覆盖显式指定的两件，签名者是值守台。
  const grant = run('takeover-grant', ...desk2, '--now', at(131000), '--key', deskKey.path,
    '--input', jsonFile('tk-grant-input', { carrier: newCarrier.publicKey, ids: ['legacy-a', 'legacy-b'] }));
  assert.equal(grant.grantId, 'takeover-1');
  assert.deepEqual(grant.items.map(item => item.id), ['legacy-a', 'legacy-b']);

  // 接收端登记中只有 legacy-a 的独立签收；legacy-b 检索未命中。
  const recvA = run('receiver-record', '--db', receiverDb, '--key', receiver.path, '--now', at(132000),
    '--input', jsonFile('tk-recv-a', { packet: envA, receivedAt: tb + 30 }));
  const supplementBody = {
    grant: grant.grant, collectedAt: tb + 133000,
    reports: [
      { id: 'legacy-a', kind: 'receiver-receipt', receiverKey: receiver.publicKey, document: recvA },
      { id: 'legacy-b', kind: 'registry-miss', searchedAt: tb + 132500 }
    ]
  };
  const packed = run('takeover-pack', '--key', newCarrier.path,
    '--input', jsonFile('tk-supplement-body', supplementBody));
  const submitted = run('takeover-submit', ...desk2, '--now', at(133100),
    '--input', jsonFile('tk-supplement-packed', packed));
  const verdicts = Object.fromEntries(submitted.reports.map(report => [report.id, report.verdict]));
  assert.deepEqual(verdicts, { 'legacy-a': 'confirmed-delivery', 'legacy-b': 'record-not-found' });

  // 有接收端确证的 legacy-a 凭证据结案；只有检索未命中的 legacy-b 必须继续未明占额。
  const closedA = run('takeover-close', ...desk2, '--now', at(134000), '--id', 'legacy-a');
  assert.equal(closedA.state, 'delivered');
  assert.equal(closedA.basis, 'receiver-confirmation');
  const refusedClose = runFail('takeover-close', ...desk2, '--now', at(134001), '--id', 'legacy-b');
  assert.equal(refusedClose.code, 'insufficient_evidence');
  const statusB = run('status', ...desk2, '--now', at(134100), '--id', 'legacy-b');
  assert.equal(statusB.state, 'uncertain');
  assert.equal(statusB.charged, reserveB.bytes);
  const quotaHeld = run('quota', ...desk2, '--now', at(134200));
  const legacyUsedBefore = quotaHeld.routes.find(route => route.id === 'legacy-line').used;
  assert.equal(legacyUsedBefore, reserveA.bytes + reserveB.bytes);

  // 原搬运方重新在线，送回 legacy-a 的一致回执：只审查佐证，不改写、不重复放额。
  const carrierReceiptA = run('relay-record', ...relayOld, '--now', at(135000), '--id', 'legacy-a',
    '--input', jsonFile('tk-old-result-a', { result: 'delivered', observedAt: tb + 40 }), '--key', oldCarrier.path);
  const collectedA = run('collect', ...desk2, '--now', at(135001),
    '--input', jsonFile('tk-collect-a', { observations: [carrierReceiptA] }));
  assert.equal(collectedA.applied[0].state, 'delivered');
  assert.equal(collectedA.applied[0].review, 'consistent');
  const sigsA = run('signatures', ...desk2, '--now', at(135002), '--id', 'legacy-a');
  assert.equal(sigsA.allSignaturesVerified, true);
  assert.ok(sigsA.signatures.some(entry => entry.kind === 'receive' && entry.pinMatches));
  assert.ok(sigsA.signatures.some(entry => entry.kind === 'receipt-review' && entry.valid));
  const evidenceA = run('evidence', ...desk2, '--id', 'legacy-a');
  const trust1 = run('policy-identity', ...desk2, '--version', '1');
  const verifiedA = run('verify', '--input', jsonFile('tk-evidence-a', evidenceA),
    '--trust', jsonFile('tk-trust-1', trust1));
  assert.equal(verifiedA.observation, 'delivered');
  assert.equal(verifiedA.basis, 'receiver-confirmation');
  assert.equal(run('audit', ...desk2).ok, true);

  // legacy-b：原搬运方 absent 回执先归账释放一次；迟到的接收送达确证形成冲突材料，
  // 不能改写已明确结果，再次结案被拒，额度不重复释放。
  const carrierReceiptB = run('relay-record', ...relayOld, '--now', at(136000), '--id', 'legacy-b',
    '--input', jsonFile('tk-old-result-b', { result: 'absent', observedAt: tb + 50 }), '--key', oldCarrier.path);
  const collectedB = run('collect', ...desk2, '--now', at(136001),
    '--input', jsonFile('tk-collect-b', { observations: [carrierReceiptB] }));
  assert.equal(collectedB.applied[0].state, 'absent');
  assert.equal(collectedB.applied[0].charged, 0);
  const recvB = run('receiver-record', '--db', receiverDb, '--key', receiver.path, '--now', at(137000),
    '--input', jsonFile('tk-recv-b', { packet: envB, receivedAt: tb + 35 }));
  const packedConflict = run('takeover-pack', '--key', newCarrier.path,
    '--input', jsonFile('tk-supplement-conflict-body', {
      grant: grant.grant, collectedAt: tb + 137100,
      reports: [{ id: 'legacy-b', kind: 'receiver-receipt', receiverKey: receiver.publicKey, document: recvB }]
    }));
  const conflictSubmit = run('takeover-submit', ...desk2, '--now', at(137200),
    '--input', jsonFile('tk-supplement-conflict-packed', packedConflict));
  assert.equal(conflictSubmit.reports[0].consistency, 'conflict');
  const conflictClose = runFail('takeover-close', ...desk2, '--now', at(137300), '--id', 'legacy-b');
  assert.equal(conflictClose.code, 'evidence_conflict');
  const statusBAfter = run('status', ...desk2, '--now', at(137400), '--id', 'legacy-b');
  assert.equal(statusBAfter.state, 'absent');
  assert.equal(statusBAfter.charged, 0);
  const replayB = run('collect', ...desk2, '--now', at(137500),
    '--input', jsonFile('tk-collect-b-replay', { observations: [carrierReceiptB] }));
  assert.equal(replayB.applied[0].replayed, true);
  const quotaConflict = run('quota', ...desk2, '--now', at(137600));
  const legacyUsedAfter = quotaConflict.routes.find(route => route.id === 'legacy-line').used;
  assert.equal(legacyUsedAfter, reserveA.bytes);
  const auditConflict = run('audit', ...desk2);
  assert.equal(auditConflict.ok, true);
  assert.deepEqual(auditConflict.conflicts.map(item => item.id), ['legacy-b']);

  // 接管期间，新搬运方对自己见证的新线路 new-line 继续办理普通新业务。
  const freshRequest = {
    id: 'fresh-1', route: 'new-line', zone: 'plant-b', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'fresh-sensor', at: tb + 137000, metrics: { heat: 19.99 } }]
  };
  const reserveFresh = run('reserve', ...desk2, '--now', at(138000), '--input', jsonFile('tk-fresh-batch', freshRequest));
  const freshChannel = digest('fresh-conn');
  const freshObservation = {
    id: 'fresh-1', route: 'new-line', version: 1, payloadHash: reserveFresh.payloadHash,
    endpoint: freshRoute.endpoint, port: freshRoute.port, pin: freshRoute.pin,
    tls: '1.3', verified: true, observedAt: tb + 138050, channel: freshChannel
  };
  const freshProof = run('relay-attest', ...relayNew, '--now', at(138100),
    '--input', jsonFile('tk-fresh-channel', freshObservation), '--key', newCarrier.path);
  const freshEnvelope = run('depart', ...desk2, '--now', at(138200), '--id', 'fresh-1',
    '--key', deskKey.path, '--input', jsonFile('tk-fresh-proof', freshProof));
  run('relay-claim', ...relayNew, '--now', at(138300),
    '--input', jsonFile('tk-fresh-packet', { permit: freshEnvelope.permit, payload: freshEnvelope.payload }),
    '--channel', freshChannel);
  const freshReceipt = run('relay-record', ...relayNew, '--now', at(138500), '--id', 'fresh-1',
    '--input', jsonFile('tk-fresh-result', { result: 'delivered', observedAt: tb + 138400 }), '--key', newCarrier.path);
  const freshCollected = run('collect', ...desk2, '--now', at(138600),
    '--input', jsonFile('tk-fresh-collect', { observations: [freshReceipt] }));
  assert.equal(freshCollected.applied[0].state, 'delivered');
  const finalQuota = run('quota', ...desk2, '--now', at(138700));
  assert.equal(finalQuota.routes.find(route => route.id === 'legacy-line').used, reserveA.bytes);
  assert.equal(finalQuota.routes.find(route => route.id === 'new-line').used, reserveFresh.bytes);
  const finalAudit = run('audit', ...desk2);
  assert.equal(finalAudit.ok, true);

  return {
    grantId: grant.grantId,
    receiverConfirmed: submitted.reports[0].verdict,
    missKeptUncertain: statusB.state === 'uncertain',
    legacyAHeldBytes: reserveA.bytes,
    legacyAClosedByReceiver: closedA.state,
    lateCarrierReceiptReviewed: collectedA.applied[0].review,
    legacyBReleasedOnce: legacyUsedAfter === reserveA.bytes,
    conflictKeptFinalAbsent: statusBAfter.state,
    newCarrierOwnRouteDelivered: freshCollected.applied[0].state,
    newLineUsed: reserveFresh.bytes,
    audit: finalAudit.ok
  };
}

try {
  const baselineSummary = sample();
  const takeoverSummary = takeoverAct();
  process.stdout.write(JSON.stringify({ baseline: baselineSummary, takeover: takeoverSummary }) + '\n');
} finally {
  rmSync(root, { recursive: true, force: true });
}
