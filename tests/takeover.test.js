import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest } from '../lib/format.js';
import { generateIdentity, signDocument, spkiFingerprint } from '../lib/signature.js';
import { auditDesk } from '../lib/journal/audit.js';
import { examineEvidence, exportEvidence } from '../lib/journal/evidence.js';
import { policyIdentity, quotaStatus, requestStatus } from '../lib/journal/inspect.js';
import { operationsQueue } from '../lib/dispatch/worklist.js';
import { flagUncertain, settle } from '../lib/dispatch/closeout.js';
import { ingestResults } from '../lib/dispatch/import-results.js';
import { openReceiver, installReceiver, recordReceiverDelivery } from '../lib/receiver/registry.js';
import { grantTakeover, listTakeoverGrants } from '../lib/takeover/grant.js';
import { packSupplement, submitSupplement } from '../lib/takeover/submit.js';
import { closeTakeover, takeoverStatus } from '../lib/takeover/close.js';
import { explainSignatures } from '../lib/takeover/explain.js';
import { code, request, setup, send, signedProof, signedResult, tms } from './setup.js';
import { stage } from '../lib/dispatch/stage.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { openRelay, installRelay, claimPacket, recordRelayResult } from '../lib/relay/hub.js';
import { activatePolicy } from '../lib/policy/activate.js';

function receiverWorld(t, { durable = false, route = {} } = {}) {
  const receiver = generateIdentity();
  const ctx = setup(t, { durable, options: { pin: spkiFingerprint(receiver.publicKey), ...route } });
  const rdb = openReceiver(':memory:');
  t.after(() => rdb.close());
  installReceiver(rdb, { issuerKey: ctx.keys.desk.publicKey, receiverKey: receiver.publicKey });
  return { ctx, receiver, rdb, carrier: ctx.keys.extra };
}

function receiveDoc(world, packet, at = tms(300), now = tms(123000), key = world.receiver.privateKey) {
  return recordReceiverDelivery(world.rdb, { packet, receivedAt: at }, key, now);
}

function supplementBody(grant, reports, collectedAt = tms(123100)) {
  return { grant: grant.grant, collectedAt, reports };
}

function grantOld(world, ids = ['batch-a'], now = tms(122000), carrier = world.carrier.publicKey) {
  return grantTakeover(world.ctx.db, { carrier, ids }, world.ctx.keys.desk.privateKey, now);
}

function closeAndVerifyDelivered(world, id = 'batch-a', {
  grantAt = tms(122000), receiveAt = tms(300), submitAt = tms(123200), closeAt = tms(124000)
} = {}) {
  const { ctx, receiver, rdb, carrier } = world;
  const sent = send(ctx, id);
  flagUncertain(ctx.db, id, tms(121000));
  const grant = grantOld(world, [id], grantAt);
  const receipt = receiveDoc(world, sent.packet, receiveAt, submitAt);
  const packed = packSupplement(supplementBody(grant, [{
    id, kind: 'receiver-receipt', receiverKey: receiver.publicKey, document: receipt
  }], submitAt - 100), carrier.privateKey);
  const submitted = submitSupplement(ctx.db, packed, null, submitAt);
  assert.equal(submitted.replayed, false);
  const closed = closeTakeover(ctx.db, id, closeAt);
  return { sent, grant, receipt, submitted, closed };
}

test('补证接管全链路：指定旧件划归、接收确证补证、凭证据结案，签名清单可查明各自身份与证明', t => {
  const world = receiverWorld(t);
  const { ctx, receiver, carrier } = world;
  const id = 'batch-a';
  const { sent, grant, receipt, closed } = closeAndVerifyDelivered(world);
  assert.equal(closed.state, 'delivered');
  assert.equal(closed.basis, 'receiver-confirmation');
  assert.equal(closed.charged, sent.reservation.bytes);

  const status = requestStatus(ctx.db, id, tms(124100));
  assert.equal(status.state, 'delivered');
  assert.equal(status.charged, sent.reservation.bytes);
  assert.deepEqual(status.takeover, {
    grantId: grant.grantId, carrier: carrier.publicKey, assignedAt: tms(122000),
    reports: 1, confirmedDelivery: 1, readyToClose: true
  });
  const quota = quotaStatus(ctx.db, tms(124100)).routes.find(route => route.id === 'analysis');
  assert.equal(quota.used, sent.reservation.bytes);

  const explained = explainSignatures(ctx.db, id, tms(124200));
  assert.equal(explained.allSignaturesVerified, true, JSON.stringify(explained.signatures.filter(s => s.valid === false)));
  const kinds = explained.signatures.map(entry => entry.kind);
  assert.deepEqual(kinds, ['permit', 'channel', 'takeover-grant', 'supplement', 'receive', 'closure']);
  const byKind = Object.fromEntries(explained.signatures.map(entry => [entry.kind, entry]));
  assert.equal(byKind['permit'].signer.fingerprint, spkiFingerprint(ctx.keys.desk.publicKey));
  assert.equal(byKind['channel'].signer.fingerprint, spkiFingerprint(ctx.keys.witness.publicKey));
  assert.equal(byKind['takeover-grant'].signer.fingerprint, spkiFingerprint(ctx.keys.desk.publicKey));
  assert.equal(byKind['supplement'].signer.fingerprint, spkiFingerprint(carrier.publicKey));
  assert.equal(byKind['receive'].signer.fingerprint, spkiFingerprint(receiver.publicKey));
  assert.equal(byKind['receive'].pinMatches, true);
  assert.match(byKind['receive'].proves, /接收端/);
  assert.match(byKind['takeover-grant'].proves, /指定旧件/);

  const trust = policyIdentity(ctx.db, 1);
  const verified = examineEvidence(exportEvidence(ctx.db, id), trust);
  assert.deepEqual(verified, {
    id, observation: 'delivered', charged: sent.reservation.bytes,
    observedAt: tms(300), basis: 'receiver-confirmation', takeoverConsistency: 'consistent'
  });
  const audit = auditDesk(ctx.db);
  assert.equal(audit.ok, true, JSON.stringify(audit.issues));
  assert.equal(audit.takeovers, 1);
  assert.equal(audit.supplements, 1);
  assert.deepEqual(audit.conflicts, []);
  const listed = listTakeoverGrants(ctx.db);
  assert.equal(listed.grants[0].grantId, 'takeover-1');
  assert.deepEqual(listed.grants[0].items, [id]);
  assert.equal(takeoverStatus(ctx.db, id, tms(124300)).review.status, 'consistent');
});

test('划归只对指定旧件生效：清单外旧件不能搭车补证，资格与提交签名身份不可冒充，重复划归幂等或冲突', t => {
  const world = receiverWorld(t);
  const { ctx, carrier } = world;
  // 两件旧件在同一业务时段内完成预留与签发，避免复用 send 的固定时钟造成回跳。
  const resA = stage(ctx.db, request('batch-a'), tms(50));
  const resB = stage(ctx.db, request('batch-b'), tms(51));
  const envA = dispatch(ctx.db, 'batch-a', signedProof(ctx, resA, tms(100)),
    ctx.keys.desk.privateKey, tms(200));
  const envB = dispatch(ctx.db, 'batch-b', signedProof(ctx, resB, tms(101)),
    ctx.keys.desk.privateKey, tms(201));
  const a = { reservation: resA, packet: { permit: envA.permit, payload: envA.payload } };
  const b = { reservation: resB, packet: { permit: envB.permit, payload: envB.payload } };
  flagUncertain(ctx.db, 'batch-a', tms(121000));
  flagUncertain(ctx.db, 'batch-b', tms(121001));

  const grant = grantOld(world, ['batch-a']);
  assert.equal(grant.grantId, 'takeover-1');
  // 同输入重试返回原资格文件。
  const replay = grantOld(world, ['batch-a']);
  assert.equal(replay.replayed, true);
  assert.deepEqual(replay.grant, grant.grant);
  // 同一旧件划归给另一个搬运方必须冲突。
  const other = generateIdentity();
  assert.throws(() => grantTakeover(ctx.db, { carrier: other.publicKey, ids: ['batch-a'] },
    ctx.keys.desk.privateKey, tms(122100)), code('takeover_conflict'));
  // 未签发授权的预留件不能划归（在当前业务时钟之后预留，避免回跳）。
  stage(ctx.db, request('batch-c'), tms(122150));
  assert.throws(() => grantOld(world, ['batch-c'], tms(122200)), code('no_departure'));
  // 搬运方不能与值守签发身份相同。
  assert.throws(() => grantTakeover(ctx.db, { carrier: ctx.keys.desk.publicKey, ids: ['batch-a'] },
    ctx.keys.desk.privateKey, tms(122300)), code('key_reuse'));
  // 资格必须由值守台私钥签发：对一件尚未划归的合格旧件用错误私钥签名应被拒。
  assert.throws(() => grantTakeover(ctx.db, { carrier: carrier.publicKey, ids: ['batch-b'] },
    carrier.privateKey, tms(122400)), code('wrong_key'));

  // 清单外的 batch-b 不能使用 batch-a 的资格提交。
  const missForB = supplementBody(grant, [{ id: 'batch-b', kind: 'registry-miss', searchedAt: tms(122500) }], tms(123000));
  assert.throws(() => submitSupplement(ctx.db, missForB, carrier.privateKey, tms(123100)), code('takeover_scope'));
  assert.equal(requestStatus(ctx.db, 'batch-b', tms(123200)).state, 'uncertain');

  // 提交包必须由资格载明的新搬运方签名。
  const badKeyBody = supplementBody(grant, [{ id: 'batch-a', kind: 'registry-miss', searchedAt: tms(122500) }], tms(123000));
  assert.throws(() => submitSupplement(ctx.db, badKeyBody, ctx.keys.witness.privateKey, tms(123100)), code('wrong_key'));
  // 合法的检索未命中可以入库，但只是未命中。
  const ok = submitSupplement(ctx.db,
    supplementBody(grant, [{ id: 'batch-a', kind: 'registry-miss', searchedAt: tms(122500) }], tms(123000)),
    carrier.privateKey, tms(123100));
  assert.equal(ok.reports[0].verdict, 'record-not-found');
  assert.equal(ok.reports[0].consistency, 'not-conclusive');
  // 存在但从未划归的旧件不能办理接管结案。
  assert.throws(() => closeTakeover(ctx.db, 'batch-b', tms(123300)), code('takeover_not_found'));
});

test('接收登记没找到记录不能证明未发送：结案被拒、未明与占额保留；原回执归账后额度只释放一次，冲突确证不改写', t => {
  const world = receiverWorld(t);
  const { ctx } = world;
  const sent = send(ctx, 'batch-a');
  flagUncertain(ctx.db, 'batch-a', tms(121000));
  const grant = grantOld(world);

  const miss = submitSupplement(ctx.db,
    supplementBody(grant, [{ id: 'batch-a', kind: 'registry-miss', searchedAt: tms(122500) }], tms(123000)),
    world.carrier.privateKey, tms(123100));
  assert.equal(miss.reports[0].verdict, 'record-not-found');
  assert.throws(() => closeTakeover(ctx.db, 'batch-a', tms(124000)), code('insufficient_evidence'));
  assert.equal(requestStatus(ctx.db, 'batch-a', tms(124100)).state, 'uncertain');
  assert.equal(quotaStatus(ctx.db, tms(124100)).routes[0].used, sent.reservation.bytes);

  // 原搬运方带回 absent 回执（与检索未命中不矛盾），正常归账并释放一次额度。
  const absent = signedResult(ctx, sent.packet, 'absent', tms(121005));
  const cleared = settle(ctx.db, 'batch-a', absent, tms(124500));
  assert.equal(cleared.state, 'absent');
  assert.equal(cleared.charged, 0);
  assert.equal(quotaStatus(ctx.db, tms(124600)).routes[0].used, 0);
  const replay = settle(ctx.db, 'batch-a', absent, tms(124700));
  assert.deepEqual(replay, { ...cleared, replayed: true });
  assert.equal(quotaStatus(ctx.db, tms(124800)).routes[0].used, 0);

  // 之后接收端的确证才到达：真实签名但结论冲突，只能并存待审查，不能改写 absent。
  const lateReceipt = receiveDoc(world, sent.packet, tms(300), tms(125000));
  const conflictSub = submitSupplement(ctx.db,
    supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt', receiverKey: world.receiver.publicKey, document: lateReceipt }],
      tms(125100)), world.carrier.privateKey, tms(125200));
  assert.equal(conflictSub.reports[0].consistency, 'conflict');
  assert.throws(() => closeTakeover(ctx.db, 'batch-a', tms(125300)), code('evidence_conflict'));
  assert.equal(requestStatus(ctx.db, 'batch-a', tms(125400)).state, 'absent');
  assert.equal(requestStatus(ctx.db, 'batch-a', tms(125400)).charged, 0);
  const status = takeoverStatus(ctx.db, 'batch-a', tms(125500));
  assert.equal(status.review.status, 'conflict');
  const audit = auditDesk(ctx.db);
  assert.equal(audit.ok, true);
  assert.deepEqual(audit.conflicts.map(item => item.id), ['batch-a']);
  const conflictVerified = examineEvidence(exportEvidence(ctx.db, 'batch-a'), policyIdentity(ctx.db, 1));
  assert.equal(conflictVerified.observation, 'absent');
  assert.equal(conflictVerified.takeoverConsistency, 'conflict');

  // 另一份不同终局的原回执同样不能改写。
  const delivered = signedResult(ctx, sent.packet, 'delivered', tms(400));
  assert.throws(() => settle(ctx.db, 'batch-a', delivered, tms(125600)), code('receipt_conflict'));
  const batch = ingestResults(ctx.db, { observations: [delivered, absent] }, tms(125700));
  assert.deepEqual(batch.rejected.map(item => [item.index, item.code]), [[0, 'receipt_conflict']]);
  assert.equal(batch.applied[0].replayed, true);
  assert.equal(quotaStatus(ctx.db, tms(125800)).routes[0].used, 0);
});

test('接收端确证必须核对原授权与载荷：pin、签名者、绑定、窗口任一不符都被拒绝', t => {
  // pin 不符：接收端公钥指纹不等于原线路 pin。
  {
    const world = receiverWorld(t);
    const { ctx } = world;
    const sent = send(ctx);
    flagUncertain(ctx.db, 'batch-a', tms(121000));
    const grant = grantOld(world);
    const otherReceiver = generateIdentity();
    const rogue = openReceiver(':memory:');
    t.after(() => rogue.close());
    installReceiver(rogue, { issuerKey: ctx.keys.desk.publicKey, receiverKey: otherReceiver.publicKey });
    const rogueDoc = recordReceiverDelivery(rogue, { packet: sent.packet, receivedAt: tms(300) },
      otherReceiver.privateKey, tms(123000));
    const body = supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt',
      receiverKey: otherReceiver.publicKey, document: rogueDoc }]);
    assert.throws(() => submitSupplement(ctx.db, body, world.carrier.privateKey, tms(123200)), code('pin_mismatch'));
    assert.equal(requestStatus(ctx.db, 'batch-a', tms(123300)).state, 'uncertain');
  }
  // 签名者不是 pin 对应的接收端。
  {
    const world = receiverWorld(t);
    const { ctx } = world;
    const sent = send(ctx);
    flagUncertain(ctx.db, 'batch-a', tms(121000));
    const grant = grantOld(world);
    const doc = signDocument('receive', {
      id: 'batch-a', route: 'analysis', version: 1, payloadHash: sent.reservation.payloadHash,
      permitHash: digest(sent.packet.permit), channel: sent.packet.permit.body.channel,
      result: 'delivered', bytes: sent.reservation.bytes, observedAt: tms(300)
    }, ctx.keys.witness.privateKey);
    const body = supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt',
      receiverKey: world.receiver.publicKey, document: doc }]);
    assert.throws(() => submitSupplement(ctx.db, body, world.carrier.privateKey, tms(123200)), code('bad_signature'));
  }
  // 载荷摘要被改动。
  {
    const world = receiverWorld(t);
    const { ctx, receiver } = world;
    const sent = send(ctx);
    flagUncertain(ctx.db, 'batch-a', tms(121000));
    const grant = grantOld(world);
    const doc = signDocument('receive', {
      id: 'batch-a', route: 'analysis', version: 1, payloadHash: 'b'.repeat(64),
      permitHash: digest(sent.packet.permit), channel: sent.packet.permit.body.channel,
      result: 'delivered', bytes: sent.reservation.bytes, observedAt: tms(300)
    }, receiver.privateKey);
    const body = supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt',
      receiverKey: receiver.publicKey, document: doc }]);
    assert.throws(() => submitSupplement(ctx.db, body, world.carrier.privateKey, tms(123200)), code('wrong_binding'));
  }
  // 未绑定原 permit 摘要。
  {
    const world = receiverWorld(t);
    const { ctx, receiver } = world;
    const sent = send(ctx);
    flagUncertain(ctx.db, 'batch-a', tms(121000));
    const grant = grantOld(world);
    const doc = signDocument('receive', {
      id: 'batch-a', route: 'analysis', version: 1, payloadHash: sent.reservation.payloadHash,
      permitHash: 'c'.repeat(64), channel: sent.packet.permit.body.channel,
      result: 'delivered', bytes: sent.reservation.bytes, observedAt: tms(300)
    }, receiver.privateKey);
    const body = supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt',
      receiverKey: receiver.publicKey, document: doc }]);
    assert.throws(() => submitSupplement(ctx.db, body, world.carrier.privateKey, tms(123200)), code('wrong_binding'));
  }
  // 签收时刻超出原许可窗口。
  {
    const world = receiverWorld(t);
    const { ctx, receiver } = world;
    const sent = send(ctx);
    flagUncertain(ctx.db, 'batch-a', tms(121000));
    const grant = grantOld(world);
    const doc = signDocument('receive', {
      id: 'batch-a', route: 'analysis', version: 1, payloadHash: sent.reservation.payloadHash,
      permitHash: digest(sent.packet.permit), channel: sent.packet.permit.body.channel,
      result: 'delivered', bytes: sent.reservation.bytes, observedAt: tms(120500)
    }, receiver.privateKey);
    const body = supplementBody(grant, [{ id: 'batch-a', kind: 'receiver-receipt',
      receiverKey: receiver.publicKey, document: doc }]);
    assert.throws(() => submitSupplement(ctx.db, body, world.carrier.privateKey, tms(123200)), code('wrong_delivery'));
  }
});

test('策略版本更换线路公钥后，旧件补证链仍按原策略与原 pin 核对且审计保持完整', t => {
  const world = receiverWorld(t);
  const { ctx, carrier } = world;
  const { closed } = closeAndVerifyDelivered(world);
  const nextPolicy = { version: 2, routes: [{ ...ctx.line, witness: carrier.publicKey }] };
  assert.equal(activatePolicy(ctx.db, nextPolicy, tms(130000)).invalidated, 0);
  assert.equal(auditDesk(ctx.db).ok, true);
  const trustV1 = policyIdentity(ctx.db, 1);
  const verified = examineEvidence(exportEvidence(ctx.db, 'batch-a'), trustV1);
  assert.equal(verified.observation, 'delivered');
  assert.equal(verified.basis, 'receiver-confirmation');
  const explained = explainSignatures(ctx.db, 'batch-a', tms(130100));
  assert.equal(explained.allSignaturesVerified, true);
  // 用新版本的可信根核对旧策略包必须失败。
  const trustV2 = policyIdentity(ctx.db, 2);
  assert.throws(() => examineEvidence(exportEvidence(ctx.db, 'batch-a'), trustV2), code('wrong_trust'));
  assert.equal(closed.state, 'delivered');
});

test('接收确证结案后原搬运方迟到一致回执只作佐证审查；矛盾回执被拒且额度不变', t => {
  const world = receiverWorld(t);
  const { ctx } = world;
  const { sent } = closeAndVerifyDelivered(world);
  const bytes = sent.reservation.bytes;

  const lateConsistent = signedResult(ctx, sent.packet, 'delivered', tms(400));
  const reviewed = settle(ctx.db, 'batch-a', lateConsistent, tms(125000));
  assert.equal(reviewed.state, 'delivered');
  assert.equal(reviewed.charged, bytes);
  assert.equal(reviewed.review, 'consistent');
  assert.equal(reviewed.replayed, false);
  const again = settle(ctx.db, 'batch-a', lateConsistent, tms(125100));
  assert.equal(again.replayed, true);
  assert.equal(again.review, 'consistent');
  const explained = explainSignatures(ctx.db, 'batch-a', tms(125200));
  assert.ok(explained.signatures.some(entry => entry.kind === 'receipt-review' && entry.valid));
  assert.equal(requestStatus(ctx.db, 'batch-a', tms(125300)).charged, bytes);
  assert.equal(quotaStatus(ctx.db, tms(125400)).routes[0].used, bytes);
  assert.equal(auditDesk(ctx.db).ok, true);

  const conflictingAbsent = signedResult(ctx, sent.packet, 'absent', tms(500));
  assert.throws(() => settle(ctx.db, 'batch-a', conflictingAbsent, tms(125500)), code('evidence_conflict'));
  const batch = ingestResults(ctx.db, { observations: [conflictingAbsent] }, tms(125600));
  assert.equal(batch.rejected[0].code, 'evidence_conflict');
  assert.equal(requestStatus(ctx.db, 'batch-a', tms(125700)).state, 'delivered');
  assert.equal(quotaStatus(ctx.db, tms(125800)).routes[0].used, bytes);
  // 重复结案为幂等复核，不产生改写。
  const reclose = closeTakeover(ctx.db, 'batch-a', tms(125900));
  assert.equal(reclose.alreadyFinal, true);
  assert.equal(reclose.review.status, 'consistent');
});

test('接管期间新搬运方在自己有权线路上的普通新业务照常办理', t => {
  const ctx = setup(t);
  const carrier = ctx.keys.extra;
  // 旧线路 analysis 的一件旧件先划归给新搬运方（无需接收端材料）。
  const legacy = send(ctx, 'legacy-a');
  flagUncertain(ctx.db, 'legacy-a', tms(121000));
  const grant = grantTakeover(ctx.db, { carrier: carrier.publicKey, ids: ['legacy-a'] },
    ctx.keys.desk.privateKey, tms(122000));
  assert.equal(grant.grantId, 'takeover-1');

  // 策略 v2 增加一条 witness 正是新搬运方的线路。
  const freshRoute = {
    id: 'carrier-line', zone: 'plant-b', purpose: 'forecast',
    endpoint: 'carrier.example.invalid', port: 5443, pin: digest('carrier-peer'),
    witness: carrier.publicKey,
    fields: [{ name: 'heat', use: 'rounded', places: 1 }],
    startMinute: 0, endMinute: 1440, dailyBytes: 50000, permitMinutes: 5, maxSampleAgeMinutes: 60
  };
  activatePolicy(ctx.db, { version: 2, routes: [{ ...ctx.line }, freshRoute] }, tms(123000));

  const freshRequest = {
    id: 'carrier-1', route: 'carrier-line', zone: 'plant-b', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'carrier-sensor', at: tms(199000), metrics: { heat: 12.345 } }]
  };
  const reservation = stage(ctx.db, freshRequest, tms(200000));
  const channelBody = {
    id: 'carrier-1', route: 'carrier-line', version: 2, payloadHash: reservation.payloadHash,
    endpoint: freshRoute.endpoint, port: freshRoute.port, pin: freshRoute.pin, tls: '1.3', verified: true,
    observedAt: tms(200100), channel: digest('carrier-conn')
  };
  const proof = signDocument('channel', channelBody, carrier.privateKey);
  const envelope = dispatch(ctx.db, 'carrier-1', proof, ctx.keys.desk.privateKey, tms(200200));
  assert.equal(envelope.permit.body.route, 'carrier-line');

  const relayNew = openRelay(':memory:');
  t.after(() => relayNew.close());
  installRelay(relayNew, { issuerKey: ctx.keys.desk.publicKey, witnessKey: carrier.publicKey });
  claimPacket(relayNew, { permit: envelope.permit, payload: envelope.payload }, channelBody.channel, tms(200300));
  const receipt = recordRelayResult(relayNew, 'carrier-1',
    { result: 'delivered', observedAt: tms(200400) }, carrier.privateKey, tms(200500));
  const settled = settle(ctx.db, 'carrier-1', receipt, tms(200600));
  assert.equal(settled.state, 'delivered');
  assert.equal(settled.charged, reservation.bytes);

  const quota = quotaStatus(ctx.db, tms(200700)).routes;
  assert.equal(quota.find(r => r.id === 'analysis').used, legacy.reservation.bytes);
  assert.equal(quota.find(r => r.id === 'carrier-line').used, reservation.bytes);

  const queue = operationsQueue(ctx.db, tms(200800));
  const legacyTask = queue.tasks.find(task => task.id === 'legacy-a');
  assert.ok(legacyTask.takeover);
  assert.equal(legacyTask.takeover.grantId, 'takeover-1');
  assert.equal(legacyTask.takeover.nextAction, 'takeover-evidence');
  assert.equal(auditDesk(ctx.db).ok, true);
});

test('CLI 可实际办理划归、补证、结案、签名查明与审计', async t => {
  const world = receiverWorld(t, { durable: true });
  const { ctx, receiver, carrier } = world;
  const root = ctx.root;
  const sent = send(ctx, 'batch-a');
  flagUncertain(ctx.db, 'batch-a', tms(121000));
  const deskKeyFile = join(root, 'desk-key.json');
  const carrierKeyFile = join(root, 'carrier-key.json');
  const receiverKeyFile = join(root, 'receiver-key.json');
  writeFileSync(deskKeyFile, JSON.stringify({ privateKey: ctx.keys.desk.privateKey }));
  writeFileSync(carrierKeyFile, JSON.stringify({ privateKey: carrier.privateKey }));
  writeFileSync(receiverKeyFile, JSON.stringify({ privateKey: receiver.privateKey }));
  const receiverDb = join(root, 'receiver.sqlite');
  const json = (name, content) => {
    const path = join(root, name);
    writeFileSync(path, JSON.stringify(content));
    return path;
  };
  const cli = (...args) => new Promise(resolve => {
    const child = spawn(process.execPath, [fileURLToPath(new URL('../bin/egress.js', import.meta.url)), ...args]);
    const chunks = { stdout: '', stderr: '' };
    child.stdout.on('data', chunk => { chunks.stdout += chunk; });
    child.stderr.on('data', chunk => { chunks.stderr += chunk; });
    child.on('close', status => resolve({ status, ...chunks }));
  });
  const runOk = async (...args) => {
    const result = await cli(...args);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };

  await runOk('receiver-init', '--db', receiverDb, '--input',
    json('recv-profile.json', { issuerKey: ctx.keys.desk.publicKey, receiverKey: receiver.publicKey }));
  const recv = await runOk('receiver-record', '--db', receiverDb, '--key', receiverKeyFile, '--now', String(tms(123000)),
    '--input', json('recv-record.json', { packet: sent.packet, receivedAt: tms(300) }));
  assert.equal(recv.body.result, 'delivered');

  const grant = await runOk('takeover-grant', '--db', ctx.path, '--key', deskKeyFile, '--now', String(tms(122000)),
    '--input', json('grant-input.json', { carrier: carrier.publicKey, ids: ['batch-a'] }));
  assert.equal(grant.grantId, 'takeover-1');

  const packed = await runOk('takeover-pack', '--key', carrierKeyFile, '--input', json('supplement-body.json', {
    grant: grant.grant, collectedAt: tms(123100),
    reports: [{ id: 'batch-a', kind: 'receiver-receipt', receiverKey: receiver.publicKey, document: recv }]
  }));
  const submitted = await runOk('takeover-submit', '--db', ctx.path, '--now', String(tms(123200)),
    '--input', json('supplement-signed.json', packed));
  assert.equal(submitted.reports[0].verdict, 'confirmed-delivery');

  const closed = await runOk('takeover-close', '--db', ctx.path, '--id', 'batch-a', '--now', String(tms(124000)));
  assert.equal(closed.state, 'delivered');
  const sigs = await runOk('signatures', '--db', ctx.path, '--id', 'batch-a', '--now', String(tms(124200)));
  assert.equal(sigs.allSignaturesVerified, true);
  assert.ok(sigs.signatures.some(entry => entry.kind === 'receive' && entry.pinMatches));
  const audit = await runOk('audit', '--db', ctx.path);
  assert.equal(audit.ok, true);
  const status = await runOk('takeover-status', '--db', ctx.path, '--id', 'batch-a', '--now', String(tms(124300)));
  assert.equal(status.state, 'delivered');

  // 别名命令同样可用。
  const aliasList = await runOk('takeovers', '--db', ctx.path);
  assert.equal(aliasList.grants.length, 1);
  const fail = await cli('takeover-close', '--db', ctx.path, '--id', 'missing-item', '--now', String(tms(124400)));
  assert.equal(fail.status, 1);
  assert.match(fail.stderr, /unknown_request/);
});
