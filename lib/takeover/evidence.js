import { check, digest } from '../format.js';
import { policyRow } from '../database.js';
import { routeFor } from '../policy/contract.js';
import { spkiFingerprint, verifyDocument } from '../signature.js';
import { compareOutcome, readOutcome } from '../dispatch/protocol.js';
import { readGrantBody, readSupplementBody } from './contract.js';

// 取某旧件原策略版本中的线路规则（补证核验始终回到原授权时的策略，
// 之后更换线路公钥或策略版本都不影响旧材料核对）。
export function originalRoute(db, row) {
  const policy = policyRow(db, row.version);
  return routeFor(policy.body, row.route);
}

// 核验一份接收端签收确证：签名者公钥的 SPKI 指纹必须等于原线路 pin，
// 正文必须绑定原请求/策略/载荷、原 permit 摘要与连接，并通过窗口字节核对。
export function verifyReceiverConfirmation(db, row, receiverKey, document, now) {
  const route = originalRoute(db, row);
  const fingerprint = spkiFingerprint(receiverKey);
  check(fingerprint === route.pin, 'pin_mismatch', '接收端公钥指纹与原线路 pin 不相符');
  const body = verifyDocument('receive', document, receiverKey, readOutcome);
  check(body.result === 'delivered', 'bad_evidence', '接收端签收材料只能确证完整送达');
  check(row.departure, 'no_departure', '请求缺少原外发授权');
  const { permit } = JSON.parse(row.departure);
  compareOutcome(row, permit, body, now);
  return { body, document, docHash: digest(document), fingerprint, route, permit };
}

// 读取某旧件已入库的全部接收端确证并重新核验（审计/审查时不盲信存储内容）。
export function loadConfirmations(db, id, now) {
  const row = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
  if (!row) return [];
  const records = db.prepare(`
    SELECT r.receiver_key AS receiver_key, r.document AS document, r.doc_hash AS doc_hash,
      s.supplement_hash AS supplement_hash, s.submitted_at AS submitted_at
    FROM supplement_reports r JOIN supplements s ON s.supplement_hash = r.supplement_hash
    WHERE r.request_id=? AND r.kind='receiver-receipt' ORDER BY s.submitted_at, s.rowid
  `).all(id);
  const confirmed = [];
  for (const record of records) {
    const document = JSON.parse(record.document);
    const checked = verifyReceiverConfirmation(db, row, record.receiver_key, document, now);
    confirmed.push({
      ...checked,
      docHash: record.doc_hash ?? checked.docHash,
      supplementHash: record.supplement_hash,
      submittedAt: record.submitted_at
    });
  }
  return confirmed;
}

// 导出某请求的补证接管链，供 evidence 包与离线 verify 使用。
export function exportTakeoverBundle(db, id) {
  const granted = db.prepare('SELECT 1 FROM takeover_items WHERE request_id=?').get(id);
  if (!granted) return null;
  const grants = db.prepare(`
    SELECT g.document AS document FROM takeover_grants g
    JOIN takeover_items i ON i.grant_id=g.grant_id WHERE i.request_id=? ORDER BY g.rowid
  `).all(id).map(row => JSON.parse(row.document));
  const supplements = db.prepare(`
    SELECT s.document AS document FROM supplements s
    JOIN supplement_reports r ON r.supplement_hash=s.supplement_hash
    WHERE r.request_id=? GROUP BY s.supplement_hash ORDER BY s.submitted_at, s.rowid
  `).all(id).map(row => JSON.parse(row.document));
  const reviews = db.prepare('SELECT document FROM receipt_reviews WHERE request_id=? ORDER BY reviewed_at, rowid')
    .all(id).map(row => JSON.parse(row.document));
  return { grants, supplements, reviews };
}

function examineGrantChain(bundle, issuerKey, manifest, permit) {
  const grantByRequest = new Map();
  for (const grantDoc of bundle.grants ?? []) {
    const grant = verifyDocument('takeover', grantDoc, issuerKey, readGrantBody);
    const item = grant.items.find(candidate => candidate.id === manifest.id);
    check(item, 'bad_evidence', '接管资格未覆盖该旧件');
    check(item.route === manifest.route && item.version === manifest.version
      && item.payloadHash === manifest.payloadHash, 'wrong_binding', '接管资格绑定与清单不一致');
    check(permit && item.permitHash === digest(permit), 'wrong_binding', '接管资格未绑定原授权摘要');
    grantByRequest.set(grant.grantId, grant);
  }
  return grantByRequest;
}

// 离线核验补证链。密码学或绑定失效直接抛错；材料之间的结论冲突只标记，
// 因为真实世界里冲突证据可以并存待审查，台账终局仍由业务状态保证不可改写。
export function examineTakeoverBundle(bundle, { issuerKey, policy, manifest, permit, now, carrierResult = null }) {
  const route = routeFor(policy, manifest.route);
  const grantByRequest = examineGrantChain(bundle, issuerKey, manifest, permit);
  const receiverConfirmations = [];
  const carrierReviews = [];
  for (const supplementDoc of bundle.supplements ?? []) {
    const supplementBody = verifyDocument('supplement', supplementDoc,
      supplementDoc.body.grant.body.carrier, readSupplementBody);
    const grantId = supplementBody.grant.body.grantId;
    const grant = grantByRequest.get(grantId);
    check(grant && grant.carrier === supplementDoc.body.grant.body.carrier,
      'bad_evidence', '补证包签名者与接管资格中的搬运方不一致');
    for (const report of supplementBody.reports) {
      if (report.id !== manifest.id) continue;
      if (report.kind === 'receiver-receipt') {
        const fp = spkiFingerprint(report.receiverKey);
        check(fp === route.pin, 'pin_mismatch', '接收端公钥指纹与原线路 pin 不相符');
        const body = verifyDocument('receive', report.document, report.receiverKey, readOutcome);
        const match = { ...manifest, payload_hash: manifest.payloadHash };
        compareOutcome(match, permit, body, now ?? body.observedAt);
        receiverConfirmations.push(body);
      }
    }
  }
  for (const reviewDoc of bundle.reviews ?? []) {
    const body = verifyDocument('result', reviewDoc, route.witness, readOutcome);
    compareOutcome({ ...manifest, payload_hash: manifest.payloadHash },
      permit, body, now ?? body.observedAt);
    carrierReviews.push(body);
  }
  let consistency = 'none';
  if (receiverConfirmations.length > 0) {
    const allDelivered = receiverConfirmations.every(body => body.result === 'delivered');
    const carrierClaimsAbsent = carrierReviews.some(body => body.result === 'absent')
      || carrierResult?.result === 'absent';
    consistency = allDelivered && !carrierClaimsAbsent ? 'consistent' : 'conflict';
  }
  const receiver = receiverConfirmations.length > 0
    ? { observation: 'delivered', charged: manifest.bytes,
        observedAt: receiverConfirmations.reduce((max, body) => Math.max(max, body.observedAt), 0) }
    : null;
  return { receiver, consistency, receiverCount: receiverConfirmations.length, reviewCount: carrierReviews.length };
}
