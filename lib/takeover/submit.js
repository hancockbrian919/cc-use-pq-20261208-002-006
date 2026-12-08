import { atomic, desk, moveClock, requestRow } from '../database.js';
import { canonical, check, digest, instant } from '../format.js';
import { append } from '../journal/events.js';
import { signDocument, verifyDocument } from '../signature.js';
import { readGrantBody, readSupplementBody, readSupplementInput } from './contract.js';
import { verifyReceiverConfirmation } from './evidence.js';
import { establishedOutcome } from './review.js';

export const SUPPLEMENT_PURPOSE = 'supplement';

function isSignedDocument(value) {
  return Boolean(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype
    && Object.hasOwn(value, 'body') && Object.hasOwn(value, 'signature')
    && typeof value.signature === 'string');
}

// 新搬运方在本地用本方私钥把补证材料包签名（可选的独立办理步骤）。
export function packSupplement(body, privateKey) {
  const parsed = readSupplementInput(body);
  const expected = parsed.grant?.body?.carrier;
  return signDocument(SUPPLEMENT_PURPOSE, parsed, privateKey, expected);
}

function verifyGrantChain(db, supplement) {
  const { issuer_key: issuerKey } = desk(db);
  const grantDocument = supplement.body.grant;
  const grantBody = verifyDocument('takeover', grantDocument, issuerKey, readGrantBody);
  const stored = db.prepare('SELECT * FROM takeover_grants WHERE grant_id=?').get(grantBody.grantId);
  check(stored, 'takeover_not_found', '接管资格未在值守台账登记');
  check(digest(grantDocument) === stored.grant_hash && canonical(grantDocument) === stored.document,
    'takeover_conflict', '补证包中的接管资格与台账登记不一致');
  check(grantBody.carrier === stored.carrier, 'takeover_conflict', '接管资格中的搬运方与登记不符');
  // 外层补证签名必须由资格载明的新搬运方作出。
  verifyDocument(SUPPLEMENT_PURPOSE, supplement, grantBody.carrier, readSupplementBody);
  const items = new Map(grantBody.items.map(item => [item.id, item]));
  return { grantBody, stored, items };
}

function reportConsistency(row, kind) {
  if (kind !== 'receiver-receipt') return 'not-conclusive';
  const outcome = establishedOutcome(row);
  if (!outcome) return 'pending';
  return outcome.result === 'delivered' ? 'consistent' : 'conflict';
}

// 入库一份已签名的补证包：逐项核验资格范围与接收端确证，持久化报告并链接事件。
export function ingestSupplement(db, supplement, now) {
  instant(now, '当前时间');
  return atomic(db, () => {
    const body = readSupplementBody(supplement.body);
    const { grantBody, stored, items } = verifyGrantChain(db, supplement);
    check(body.collectedAt >= grantBody.issuedAt && body.collectedAt <= now,
      'wrong_time', '收集时刻必须晚于划归且不晚于提交时刻');

    const evaluated = [];
    for (const report of body.reports) {
      const grantItem = items.get(report.id);
      check(grantItem, 'takeover_scope', `旧件 ${report.id} 不在该接管资格的指定清单内`);
      const row = requestRow(db, report.id);
      check(row.route === grantItem.route && row.version === grantItem.version
        && row.payload_hash === grantItem.payloadHash, 'wrong_binding', '接管绑定与原请求不一致');
      check(row.departure && grantItem.permitHash === digest(JSON.parse(row.departure).permit),
        'wrong_binding', '接管绑定的原授权摘要与台账不符');

      if (report.kind === 'registry-miss') {
        evaluated.push({
          id: report.id, kind: report.kind, verdict: 'record-not-found',
          consistency: 'not-conclusive', searchedAt: report.searchedAt,
          detail: { searchedAt: report.searchedAt, consistency: 'not-conclusive' }
        });
        continue;
      }
      const checked = verifyReceiverConfirmation(db, row, report.receiverKey, report.document, now);
      const consistency = reportConsistency(row, report.kind);
      evaluated.push({
        id: report.id, kind: report.kind, verdict: 'confirmed-delivery',
        consistency, observedAt: checked.body.observedAt, docHash: checked.docHash,
        receiverKey: report.receiverKey, document: report.document,
        detail: {
          observedAt: checked.body.observedAt, docHash: checked.docHash,
          receiverFingerprint: checked.fingerprint, consistency
        }
      });
    }

    const hash = digest(supplement);
    const duplicate = db.prepare('SELECT supplement_hash FROM supplements WHERE supplement_hash=?').get(hash);
    if (duplicate) {
      const rows = db.prepare('SELECT request_id AS id, kind, verdict, detail FROM supplement_reports WHERE supplement_hash=?')
        .all(hash);
      return {
        supplement, hash, grantId: grantBody.grantId, replayed: true,
        reports: rows.map(row => ({ id: row.id, kind: row.kind, verdict: row.verdict,
          consistency: JSON.parse(row.detail).consistency ?? null }))
      };
    }

    moveClock(db, now);
    db.prepare('INSERT INTO supplements VALUES (?,?,?,?,?)')
      .run(hash, grantBody.grantId, grantBody.carrier, canonical(supplement), now);
    const insertReport = db.prepare(`
      INSERT INTO supplement_reports
        (supplement_hash,request_id,kind,receiver_key,document,doc_hash,verdict,detail)
      VALUES (?,?,?,?,?,?,?,?)
    `);
    for (const item of evaluated) {
      insertReport.run(hash, item.id, item.kind,
        item.receiverKey ?? null, item.document ? canonical(item.document) : null,
        item.docHash ?? null, item.verdict, canonical(item.detail));
      append(db, now, 'supplement', {
        grantId: grantBody.grantId, kind: item.kind, verdict: item.verdict,
        consistency: item.consistency, docHash: item.docHash ?? null
      }, item.id);
    }
    return {
      supplement, hash, grantId: grantBody.grantId, replayed: false,
      reports: evaluated.map(item => ({
        id: item.id, kind: item.kind, verdict: item.verdict, consistency: item.consistency,
        ...(item.observedAt !== undefined ? { observedAt: item.observedAt, docHash: item.docHash } : {})
      }))
    };
  });
}

// CLI/库统一入口：
//  - 传入已签名补证包 {body,signature}：直接核验入库；
//  - 传入未签名正文并提供新搬运方私钥：先签名再入库（与 depart 用值守钥签 permit 同形）。
export function submitSupplement(db, input, privateKey = null, now = Date.now()) {
  if (isSignedDocument(input)) {
    return ingestSupplement(db, input, now);
  }
  check(privateKey, 'usage', '未签名补证包需要 --key 新搬运方私钥，或先经 takeover-pack 签名');
  const body = readSupplementInput(input);
  const { issuer_key: issuerKey } = desk(db);
  const grantBody = verifyDocument('takeover', body.grant, issuerKey, readGrantBody);
  const supplement = signDocument(SUPPLEMENT_PURPOSE, body, privateKey, grantBody.carrier);
  return ingestSupplement(db, supplement, now);
}
