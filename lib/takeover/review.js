import { check, digest } from '../format.js';
import { loadConfirmations } from './evidence.js';

// 台账当前已经明确的结论（可能来自原搬运方回执，或来自接收端确证的结案）。
export function establishedOutcome(row) {
  if (row.result) {
    const signed = JSON.parse(row.result);
    return { basis: 'carrier-result', result: signed.body.result, hash: digest(signed) };
  }
  if (row.closure) {
    const closure = JSON.parse(row.closure);
    if (closure.basis === 'receiver-confirmation') {
      return { basis: 'receiver-confirmation', result: 'delivered', hash: closure.evidenceHash, closure };
    }
  }
  return null;
}

// 把一份已核验的原搬运方结果正文，与该旧件已归档的接收端确证逐条比对。
// 检索未命中（registry-miss）不是结论，不参与矛盾判定。
export function reviewIncomingReceipt(db, row, body, now) {
  const confirmations = loadConfirmations(db, row.id, now);
  if (confirmations.length === 0) return { status: 'none', confirmations: [] };
  const consistent = confirmations.every(confirmation => confirmation.body.result === body.result);
  return {
    status: consistent ? 'consistent' : 'conflict',
    confirmations: confirmations.map(confirmation => ({
      docHash: confirmation.docHash,
      observedAt: confirmation.body.observedAt,
      result: confirmation.body.result,
      receiverFingerprint: confirmation.fingerprint,
      supplementHash: confirmation.supplementHash
    }))
  };
}

// 值守员结案/复核时使用的完整一致性审查（含已入库但可能晚于终局的材料）。
export function reviewRequest(db, id, now) {
  const row = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
  if (!row) return { status: 'unknown' };
  const confirmations = loadConfirmations(db, id, now);
  const outcome = establishedOutcome(row);
  let status = 'none';
  if (confirmations.length > 0) {
    status = outcome
      ? (confirmations.every(c => c.body.result === outcome.result) ? 'consistent' : 'conflict')
      : 'pending';
  }
  return {
    status,
    established: outcome,
    receiverConfirmations: confirmations.map(c => ({
      docHash: c.docHash, observedAt: c.body.observedAt, result: c.body.result,
      receiverFingerprint: c.fingerprint, supplementHash: c.supplementHash
    }))
  };
}

// 供 status / worklist 使用的轻量接管摘要。
export function takeoverBrief(db, id) {
  const grant = db.prepare(`
    SELECT g.grant_id AS grantId, g.carrier AS carrier, g.created AS createdAt
    FROM takeover_items i JOIN takeover_grants g ON g.grant_id=i.grant_id
    WHERE i.request_id=?`).get(id);
  if (!grant) return null;
  const counts = db.prepare(`
    SELECT
      COUNT(*) AS reports,
      SUM(CASE WHEN verdict='confirmed-delivery' THEN 1 ELSE 0 END) AS confirmed
    FROM supplement_reports WHERE request_id=?`).get(id);
  return {
    grantId: grant.grantId,
    carrier: grant.carrier,
    assignedAt: grant.createdAt,
    reports: counts.reports,
    confirmedDelivery: Number(counts.confirmed ?? 0),
    readyToClose: Number(counts.confirmed ?? 0) > 0
  };
}

export function assertNoConflict(review, code = 'evidence_conflict', message) {
  check(review.status !== 'conflict', code,
    message ?? '补证材料与已明确的结果结论矛盾，不能改写原结论或重复释放额度');
}
