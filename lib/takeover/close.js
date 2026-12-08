import { atomic, moveClock, requestRow } from '../database.js';
import { canonical, check, digest, ident, instant } from '../format.js';
import { append } from '../journal/events.js';
import { summary } from '../dispatch/stage.js';
import { loadConfirmations } from './evidence.js';
import { establishedOutcome, reviewRequest } from './review.js';

// 值守员办理旧件结案：
//  - 有可核对的接收端签收确证（绑定原授权与载荷、时间窗完整）→ 凭确证结案为 delivered，
//    占额按已交付保留，不释放；
//  - 只有“登记未找到记录”等不足依据 → 拒绝结案，案件继续 uncertain/departed 并保留占额；
//  - 已经终局的旧件只做一致性复核，任何新材料都不能改写结果或重复释放额度。
export function closeTakeover(db, id, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  return atomic(db, () => {
    const row = requestRow(db, id);
    const grant = db.prepare(`
      SELECT g.grant_id AS grantId FROM takeover_items i
      JOIN takeover_grants g ON g.grant_id=i.grant_id WHERE i.request_id=?`).get(id);
    check(grant, 'takeover_not_found', '该旧件没有补证接管资格，不能办理接管结案');

    if (['delivered', 'absent'].includes(row.state)) {
      moveClock(db, now);
      const review = reviewRequest(db, id, now);
      check(review.status !== 'conflict', 'evidence_conflict',
        '补证材料与已明确结果矛盾；原结果不可改写，请通过签名清单审查各份证据');
      return { ...summary(row), closed: true, alreadyFinal: true, review };
    }

    const confirmations = loadConfirmations(db, id, now);
    check(confirmations.length > 0, 'insufficient_evidence',
      '尚无来自接收端且可核对原授权与载荷的确证；未找到接收记录不能视为未发送，继续保留未明与占额');
    const confirmation = confirmations.at(-1);
    const docHash = confirmation.docHash;
    const closure = {
      basis: 'receiver-confirmation',
      evidenceHash: docHash,
      supplementHash: confirmation.supplementHash,
      receiverFingerprint: confirmation.fingerprint,
      observedAt: confirmation.body.observedAt,
      closedAt: now
    };
    moveClock(db, now);
    // delivered 的 charged 本就等于 bytes（预留时全额占额），结案不触碰额度。
    db.prepare("UPDATE requests SET state='delivered', closure=? WHERE id=?")
      .run(canonical(closure), id);
    append(db, now, 'delivered', {
      charged: row.bytes, hash: docHash, observedAt: confirmation.body.observedAt,
      basis: 'receiver-confirmation', supplementHash: confirmation.supplementHash,
      grantId: grant.grantId
    }, id);
    return { ...summary(requestRow(db, id)), closed: true, basis: 'receiver-confirmation',
      evidenceHash: docHash, review: reviewRequest(db, id, now) };
  });
}

// 某旧件的完整接管案卷：资格、各次补证报告、确证、迟到回执审查与结案依据。
export function takeoverStatus(db, id, now) {
  ident(id, '请求编号');
  instant(now, '查看时间');
  const row = requestRow(db, id);
  const grantRow = db.prepare(`
    SELECT g.* FROM takeover_items i JOIN takeover_grants g ON g.grant_id=i.grant_id
    WHERE i.request_id=?`).get(id);
  if (!grantRow) return { id, state: row.state, takeover: null };
  const grant = JSON.parse(grantRow.document);
  const supplements = db.prepare(`
    SELECT s.supplement_hash AS hash, s.submitted_at AS submittedAt, s.document AS document
    FROM supplements s JOIN supplement_reports r ON r.supplement_hash=s.supplement_hash
    WHERE r.request_id=? GROUP BY s.supplement_hash ORDER BY s.submitted_at, s.rowid
  `).all(id).map(record => {
    const doc = JSON.parse(record.document);
    return {
      hash: record.hash, submittedAt: record.submittedAt,
      collectedAt: doc.body.collectedAt,
      reports: doc.body.reports.filter(report => report.id === id).map(report => {
        const stored = db.prepare(`
          SELECT verdict, detail FROM supplement_reports WHERE supplement_hash=? AND request_id=?
        `).get(record.hash, id);
        return {
          id: report.id, kind: report.kind, verdict: stored?.verdict ?? null,
          consistency: stored ? JSON.parse(stored.detail).consistency : null,
          ...(report.kind === 'registry-miss' ? { searchedAt: report.searchedAt } : {
            receiverKey: report.receiverKey, documentHash: digest(report.document)
          })
        };
      })
    };
  });
  const reviews = db.prepare('SELECT receipt_hash AS hash, consistent, reviewed_at AS reviewedAt, document FROM receipt_reviews WHERE request_id=? ORDER BY reviewed_at')
    .all(id).map(record => ({ hash: record.hash, consistent: Boolean(record.consistent),
      reviewedAt: record.reviewedAt, receipt: JSON.parse(record.document) }));
  return {
    id, state: row.state, charged: row.charged,
    closure: row.closure ? JSON.parse(row.closure) : null,
    grant: { grantId: grant.grantId, route: grant.route, carrier: grant.carrier, issuedAt: grant.issuedAt, items: grant.items },
    supplements, reviews,
    review: reviewRequest(db, id, now),
    established: establishedOutcome(row)
  };
}
