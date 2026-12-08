import { atomic, moveClock, policyRow, requestRow } from '../database.js';
import { canonical, check, digest, ident, instant, object } from '../format.js';
import { append } from '../journal/events.js';
import { routeFor } from '../policy/contract.js';
import { verifyDocument } from '../signature.js';
import { readOutcome, compareOutcome } from './protocol.js';
import { summary } from './stage.js';
import { reviewIncomingReceipt } from '../takeover/review.js';

export { compareOutcome };

export function settle(db, id, signed, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(signed, ['body', 'signature'], '结果证据');
  return atomic(db, () => {
    const row = requestRow(db, id);
    check(row.departure, 'no_departure', '请求从未签发外发授权');
    const route = routeFor(policyRow(db, row.version).body, row.route);
    const body = verifyDocument('result', signed, route.witness, readOutcome);
    const { permit } = JSON.parse(row.departure);
    const hash = digest(signed);
    // 先做与既有路径相同的内在有效性核对（绑定、窗口、字节）。
    const charged = compareOutcome(row, permit, body, now);
    const closure = row.closure ? JSON.parse(row.closure) : null;
    if (closure?.basis === 'receiver-confirmation') {
      // 案件已凭接收端确证结案：原搬运方迟到回执只做一致性审查与留存，
      // 不改写已明确的结果，也不再次变动额度。
      const review = reviewIncomingReceipt(db, row, body, now);
      check(review.status !== 'conflict', 'evidence_conflict',
        '原搬运方回执与已归档的接收端签收确证结论矛盾，原结论与占额保持不变');
      const duplicate = db.prepare('SELECT 1 FROM receipt_reviews WHERE request_id=? AND receipt_hash=?')
        .get(id, hash);
      moveClock(db, now);
      if (duplicate) return { ...summary(row), replayed: true, review: 'consistent' };
      db.prepare('INSERT INTO receipt_reviews (request_id,receipt_hash,document,consistent,reviewed_at) VALUES (?,?,?,?,?)')
        .run(id, hash, canonical(signed), 1, now);
      append(db, now, 'receipt-review',
        { hash, consistent: true, observedAt: body.observedAt, charged, source: 'original-carrier' }, id);
      return { ...summary(requestRow(db, id)), replayed: false, review: 'consistent' };
    }
    if (row.result) {
      check(digest(JSON.parse(row.result)) === hash, 'receipt_conflict', '请求已收到不同的终局证据');
      return { ...summary(row), replayed: true };
    }
    // 首次归账：若新搬运方已提交接收端确证，先审查两份材料是否一致；
    // 矛盾时拒绝归账，避免未明额度被冲突材料提前释放。
    const review = reviewIncomingReceipt(db, row, body, now);
    check(review.status !== 'conflict', 'evidence_conflict',
      '补证材料中的接收端签收与原搬运方回执结论矛盾，不能据此归账');
    moveClock(db, now);
    db.prepare('UPDATE requests SET state=?, charged=?, result=? WHERE id=?')
      .run(body.result, charged, canonical(signed), id);
    append(db, now, body.result,
      { charged, hash, observedAt: body.observedAt, supplementReview: review.status }, id);
    const settled = { ...summary(requestRow(db, id)), replayed: false };
    if (review.status !== 'none') settled.review = review.status;
    return settled;
  });
}

export function flagUncertain(db, id, now) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const row = requestRow(db, id);
    if (row.state === 'uncertain') return { ...summary(row), replayed: true };
    check(row.state === 'departed', 'wrong_state', '只可登记已外发请求的结果不确定');
    moveClock(db, now);
    check(now >= row.expires, 'still_in_window', '许可尚未到期');
    db.prepare("UPDATE requests SET state='uncertain' WHERE id=?").run(id);
    append(db, now, 'uncertain', { retained: row.charged }, id);
    return { ...summary(requestRow(db, id)), replayed: false };
  });
}
