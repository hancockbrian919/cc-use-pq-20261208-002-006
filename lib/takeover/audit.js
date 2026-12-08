import { desk } from '../database.js';
import { canonical, digest } from '../format.js';
import { verifyDocument } from '../signature.js';
import { readOutcome } from '../dispatch/protocol.js';
import { readGrantBody, readSupplementBody } from './contract.js';
import { verifyReceiverConfirmation } from './evidence.js';
import { establishedOutcome } from './review.js';

// 复核补证接管链的密码学与绑定完整性，并汇总“真实签名但结论冲突”的业务争议。
// 冲突不算台账完整性问题（audit.ok 仍可为真），但通过 conflicts 显式上报。
// 纯读操作：可在 auditDesk 已开启的只读事务内直接调用。
export function auditTakeover(db) {
  const issues = [];
  const conflicts = [];
  const { issuer_key: issuerKey, written_at: writtenAt } = desk(db);

    const grants = db.prepare('SELECT * FROM takeover_grants ORDER BY rowid').all();
    for (const grantRow of grants) {
      try {
        const grantDoc = JSON.parse(grantRow.document);
        const grant = verifyDocument('takeover', grantDoc, issuerKey, readGrantBody);
        if (grant.grantId !== grantRow.grant_id || digest(grantDoc) !== grantRow.grant_hash
          || canonical(grantDoc) !== grantRow.document) {
          issues.push({ code: 'takeover_grant_mismatch', grantId: grantRow.grant_id });
        }
        const items = db.prepare('SELECT * FROM takeover_items WHERE grant_id=?').all(grantRow.grant_id);
        for (const item of items) {
          const request = db.prepare('SELECT * FROM requests WHERE id=?').get(item.request_id);
          if (!request
            || request.route !== item.route || request.version !== item.version
            || request.payload_hash !== item.payload_hash
            || !request.departure
            || item.permit_hash !== digest(JSON.parse(request.departure).permit)) {
            issues.push({ code: 'takeover_item_binding', id: item.request_id, grantId: grantRow.grant_id });
          }
        }
      } catch (error) {
        issues.push({ code: error.code ?? 'takeover_signature', grantId: grantRow.grant_id });
      }
    }

    const supplements = db.prepare('SELECT * FROM supplements ORDER BY rowid').all();
    for (const suppRow of supplements) {
      try {
        const doc = JSON.parse(suppRow.document);
        const grantRow = db.prepare('SELECT * FROM takeover_grants WHERE grant_id=?').get(suppRow.grant_id);
        if (!grantRow) {
          issues.push({ code: 'supplement_orphan', hash: suppRow.supplement_hash });
          continue;
        }
        const grantDoc = JSON.parse(grantRow.document);
        verifyDocument('supplement', doc, grantRow.carrier, readSupplementBody);
        if (digest(doc) !== suppRow.supplement_hash || canonical(doc) !== suppRow.document) {
          issues.push({ code: 'supplement_mismatch', hash: suppRow.supplement_hash });
        }
        for (const report of doc.body.reports) {
          const stored = db.prepare(`
            SELECT * FROM supplement_reports WHERE supplement_hash=? AND request_id=?
          `).get(suppRow.supplement_hash, report.id);
          if (!stored) {
            issues.push({ code: 'supplement_report_missing', id: report.id, hash: suppRow.supplement_hash });
            continue;
          }
          if (report.kind === 'receiver-receipt') {
            const request = db.prepare('SELECT * FROM requests WHERE id=?').get(report.id);
            try {
              const checked = verifyReceiverConfirmation(db, request, report.receiverKey, report.document, writtenAt);
              if (checked.docHash !== stored.doc_hash || stored.verdict !== 'confirmed-delivery') {
                issues.push({ code: 'receiver_evidence_mismatch', id: report.id });
              }
            } catch (error) {
              issues.push({ code: error.code ?? 'receiver_evidence_bad', id: report.id });
            }
          } else if (stored.verdict !== 'record-not-found') {
            issues.push({ code: 'supplement_verdict_mismatch', id: report.id });
          }
        }
      } catch (error) {
        issues.push({ code: error.code ?? 'supplement_signature', hash: suppRow.supplement_hash });
      }
    }

    const reviews = db.prepare('SELECT * FROM receipt_reviews ORDER BY rowid').all();
    for (const reviewRow of reviews) {
      try {
        const doc = JSON.parse(reviewRow.document);
        const request = db.prepare('SELECT * FROM requests WHERE id=?').get(reviewRow.request_id);
        const policy = db.prepare('SELECT body FROM policies WHERE version=?').get(request.version);
        const policyBody = JSON.parse(policy.body);
        const route = policyBody.routes.find(candidate => candidate.id === request.route);
        verifyDocument('result', doc, route.witness, readOutcome);
        if (digest(doc) !== reviewRow.receipt_hash) {
          issues.push({ code: 'review_fingerprint', id: reviewRow.request_id });
        }
      } catch (error) {
        issues.push({ code: error.code ?? 'review_signature', id: reviewRow.request_id });
      }
    }

    // 业务一致性：已终局请求与并存接收确证结论相反时上报争议（不改状态）。
    const granted = db.prepare('SELECT DISTINCT request_id AS id FROM takeover_items').all();
    for (const { id } of granted) {
      const request = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
      const outcome = establishedOutcome(request);
      const confirms = db.prepare(`
        SELECT COUNT(*) AS n FROM supplement_reports
        WHERE request_id=? AND kind='receiver-receipt' AND verdict='confirmed-delivery'
      `).get(id).n;
      if (outcome?.result === 'absent' && confirms > 0) {
        conflicts.push({ id, code: 'evidence_conflict',
          message: '台账已按原搬运方未送达结案，但存在接收端送达确证，需值守员审查' });
      }
      if (request.state === 'delivered' && request.closure === null && !request.result && confirms === 0) {
        issues.push({ code: 'delivered_without_basis', id });
      }
    }

    return {
      issues, conflicts,
      grants: grants.length,
      supplements: supplements.length,
      reviews: reviews.length
    };
}
