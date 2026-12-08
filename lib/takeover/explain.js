import { atomic, desk, policyRow, requestRow } from '../database.js';
import { check, digest, ident, instant } from '../format.js';
import { routeFor } from '../policy/contract.js';
import { spkiFingerprint, verifyDocument } from '../signature.js';
import { readChannel, readOutcome, readPermit } from '../dispatch/protocol.js';
import { readGrantBody, readSupplementBody } from './contract.js';

function safeVerify(entry, fn) {
  try {
    entry.body = fn();
    entry.valid = true;
  } catch (error) {
    entry.valid = false;
    entry.issue = error.code ?? 'bad_signature';
  }
  return entry;
}

function keyInfo(publicKey) {
  if (!publicKey) return null;
  try {
    return { publicKey, fingerprint: spkiFingerprint(publicKey) };
  } catch {
    return { publicKey, fingerprint: null };
  }
}

// 查明某旧件链路上各份签名分别由谁作出、证明什么、是否仍可核对。
export function explainSignatures(db, id, now = null) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const writtenAt = desk(db).written_at;
    const at = now ?? writtenAt;
    if (now !== null) {
      instant(now, '查看时间');
      check(now >= writtenAt, 'bad_query_time', '当前状态不能使用早于中心最后写入的时刻');
    }
    const row = requestRow(db, id);
    const policy = policyRow(db, row.version);
    const route = routeFor(policy.body, row.route);
    const issuerKey = desk(db).issuer_key;
    const signatures = [];
    let seq = 0;
    const add = entry => { signatures.push({ seq: ++seq, ...entry }); };

    if (row.departure) {
      const departure = JSON.parse(row.departure);
      const permitEntry = {
        kind: 'permit', purpose: 'permit', role: '值守台签发人（中心 issuerKey）',
        signer: keyInfo(issuerKey), documentHash: digest(departure.permit),
        at: departure.permit.body?.issuedAt ?? null,
        proves: '值守台为该请求签出外发授权：绑定线路、策略版本、净化载荷摘要与字节数、对端 SPKI pin、连接标签及许可窗口；只有持该授权的外发可被搬运端领取。'
      };
      safeVerify(permitEntry, () => verifyDocument('permit', departure.permit, issuerKey, readPermit));
      add(permitEntry);

      const channelEntry = {
        kind: 'channel', purpose: 'channel',
        role: `原线路搬运见证方（策略 v${row.version} 的 route.witness）`,
        signer: keyInfo(route.witness), documentHash: digest(departure.proof),
        at: departure.proof.body?.observedAt ?? null,
        proves: '原搬运方见证签名确认一次合成 TLS 握手观察：对端 endpoint/端口/SPKI pin 与主机名校验、载荷摘要、策略版本和连接标签均匹配，且观察时刻新鲜。它只证明该身份作出了此观察。'
      };
      safeVerify(channelEntry, () => verifyDocument('channel', departure.proof, route.witness, readChannel));
      add(channelEntry);
    }

    if (row.result) {
      const resultDoc = JSON.parse(row.result);
      const entry = {
        kind: 'result', purpose: 'result', role: '原搬运方（原线路 witness 私钥）',
        signer: keyInfo(route.witness), documentHash: digest(resultDoc),
        at: resultDoc.body?.observedAt ?? null,
        proves: `原搬运方对同一原连接作出终局声明：${resultDoc.body?.result === 'delivered' ? '完整交付' : '完全未交付'} ${resultDoc.body?.bytes ?? 0} 字节，绑定原 permitHash 与 channel。`
      };
      safeVerify(entry, () => verifyDocument('result', resultDoc, route.witness, readOutcome));
      add(entry);
    }

    const grantRows = db.prepare(`
      SELECT g.document AS document, g.created AS created FROM takeover_items i
      JOIN takeover_grants g ON g.grant_id=i.grant_id WHERE i.request_id=? ORDER BY g.rowid
    `).all(id);
    for (const grantRow of grantRows) {
      const grantDoc = JSON.parse(grantRow.document);
      const entry = {
        kind: 'takeover-grant', purpose: 'takeover',
        role: '值守台（issuerKey）→ 新搬运方补证资格',
        signer: keyInfo(issuerKey), documentHash: digest(grantDoc),
        at: grantDoc.body?.issuedAt ?? grantRow.created,
        proves: `值守台把该指定旧件（非线路全部旧件）的补证接管资格授予新搬运方 ${grantDoc.body?.carrier?.slice(0, 24) ?? ''}…；资格逐项绑定请求、策略版本、载荷摘要与原 permit 摘要，新搬运方不能据此处理清单外旧件。`
      };
      safeVerify(entry, () => verifyDocument('takeover', grantDoc, issuerKey, readGrantBody));
      add(entry);

      const supplementRows = db.prepare(`
        SELECT s.document AS document, s.submitted_at AS submittedAt FROM supplements s
        JOIN supplement_reports r ON r.supplement_hash=s.supplement_hash
        WHERE r.request_id=? GROUP BY s.supplement_hash ORDER BY s.submitted_at, s.rowid
      `).all(id);
      for (const supplementRow of supplementRows) {
        const supplementDoc = JSON.parse(supplementRow.document);
        const carrierKey = supplementDoc.body?.grant?.body?.carrier ?? grantDoc.body.carrier;
        const outer = {
          kind: 'supplement', purpose: 'supplement',
          role: '获资格的新搬运方（takeover.carrier 私钥）',
          signer: keyInfo(carrierKey), documentHash: digest(supplementDoc),
          at: supplementDoc.body?.collectedAt ?? supplementRow.submittedAt,
          proves: '新搬运方为同一原外发收集并提交补证材料包的签名声明：包内每份接收端签收或登记检索报告均由其负责汇集；外层签名把全部材料与该接管资格绑定。'
        };
        safeVerify(outer, () => verifyDocument('supplement', supplementDoc, carrierKey, readSupplementBody));
        add(outer);

        for (const report of supplementDoc.body?.reports ?? []) {
          if (report.id !== id) continue;
          if (report.kind === 'receiver-receipt') {
            const receiveEntry = {
              kind: 'receive', purpose: 'receive',
              role: '接收端（SPKI 指纹须等于原线路 pin 的对端密钥）',
              signer: keyInfo(report.receiverKey), documentHash: digest(report.document),
              at: report.document?.body?.observedAt ?? null,
              proves: `接收端独立签收材料：确认收到与原授权/载荷摘要一致的完整载荷（${report.document.body?.bytes ?? 0} 字节，时刻 ${report.document.body?.observedAt ?? '-'}）；该签名只证明对应接收端身份作出了签收声明。`
            };
            safeVerify(receiveEntry, () => verifyDocument('receive', report.document, report.receiverKey, readOutcome));
            try {
              receiveEntry.pinMatches = spkiFingerprint(report.receiverKey) === route.pin;
              if (!receiveEntry.pinMatches) {
                receiveEntry.valid = false;
                receiveEntry.issue = 'pin_mismatch';
              }
            } catch {
              receiveEntry.valid = false;
              receiveEntry.issue = 'bad_key';
            }
            add(receiveEntry);
          } else {
            add({
              kind: 'registry-miss', purpose: null,
              role: '新搬运方检索声明（由 supplement 外层签名覆盖）',
              signer: keyInfo(carrierKey), documentHash: outer.documentHash,
              at: report.searchedAt ?? null, valid: true,
              proves: '新搬运方报告在接收登记中于该时刻未检索到接收记录。检索未命中只是访问结果，不能证明原外发未发送，不得据此结论 absent 或释放占额。'
            });
          }
        }
      }
    }

    const reviewRows = db.prepare(
      'SELECT document, reviewed_at AS reviewedAt FROM receipt_reviews WHERE request_id=? ORDER BY reviewed_at, rowid'
    ).all(id);
    for (const reviewRow of reviewRows) {
      const reviewDoc = JSON.parse(reviewRow.document);
      const entry = {
        kind: 'receipt-review', purpose: 'result',
        role: '原搬运方迟到回执（已与补证材料审查一致，仅作佐证）',
        signer: keyInfo(route.witness), documentHash: digest(reviewDoc),
        at: reviewDoc.body?.observedAt ?? reviewRow.reviewedAt,
        proves: '原搬运方重新在线后送回的终局回执；台账已将其与接收端补证确证核对一致并留存，它不改变已明确的结案结果，也不重复释放额度。'
      };
      safeVerify(entry, () => verifyDocument('result', reviewDoc, route.witness, readOutcome));
      add(entry);
    }

    if (row.closure) {
      const closure = JSON.parse(row.closure);
      add({
        kind: 'closure', purpose: null, role: '值守员结案记录（台账动作，非签名）',
        signer: null, documentHash: closure.evidenceHash ?? null, at: closure.closedAt ?? null, valid: true,
        proves: closure.basis === 'receiver-confirmation'
          ? '值守员依据经核对的接收端签收确证办理结案：结果为 delivered，原占额按已交付保留；结案不产生新的密码签名。'
          : '值守员登记的结案依据。'
      });
    }

    const allValid = signatures.every(entry => entry.valid !== false);
    return {
      id, state: row.state, charged: row.charged, at,
      route: row.route, version: row.version,
      allSignaturesVerified: allValid,
      signatures
    };
  }, true);
}
