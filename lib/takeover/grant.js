import { atomic, desk, moveClock, policyRow, requestRow } from '../database.js';
import { canonical, check, digest, ident, instant, integer } from '../format.js';
import { append } from '../journal/events.js';
import { routeFor } from '../policy/contract.js';
import { signDocument, spkiFingerprint } from '../signature.js';
import { readGrantInput } from './contract.js';

export const TAKEOVER_PURPOSE = 'takeover';

function grantBinding(row) {
  return {
    id: row.id, route: row.route, version: row.version,
    payloadHash: row.payload_hash, permitHash: digest(JSON.parse(row.departure).permit)
  };
}

// 值守员把指定旧件的补证资格划归给新搬运方。资格由值守台 issuerKey 签名，
// 逐项绑定原请求、原策略版本、载荷摘要与原 permit 摘要；一次划归只覆盖
// 同一线路上显式列出的旧件，不产生线路级授权，也不替换线路见证公钥。
export function grantTakeover(db, input, privateKey, now) {
  const { carrier, ids } = readGrantInput(input);
  instant(now, '当前时间');
  return atomic(db, () => {
    const { issuer_key: issuerKey } = desk(db);
    check(carrier !== issuerKey, 'key_reuse', '补证搬运方不能与值守台签发身份相同');

    const prepared = [];
    let routeId = null;
    for (const id of ids) {
      const row = requestRow(db, id);
      check(row.departure, 'no_departure', '只能划归已签出原外发授权的旧件');
      check(['departed', 'uncertain'].includes(row.state), 'wrong_state', '只能接管仍在途或已登记未明的旧件');
      const original = policyRow(db, row.version);
      const route = routeFor(original.body, row.route);
      const binding = grantBinding(row);
      prepared.push({ row, route, binding });
      if (routeId === null) routeId = row.route;
      check(row.route === routeId, 'route_mismatch', '一次划归只能针对同一条线路的指定旧件');
    }

    // 幂等：完全相同的 carrier + 旧件集合重试时返回原资格文件。
    const existing = db.prepare(`
      SELECT g.* FROM takeover_items i JOIN takeover_grants g ON g.grant_id=i.grant_id
      WHERE i.request_id IN (${ids.map(() => '?').join(',')})
    `).all(...ids);
    if (existing.length > 0) {
      const grantIds = new Set(existing.map(row => row.grant_id));
      check(existing.length === ids.length && grantIds.size === 1,
        'takeover_conflict', '部分旧件已划归其他接管安排，不能合并重复划归');
      const stored = db.prepare('SELECT * FROM takeover_grants WHERE grant_id=?').get(existing[0].grant_id);
      const document = JSON.parse(stored.document);
      check(document.body.carrier === carrier, 'takeover_conflict', '该批旧件已划归不同的补证搬运方');
      const storedIds = db.prepare('SELECT request_id AS id FROM takeover_items WHERE grant_id=? ORDER BY rowid')
        .all(stored.grant_id).map(item => item.id).sort();
      check(JSON.stringify(storedIds) === JSON.stringify([...ids].sort()),
        'takeover_conflict', '同一接管资格的旧件清单与原划归不一致');
      return { grant: document, grantId: stored.grant_id, route: stored.route,
        carrier: stored.carrier, items: document.body.items, replayed: true };
    }

    moveClock(db, now);
    const number = db.prepare('SELECT COUNT(*) AS n FROM takeover_grants').get().n + 1;
    const grantId = `takeover-${number}`;
    const body = {
      grantId,
      route: routeId,
      carrier,
      items: prepared.map(item => ({
        id: item.binding.id, route: item.binding.route, version: item.binding.version,
        payloadHash: item.binding.payloadHash, permitHash: item.binding.permitHash
      })),
      issuedAt: now
    };
    const grant = signDocument(TAKEOVER_PURPOSE, body, privateKey, issuerKey);
    const grantHash = digest(grant);
    db.prepare('INSERT INTO takeover_grants VALUES (?,?,?,?,?,?)')
      .run(grantId, routeId, carrier, canonical(grant), grantHash, now);
    const insertItem = db.prepare(`
      INSERT INTO takeover_items (grant_id,request_id,route,version,payload_hash,permit_hash,assigned_at)
      VALUES (?,?,?,?,?,?,?)
    `);
    for (const item of prepared) {
      insertItem.run(grantId, item.row.id, item.row.route, item.row.version,
        item.row.payload_hash, item.binding.permitHash, now);
      append(db, now, 'takeover',
        { grantId, carrier, grantHash, ids: [item.row.id], scope: 'designated-items' }, item.row.id);
    }
    return { grant, grantId, route: routeId, carrier, items: body.items, replayed: false };
  });
}

export function listTakeoverGrants(db, { route = null, limit = 50 } = {}) {
  integer(limit, '每页数量', 1, 250);
  if (route !== null) ident(route, '线路');
  return atomic(db, () => {
    const rows = db.prepare(`
      SELECT g.grant_id AS grantId, g.route AS route, g.carrier AS carrier,
             g.created AS createdAt, g.document AS document
      FROM takeover_grants g WHERE (? IS NULL OR g.route=?)
      ORDER BY g.rowid LIMIT ?
    `).all(route, route, limit + 1);
    const grants = rows.slice(0, limit).map(row => {
      const items = db.prepare('SELECT request_id AS id FROM takeover_items WHERE grant_id=? ORDER BY rowid')
        .all(row.grantId).map(item => item.id);
      return {
        grantId: row.grantId, route: row.route, carrier: row.carrier,
        carrierFingerprint: spkiFingerprint(row.carrier),
        createdAt: row.createdAt, items, itemCount: items.length
      };
    });
    return { grants, next: rows.length > limit ? grants.at(-1).grantId : null };
  }, true);
}
