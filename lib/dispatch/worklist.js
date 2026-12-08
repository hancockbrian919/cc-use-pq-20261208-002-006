import { atomic, desk } from '../database.js';
import { check, ident, instant, integer } from '../format.js';
import { spkiFingerprint } from '../signature.js';

const division = {
  departed: 'collect',
  uncertain: 'investigate',
  reserved: 'stage'
};

export function operationsQueue(db, now, { route = null, limit = 50 } = {}) {
  instant(now, '查看时间');
  integer(limit, '每页数量', 1, 250);
  if (route !== null) ident(route, '线路');
  return atomic(db, () => {
    check(now >= desk(db).written_at, 'bad_query_time', '待办以当前业务时间为准');
    const rows = db.prepare(`
      SELECT id,route,version,expires,charged,state
      FROM requests WHERE state IN ('reserved','departed','uncertain')
        AND (? IS NULL OR route=?)
      ORDER BY CASE
        WHEN state='departed' AND expires<=? THEN 0
        WHEN state='uncertain' THEN 1
        WHEN state='departed' THEN 2
        WHEN expires<=? THEN 3
        ELSE 4 END,
        expires,id LIMIT ?
    `).all(route, route, now, now, limit + 1);
    const pageIds = rows.slice(0, limit).map(row => row.id);
    const takeoverByRequest = new Map();
    if (pageIds.length > 0) {
      const placeholders = pageIds.map(() => '?').join(',');
      const grants = db.prepare(`
        SELECT i.request_id AS id, g.grant_id AS grantId, g.carrier AS carrier,
          (SELECT COUNT(*) FROM supplement_reports r WHERE r.request_id=i.request_id) AS reports,
          (SELECT COUNT(*) FROM supplement_reports r
             WHERE r.request_id=i.request_id AND r.verdict='confirmed-delivery') AS confirmed
        FROM takeover_items i JOIN takeover_grants g ON g.grant_id=i.grant_id
        WHERE i.request_id IN (${placeholders})
      `).all(...pageIds);
      for (const grant of grants) {
        takeoverByRequest.set(grant.id, {
          grantId: grant.grantId,
          carrierFingerprint: spkiFingerprint(grant.carrier),
          reports: Number(grant.reports),
          confirmedDelivery: Number(grant.confirmed),
          nextAction: Number(grant.confirmed) > 0 ? 'takeover-close' : 'takeover-evidence'
        });
      }
    }
    return {
      at: now,
      truncated: rows.length > limit,
      tasks: rows.slice(0, limit).map(row => {
        const action = row.expires > now || row.state === 'uncertain' ? division[row.state]
          : row.state === 'departed' ? 'flag-uncertain' : 'sweep';
        const task = {
          id: row.id, route: row.route, version: row.version, action, expiresAt: row.expires,
          heldBytes: row.state === 'reserved' && row.expires <= now ? 0 : row.charged
        };
        const takeover = takeoverByRequest.get(row.id);
        if (takeover) task.takeover = takeover;
        return task;
      })
    };
  }, true);
}
