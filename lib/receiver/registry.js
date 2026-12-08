import { DatabaseSync } from 'node:sqlite';
import { canonical, check, digest, instant, object } from '../format.js';
import { atomic } from '../database.js';
import { parsePublic, signDocument, verifyDocument } from '../signature.js';
import { readPermit } from '../dispatch/protocol.js';

// 接收端独立签收登记：与值守台账、搬运登记互不共享状态。
// 新搬运方被授权后可以读取本登记中的签收材料，用来为指定旧件补证。
const tables = `
  CREATE TABLE identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), issuer TEXT NOT NULL, receiver TEXT NOT NULL) STRICT;
  CREATE TABLE records (id TEXT PRIMARY KEY, permit_hash TEXT NOT NULL, document TEXT NOT NULL, created INTEGER NOT NULL) STRICT;
`;

export function openReceiver(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    atomic(db, () => {
      const { user_version: v } = db.prepare('PRAGMA user_version').get();
      check(v === 0 || v === 904, 'wrong_database', '数据库版本不属于接收登记');
      if (!v) {
        const { n } = db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(n === 0, 'wrong_database', '不能初始化非空数据库');
        db.exec(tables);
        db.exec('PRAGMA user_version=904');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function installReceiver(db, input) {
  object(input, ['issuerKey', 'receiverKey'], '接收登记配置');
  parsePublic(input.issuerKey);
  parsePublic(input.receiverKey);
  check(input.issuerKey !== input.receiverKey, 'key_reuse', '值守签发身份与接收端身份必须不同');
  return atomic(db, () => {
    const row = db.prepare('SELECT * FROM identity').get();
    if (row) {
      check(row.issuer === input.issuerKey && row.receiver === input.receiverKey,
        'configuration_conflict', '接收登记已有不同信任配置');
      return { initialized: false };
    }
    db.prepare('INSERT INTO identity VALUES (1,?,?)').run(input.issuerKey, input.receiverKey);
    return { initialized: true };
  });
}

function receiverIdentity(db) {
  const row = db.prepare('SELECT * FROM identity').get();
  check(row, 'not_initialized', '本地接收登记尚未安装信任配置');
  return row;
}

// 接收端就它实际收到的原授权+载荷出具独立签收确证（purpose=receive）。
export function recordReceiverDelivery(db, input, privateKey, now) {
  object(input, ['packet', 'receivedAt'], '接收签收记录');
  object(input.packet, ['permit', 'payload'], '外发材料');
  instant(input.receivedAt, '签收时刻');
  instant(now, '当前时间');
  return atomic(db, () => {
    const identity = receiverIdentity(db);
    const permit = verifyDocument('permit', input.packet.permit, identity.issuer, readPermit);
    check(digest(input.packet.payload) === permit.payloadHash
      && Buffer.byteLength(canonical(input.packet.payload), 'utf8') === permit.bytes,
      'wrong_binding', '签收材料的载荷摘要或长度与原授权不匹配');
    check(input.receivedAt >= permit.issuedAt && input.receivedAt <= now,
      'wrong_time', '签收时刻必须在授权签发之后且不晚于登记时刻');
    check(input.receivedAt < permit.expiresAt, 'wrong_delivery', '签收时刻不在原许可窗口内');
    const id = permit.id;
    const existing = db.prepare('SELECT permit_hash, document FROM records WHERE id=?').get(id);
    const body = {
      id, route: permit.route, version: permit.version, payloadHash: permit.payloadHash,
      permitHash: digest(input.packet.permit), channel: permit.channel,
      result: 'delivered', bytes: permit.bytes, observedAt: input.receivedAt
    };
    if (existing) {
      check(existing.permit_hash === digest(input.packet.permit), 'claim_conflict', '同一接收记录绑定了不同原授权');
      const old = JSON.parse(existing.document);
      check(old.body.observedAt === body.observedAt, 'receipt_conflict', '接收登记已有不同签收时刻');
      return old;
    }
    const receipt = signDocument('receive', body, privateKey, identity.receiver);
    db.prepare('INSERT INTO records VALUES (?,?,?,?)')
      .run(id, digest(input.packet.permit), canonical(receipt), now);
    return receipt;
  });
}

export function listReceiverRecords(db) {
  return atomic(db, () => {
    receiverIdentity(db);
    const rows = db.prepare('SELECT id, permit_hash AS permitHash, document, created FROM records ORDER BY rowid').all();
    return {
      records: rows.map(row => ({ id: row.id, permitHash: row.permitHash, createdAt: row.created, receipt: JSON.parse(row.document) }))
    };
  }, true);
}

export function getReceiverRecord(db, id) {
  const row = db.prepare('SELECT document FROM records WHERE id=?').get(id);
  check(row, 'unknown_record', '接收登记中没有该旧件的签收记录');
  return JSON.parse(row.document);
}
