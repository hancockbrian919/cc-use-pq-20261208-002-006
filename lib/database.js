import { DatabaseSync } from 'node:sqlite';
import { check, instant } from './format.js';

const schema = `
  CREATE TABLE desk (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    issuer_key TEXT NOT NULL,
    written_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE policies (
    version INTEGER PRIMARY KEY,
    hash TEXT NOT NULL,
    body TEXT NOT NULL,
    activated INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    version INTEGER NOT NULL REFERENCES policies(version),
    route TEXT NOT NULL,
    budget_day INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    payload_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes),
    state TEXT NOT NULL CHECK(state IN ('reserved','departed','delivered','absent','uncertain','cancelled','expired')),
    departure TEXT,
    result TEXT,
    closure TEXT
  ) STRICT;
  CREATE INDEX requests_budget ON requests(route,budget_day);
  CREATE INDEX requests_state ON requests(state, expires, id);
  CREATE TABLE events (
    ordinal INTEGER PRIMARY KEY,
    request_id TEXT REFERENCES requests(id),
    time INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    predecessor TEXT NOT NULL,
    hash TEXT NOT NULL
  ) STRICT;
  CREATE INDEX events_request ON events(request_id,ordinal);
  CREATE TABLE takeover_grants (
    grant_id TEXT PRIMARY KEY,
    route TEXT NOT NULL,
    carrier TEXT NOT NULL,
    document TEXT NOT NULL,
    grant_hash TEXT NOT NULL,
    created INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE takeover_items (
    grant_id TEXT NOT NULL REFERENCES takeover_grants(grant_id),
    request_id TEXT PRIMARY KEY REFERENCES requests(id),
    route TEXT NOT NULL,
    version INTEGER NOT NULL,
    payload_hash TEXT NOT NULL,
    permit_hash TEXT NOT NULL,
    assigned_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX takeover_items_grant ON takeover_items(grant_id);
  CREATE TABLE supplements (
    supplement_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES takeover_grants(grant_id),
    carrier TEXT NOT NULL,
    document TEXT NOT NULL,
    submitted_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE supplement_reports (
    supplement_hash TEXT NOT NULL REFERENCES supplements(supplement_hash),
    request_id TEXT NOT NULL REFERENCES requests(id),
    kind TEXT NOT NULL CHECK(kind IN ('receiver-receipt','registry-miss')),
    receiver_key TEXT,
    document TEXT,
    doc_hash TEXT,
    verdict TEXT NOT NULL CHECK(verdict IN ('confirmed-delivery','record-not-found')),
    detail TEXT NOT NULL,
    PRIMARY KEY (supplement_hash, request_id)
  ) STRICT;
  CREATE INDEX supplement_reports_request ON supplement_reports(request_id);
  CREATE TABLE receipt_reviews (
    request_id TEXT NOT NULL REFERENCES requests(id),
    receipt_hash TEXT NOT NULL,
    document TEXT NOT NULL,
    consistent INTEGER NOT NULL,
    reviewed_at INTEGER NOT NULL,
    PRIMARY KEY (request_id, receipt_hash)
  ) STRICT;
`;

const migration903 = `
  ALTER TABLE requests ADD COLUMN closure TEXT;
  CREATE TABLE IF NOT EXISTS takeover_grants (
    grant_id TEXT PRIMARY KEY,
    route TEXT NOT NULL,
    carrier TEXT NOT NULL,
    document TEXT NOT NULL,
    grant_hash TEXT NOT NULL,
    created INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS takeover_items (
    grant_id TEXT NOT NULL REFERENCES takeover_grants(grant_id),
    request_id TEXT PRIMARY KEY REFERENCES requests(id),
    route TEXT NOT NULL,
    version INTEGER NOT NULL,
    payload_hash TEXT NOT NULL,
    permit_hash TEXT NOT NULL,
    assigned_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX IF NOT EXISTS takeover_items_grant ON takeover_items(grant_id);
  CREATE TABLE IF NOT EXISTS supplements (
    supplement_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES takeover_grants(grant_id),
    carrier TEXT NOT NULL,
    document TEXT NOT NULL,
    submitted_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS supplement_reports (
    supplement_hash TEXT NOT NULL REFERENCES supplements(supplement_hash),
    request_id TEXT NOT NULL REFERENCES requests(id),
    kind TEXT NOT NULL CHECK(kind IN ('receiver-receipt','registry-miss')),
    receiver_key TEXT,
    document TEXT,
    doc_hash TEXT,
    verdict TEXT NOT NULL CHECK(verdict IN ('confirmed-delivery','record-not-found')),
    detail TEXT NOT NULL,
    PRIMARY KEY (supplement_hash, request_id)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS supplement_reports_request ON supplement_reports(request_id);
  CREATE TABLE IF NOT EXISTS receipt_reviews (
    request_id TEXT NOT NULL REFERENCES requests(id),
    receipt_hash TEXT NOT NULL,
    document TEXT NOT NULL,
    consistent INTEGER NOT NULL,
    reviewed_at INTEGER NOT NULL,
    PRIMARY KEY (request_id, receipt_hash)
  ) STRICT;
`;

export function atomic(db, fn, readonly = false) {
  db.exec(readonly ? 'BEGIN' : 'BEGIN IMMEDIATE');
  try {
    const output = fn();
    db.exec('COMMIT');
    return output;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export function openDesk(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    atomic(db, () => {
      const { user_version: v } = db.prepare('PRAGMA user_version').get();
      check(v === 0 || v === 901 || v === 903, 'wrong_database', '数据库版本不属于外发台账');
      if (v === 0) {
        const { n } = db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(n === 0, 'wrong_database', '不能初始化非空数据库');
        db.exec(schema);
        db.exec('PRAGMA user_version=903');
      } else if (v === 901) {
        db.exec(migration903);
        db.exec('PRAGMA user_version=903');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function desk(db) {
  const row = db.prepare('SELECT * FROM desk WHERE singleton=1').get();
  check(row, 'not_initialized', '需先初始化值守端');
  return row;
}

export function moveClock(db, now) {
  instant(now, '当前时间');
  const row = desk(db);
  check(row.written_at <= now, 'clock_backwards', '写入时钟早于最后的业务事务');
  db.prepare('UPDATE desk SET written_at=? WHERE singleton=1').run(now);
  return row;
}

export function requestRow(db, id) {
  const row = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
  check(row, 'unknown_request', '没有此外发请求');
  return row;
}

export function policyRow(db, version) {
  const row = version === undefined
    ? db.prepare('SELECT * FROM policies ORDER BY version DESC LIMIT 1').get()
    : db.prepare('SELECT * FROM policies WHERE version=?').get(version);
  check(row, 'unknown_policy', '没有可使用的策略版本');
  return { ...row, body: JSON.parse(row.body) };
}
