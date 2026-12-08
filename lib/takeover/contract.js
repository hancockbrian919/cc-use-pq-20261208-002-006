import { check, hex, ident, instant, integer, object } from '../format.js';
import { parsePublic } from '../signature.js';

// 旧件划归资格（takeover）由值守台 issuerKey 签名，逐项绑定指定旧件，
// 不授予线路上的其他旧件，也不改变线路原见证公钥。
export function readGrantBody(body) {
  object(body, ['grantId', 'route', 'carrier', 'items', 'issuedAt'], '补证接管资格');
  ident(body.grantId, '接管编号');
  ident(body.route, '线路');
  parsePublic(body.carrier);
  instant(body.issuedAt, '划归时刻');
  check(Array.isArray(body.items) && body.items.length >= 1 && body.items.length <= 50,
    'bad_input', '划归清单需要 1 至 50 个指定旧件');
  const ids = new Set();
  for (const item of body.items) {
    object(item, ['id', 'route', 'version', 'payloadHash', 'permitHash'], '划归旧件绑定');
    ident(item.id, '请求编号');
    ident(item.route, '线路');
    integer(item.version, '策略版本', 1);
    hex(item.payloadHash, '载荷摘要');
    hex(item.permitHash, '原授权摘要');
    check(item.route === body.route, 'bad_binding', '划归旧件必须属于同一线路');
    check(!ids.has(item.id), 'bad_input', '划归清单含重复旧件');
    ids.add(item.id);
  }
  return body;
}

export function readGrantInput(value) {
  object(value, ['carrier', 'ids'], '旧件划归申请');
  parsePublic(value.carrier);
  check(Array.isArray(value.ids) && value.ids.length >= 1 && value.ids.length <= 50,
    'bad_input', '需要 1 至 50 个指定旧件编号');
  const ids = [...new Set(value.ids)];
  check(ids.length === value.ids.length, 'bad_input', '划归清单含重复请求编号');
  for (const id of ids) ident(id, '请求编号');
  return { carrier: value.carrier, ids };
}

function readReport(value) {
  check(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype,
    'bad_input', '补证报告必须为 JSON 对象');
  ident(value.id, '请求编号');
  if (value.kind === 'registry-miss') {
    object(value, ['id', 'kind', 'searchedAt'], '接收登记检索报告');
    instant(value.searchedAt, '检索时刻');
    return value;
  }
  if (value.kind === 'receiver-receipt') {
    object(value, ['id', 'kind', 'receiverKey', 'document'], '接收端签收确证');
    parsePublic(value.receiverKey);
    object(value.document, ['body', 'signature'], '接收端签名材料');
    return value;
  }
  check(false, 'bad_input', '补证报告类型必须为 receiver-receipt 或 registry-miss');
}

// 补证包正文即新搬运方签名的 supplement 文档正文。
export function readSupplementBody(body) {
  object(body, ['grant', 'collectedAt', 'reports'], '补证材料包');
  object(body.grant, ['body', 'signature'], '接管资格文件');
  instant(body.collectedAt, '收集时刻');
  check(Array.isArray(body.reports) && body.reports.length >= 1 && body.reports.length <= 100,
    'bad_input', '补证包需要 1 至 100 份报告');
  const ids = new Set();
  for (const report of body.reports) {
    const parsed = readReport(report);
    check(!ids.has(parsed.id), 'bad_input', '同一补证包不能对同一旧件重复报告');
    ids.add(parsed.id);
  }
  return body;
}

export function readSupplementInput(value) {
  return readSupplementBody(value);
}
