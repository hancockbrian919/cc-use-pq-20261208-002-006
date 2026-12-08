import { check, digest, hex, ident, instant, integer, object, option } from '../format.js';

function parent(body, fields, label) {
  object(body, fields, label);
  ident(body.id, '请求编号');
  ident(body.route, '线路');
  integer(body.version, '策略版本', 1);
  hex(body.payloadHash, '载荷摘要');
}

export function readChannel(body) {
  parent(body, ['id','route','version','payloadHash','endpoint','port','pin','tls','verified','observedAt','channel'], 'TLS 见证');
  check(typeof body.endpoint === 'string' && body.endpoint.length <= 80, 'bad_input', '需要对端名');
  integer(body.port, '端口', 1, 65535);
  hex(body.pin, '对端 SPKI 摘要');
  option(body.tls, ['1.2', '1.3'], 'TLS 版本');
  check(typeof body.verified === 'boolean', 'bad_input', '需要主机名校验结果');
  instant(body.observedAt, '握手时刻');
  hex(body.channel, '连接标签');
}

export function readPermit(body) {
  parent(body, ['id','route','version','payloadHash','endpoint','port','pin','channel','proofHash','bytes','issuedAt','expiresAt'], '外发授权');
  check(typeof body.endpoint === 'string' && body.endpoint.length <= 80, 'bad_input', '需要对端名');
  integer(body.port, '端口', 1, 65535);
  hex(body.pin, '对端摘要');
  hex(body.channel, '连接标签');
  hex(body.proofHash, '握手证明摘要');
  integer(body.bytes, '字节数', 1, 1000000000);
  instant(body.issuedAt, '签发时间');
  instant(body.expiresAt, '截止时刻');
  check(body.issuedAt < body.expiresAt, 'bad_input', '授权窗口为空');
}

export function readOutcome(body) {
  parent(body, ['id','route','version','payloadHash','permitHash','channel','result','bytes','observedAt'], '传输结果');
  hex(body.permitHash, '授权摘要');
  hex(body.channel, '连接标签');
  option(body.result, ['delivered','absent'], '结果');
  integer(body.bytes, '已交付字节', 0, 1000000000);
  instant(body.observedAt, '结果时刻');
}

export function assertMatch(row, body) {
  check(row.id === body.id && row.route === body.route && row.version === body.version
    && row.payload_hash === body.payloadHash, 'wrong_binding', '证据不属于此请求、策略或载荷');
}

export function assertChannel(route, body) {
  check(body.verified && body.pin === route.pin && body.endpoint === route.endpoint && body.port === route.port,
    'peer_mismatch', '对端身份、端口或主机名校验未与策略匹配');
}

// 结果类签名（原搬运方 result 与接收端 receive 同形）归账前的统一核对：
// 绑定请求/策略/载荷、原授权摘要与连接、时间窗和完整字节。
export function compareOutcome(row, permit, body, now) {
  assertMatch(row, body);
  check(body.channel === permit.body.channel && body.permitHash === digest(permit),
    'wrong_binding', '结果需绑定原授权及连接');
  check(body.observedAt >= permit.body.issuedAt && body.observedAt <= now,
    'wrong_time', '见证时刻早于签发或晚于归账');
  if (body.result === 'delivered') {
    check(body.observedAt < permit.body.expiresAt && body.bytes === row.bytes,
      'wrong_delivery', '交付需在许可期并完整覆盖载荷');
    return row.bytes;
  }
  check(body.bytes === 0, 'wrong_delivery', '未交付证明的字节数应为零');
  return 0;
}
