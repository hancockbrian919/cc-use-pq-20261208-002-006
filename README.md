# 遥测外发台

车间安全值守人员在发送趋势预测样本前，可以用外发台核验数据字段、目的线路及连线证明。系统将获准的最小载荷占用、正式授权凭证和后续交付结果分别记录。程序在单机以两个 SQLite 数据库演练中心与搬运方的业务交接。示例只接受 `.example.invalid`，TLS 见证来自可信的本地合成观察。程序不连接外部端点，也不启动分析模型。在原搬运方失联等情形下，值守台还能把**指定旧件**的补证接管资格授予新搬运方，并核对接收端独立签收材料（见“指定旧件的补证接管”）。

## 运行方式

使用 Node.js 22.23.4，测试和运行仅使用内置模块。 `npm test` 运行测试，`npm run build` 检查语法，`npm run acceptance` 运行完整 CLI 演练。执行 `node bin/egress.js --help` 查看命令参数。命令读取 UTF-8 JSON 并输出 JSON，业务拒绝以非零退出码和结构化错误返回。文件时间使用 UTC Unix 毫秒。测试可通过 `--now` 注入时间。

## 办理一次外发

1. 用 `keygen` 分别为值守台和搬运方生成密钥目录。公钥可交接，私钥只供相应本地进程使用。用 `init` 安装值守台的 `issuerKey`，用 `relay-init` 在另一个数据库安装 `issuerKey` 及 `witnessKey`。两个身份必须不同。
2. 用 `activate` 安装策略。策略由连续的整数 `version` 和 `routes` 构成。线路设置标识 `id`、现场分区 `zone`、用途 `purpose`、合成端点 `endpoint`、端口 `port`、该对端 SPKI 的 SHA-256 指纹 `pin` 及搬运见证公钥 `witness`。线路的 `fields` 描述每个可用字段的 `name`、处理方式 `use`（`copy` 或 `rounded`）和小数位数 `places`。还需提供 UTC 当日的 `startMinute`、`endMinute`、每日字节额度 `dailyBytes`、最长许可时间 `permitMinutes` 和样本可用年龄 `maxSampleAgeMinutes`。时段左闭右开，不能跨日。同一线路标识跨策略版本累计当日用量。改前可运行 `preview` 比较目标、字段、旧预留和剩余容量。
3. 外发请求包含 `id`、`route`、`zone`、`purpose`、预测必需指标 `required` 和 `measurements`，样例位于 `examples/sample.json`。每份样本携带 `sensor`、`at` 和 `metrics`。 `estimate` 不写入数据库，可查看用于结算的实际字节数和剔除的指标。 `reserve` 预留额度并固定净化后载荷的摘要。重试同一请求得到现有状态。已用编号无法更换原始内容。并发请求不能把同一可用额度占用两次。
4. 将本地可信握手观察交给 `relay-attest`，签出与此预留关联的见证。观察包含 `id`、`route`、`version`、`payloadHash`、`endpoint`、`port`、`pin`、`tls`、`verified`、`observedAt` 和连接摘要 `channel`。`depart` 验证见证者、对端、连接、载荷和窗口后返回 `permit` 及最小化的 `payload`。将这两个字段交给 `relay-claim`。搬运端在首次申请时持久占用此许可，重复申请只返回此前占用信息，以免再次释放载荷。
5. 搬运方明确知道已完整交付或完全未交付后，可用 `relay-record` 对 `result`（`delivered` 或 `absent`）及实际 `observedAt` 签名，用 `settle` 或 `collect` 回收。 `collect` 接受 `observations` 数组，分别处理成功和业务拒绝。未能查实结果时，值守员可在许可截止后登记 `uncertain`，额度继续保留。后来拿到原见证的可信结果仍可归账。改变字段、线路或见证公钥的策略更新会撤回尚未发出的旧预留，已经发出的记录及其后续证据仍按原策略核验。
6. `cancel` 可撤销尚未发出的预留。过期预留不参与实时额度查询，`sweep` 将其归档为过期。 `worklist` 区分待发、应回收、逾期未明和可清理事项。 `status`、`quota`、`day-report`、`events` 和 `as-of` 分别供状态、当前额度、分日汇总、事件和历史查询。

## 指定旧件的补证接管

一条线路的搬运方拿到许可后失联、值守台仍占着原额度时，不替换线路公钥（否则原已签出材料的信任锚被挪动），而是由值守员对**指定旧件**建立补证接管。接管是旧件级授权，不产生线路级结论权：

1. `keygen` 为新搬运方生成独立密钥；接收端若保有独立签收登记，也为接收端生成密钥，其 SPKI DER 的 SHA-256 指纹必须等于原策略线路的 `pin`（库内可用 `spkiFingerprint` 计算）。
2. 值守员办理旧件划归：`takeover-grant --input '{"carrier":"<新搬运方公钥>","ids":["<旧件id>"]}' --key <值守台私钥文件> --now <毫秒>`。返回的 `grant` 是值守台 `issuerKey` 签名的 `takeover` 文件，逐项绑定请求、原策略版本、净化载荷摘要与原 `permit` 摘要，并限定同一线路上显式列出的旧件。同一申请重试返回原资格（`replayed:true`）；同一旧件改划归他人报 `takeover_conflict`；未签发授权的预留件不能划归。
3. 新搬运方访问接收登记取证。接收端侧用 `receiver-init --input '{"issuerKey":<值守公钥>,"receiverKey":<接收公钥>}'` 安装独立登记，用 `receiver-record --input '{"packet":{"permit":...,"payload":...},"receivedAt":<毫秒>}' --key <接收端私钥> --now <毫秒>` 出具用途为 `receive` 的签收确证，`receiver-list` 供读取登记。补证包报告分两类：`receiver-receipt`（附接收端签名与公钥）和 `registry-miss`（仅报告登记检索未命中）。新搬运方先用 `takeover-pack --input <未签名补证包> --key <新搬运方私钥>` 生成用途为 `supplement` 的签名包，再用 `takeover-submit --input <已签名包> --now <毫秒>` 交回值守台；也可直接 `takeover-submit --input <未签名包> --key <新搬运方私钥>` 一步签名入库。值守台逐项核验资格范围、外层签名身份、接收端 pin 与原授权/载荷绑定。
4. 值守员办理结案：`takeover-close --id <旧件id> --now <毫秒>`。只有核验通过的接收端送达确证（签名者 SPKI 指纹等于**原策略版本**的 `pin`、绑定同一请求/载荷/原 permit/连接、签收时刻在许可窗内且字节完整）才能把旧件结为 `delivered`，原占额按已交付保留；若仅有检索未命中则报 `insufficient_evidence`，案件继续 `uncertain`（或 `departed`）并保留占额——**仅仅没找到接收记录不能视为确认未发送**。`takeover-status --id` 查看案卷，`takeover-list` 列出全部划归，`worklist` 对已划归旧件附加 `takeover` 提示（报告数、是否已有可结案确证与下一动作）。
5. 原搬运方之后在线并送回 `result` 回执时，`settle`/`collect` 自动与已归档接收确证审查一致性：结论矛盾报 `evidence_conflict`，不归类、不动额度；案件若已凭接收确证结案，迟到的一致回执只写入 `receipt_reviews` 并追加 `receipt-review` 事件作为佐证，不改写状态、不再次释放额度；同一回执重复提交幂等。已经明确的结果不能被无关或冲突材料改写，原额度不会重复释放。对已终局旧件执行 `takeover-close` 会返回一致性复核结果，矛盾时同样以 `evidence_conflict` 拒绝。
6. `signatures --id <旧件id> [--now]` 逐份查明链路上各签名分别证明了什么：`channel`（原搬运见证者的握手观察）、`permit`（值守台授权）、`takeover`（值守台授予指定旧件的补证资格）、`supplement`（新搬运方汇集补证材料的签名）、`receive`（接收端签收确证及其 pin 匹配）、`result`/`receipt-review`（原搬运方回执与迟到佐证），以及无签名的结案记录；每条给出签名者指纹、验签是否通过与中文证明说明。`evidence` 导出的归档包随附接管链，`verify` 可离线复验；`audit` 复核接管链与报告完整性，并把“签名真实但结论冲突”的材料列入非致命的 `conflicts`。
7. 接管旧件期间，新搬运方对自己被策略 `witness` 指定的其他线路，仍可照常使用 `relay-attest`、`relay-claim`、`relay-record` 与 `collect` 办理普通新业务；完整 CLI 演练见 `npm run acceptance` 输出的 `takeover` 段，行为覆盖见 `tests/takeover.test.js`。

## 独立复核

`policy-identity` 给出原策略摘要与签发公钥，可在受信通道独立留存。 `evidence` 导出某一请求的清单、原策略、签名许可及结果证明，供 `verify` 离线复查。可信配置从独立来源取得。单份证据包不携带原始测量。签名用途各异，连接、策略版本和载荷摘要均纳入相应的签名材料。见证者必须如实报告观察；密码签名只能证明哪一身份作出了声明。

`audit` 查业务状态投影、原许可、台账事件链接和载荷完整性。 `seal` 产生外部可保存的签名检查点，`compare-seal` 可检查本地前缀与检查点是否相符、是否缺尾。检查点比较和本地完整性审计相互补充，应同时核查。文件与数据库访问由运行环境限制。单个搬运数据库负责一个持久领取域，多个互不共享状态的搬运副本不提供全局一次性领取承诺。

## 实现位置

- `lib/policy` 负责线路规则、版本接替及变更影响。
- `lib/intake` 负责验证请求、按政策投影样本、预检字节及许可上限。
- `lib/dispatch` 负责额度、预留、可信外发授权、结果归账和待办。
- `lib/relay` 独立保存已领取的签发许可，并依据本方观察产生见证。
- `lib/receiver` 独立保存接收端签收登记，供新搬运方访问取证。
- `lib/takeover` 负责指定旧件的划归资格、补证包核验、接管结案、与原回执的一致性审查和签名证明说明。
- `lib/journal` 负责时间线、审计、检查点和独立证据核验。
