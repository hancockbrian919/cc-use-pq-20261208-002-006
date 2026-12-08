// 兼容按 dispatch 子域引用补证接管能力的入口。
export * from '../takeover/index.js';
export { grantTakeover as assignTakeover } from '../takeover/grant.js';
export { submitSupplement as submitTakeoverEvidence } from '../takeover/submit.js';
export { closeTakeover as closeTakeoverCase } from '../takeover/close.js';
