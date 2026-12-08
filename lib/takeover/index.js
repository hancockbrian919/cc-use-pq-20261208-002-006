// 补证接管（指定旧件）公共入口。
export { grantTakeover, listTakeoverGrants, TAKEOVER_PURPOSE } from './grant.js';
export { packSupplement, submitSupplement, ingestSupplement, SUPPLEMENT_PURPOSE } from './submit.js';
export { closeTakeover, takeoverStatus } from './close.js';
export { explainSignatures } from './explain.js';
export { reviewIncomingReceipt, reviewRequest, takeoverBrief, establishedOutcome } from './review.js';
export { verifyReceiverConfirmation, loadConfirmations, exportTakeoverBundle, examineTakeoverBundle } from './evidence.js';
export { auditTakeover } from './audit.js';

// 语义别名，便于按业务动词调用。
import { grantTakeover } from './grant.js';
import { submitSupplement } from './submit.js';
import { closeTakeover } from './close.js';
import { explainSignatures } from './explain.js';
export const assignOldItems = grantTakeover;
export const collectSupplement = submitSupplement;
export const closeOldItem = closeTakeover;
export const explainRequestSignatures = explainSignatures;
