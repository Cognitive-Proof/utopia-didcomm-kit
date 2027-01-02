// The public API. What the test wallet needs besides is in internal.ts.
export {
  type AgentOptions,
  createAgent,
  type KitAgent,
  type OfferOptions,
  type OfferState,
  type PresentationResult,
  type RequestOptions,
  type ResultHandler,
  type StateEvent,
  type StateHandler,
} from './agent.js'
export {
  type Credential,
  credentialsOf,
  credentialTypeIds,
  deriveCredential,
  type Presentation,
  type QueryItem,
  signCredential,
  type Signer,
  signPresentation,
  type Statement,
  statementOf,
  verifyCredential,
  verifyHolder,
  verifyPresentation,
} from './credentials.js'
export type { Db } from './db.js'
export { createDocumentLoader, didWebUrl, type DocumentLoader, type HostMap, type Json, type LoaderOptions, REVOCATION_DATES, STATEMENTS, VC_V2 } from './documents.js'
export { type FormatNames, FORMATS, LEGACY_FORMATS, type OfferData, type PresentationRequestData } from './formats.js'
export type { IssuerOptions, PublishedKey } from './identity.js'
export { createStatusList, readStatus, type StatusEntry, type StatusList, type StatusListOptions } from './status-list.js'
