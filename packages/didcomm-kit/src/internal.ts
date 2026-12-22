// For @cognitive-proof/didcomm-test-wallet of the same version only: this can change in any release.
export {
  atPointer,
  type Credential,
  credentialTypeIds,
  deriveCredential,
  issuerOf,
  MANDATORY_POINTERS,
  type Presentation,
  type QueryItem,
  reportText,
  type Signer,
  signPresentation,
  verifyBaseCredential,
} from './credentials.js'
export type { Db } from './db.js'
export { createDocumentLoader, didKeyDocument, fetchJson, type HostMap, type Json } from './documents.js'
export { type HolderSide, type OfferData, type PresentationRequestData, type PresenterSide, SdVcFormatService, SdVpFormatService } from './formats.js'
export { MongoKeyStorage, MongoStorageModule, MongoStorageService } from './storage.js'
