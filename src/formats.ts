// The five utopia/…@v1 attachment formats (docs/phase-4-contracts.md in utopia-world), as Credo format services for
// Issue Credential 2.0 and Present Proof 2.0. They read and write attachments; what an agent does about them (which
// challenge it sent, how it signs, what it keeps) comes in through the `sides`: a service's in agent.ts, a wallet's
// in wallet.ts.
import { type AgentContext, JsonEncoder } from '@credo-ts/core'
import {
  DidCommAttachment,
  DidCommAttachmentData,
  type DidCommCredentialExchangeRecord,
  type DidCommCredentialFormat,
  type DidCommCredentialFormatService,
  DidCommCredentialFormatSpec,
  DidCommMessageRepository,
  DidCommMessageRole,
  DidCommOfferCredentialV2Message,
  type DidCommProofExchangeRecord,
  type DidCommProofFormat,
  type DidCommProofFormatService,
  DidCommProofFormatSpec,
} from '@credo-ts/didcomm'

import type { Credential, Presentation, QueryItem } from './credentials.js'
import type { Json } from './documents.js'

export const FORMATS = {
  offer: 'utopia/sd-vc-offer@v1',
  request: 'utopia/sd-vc-request@v1',
  credential: 'utopia/sd-vc@v1',
  presentationRequest: 'utopia/sd-vp-request@v1',
  presentation: 'utopia/sd-vp@v1',
} as const

export type OfferData = { credential: Json; challenge: string; domain: string }
export type PresentationRequestData = { query: QueryItem[]; challenge: string; domain: string }

const attach = (data: unknown, id: string) =>
  new DidCommAttachment({ id, mimeType: 'application/json', data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(data) }) })
const read = <T>(attachment: DidCommAttachment): T => {
  const data = attachment.getDataAsJson<T>()
  if (data === null || typeof data !== 'object') throw new Error('the attachment is not a JSON object')
  return data
}
const unsupported = (what: string) => async (): Promise<never> => {
  throw new Error(`${what} is not part of the utopia formats`)
}
const text = (value: unknown, name: string) => {
  if (typeof value !== 'string' || !value) throw new Error(`the attachment has no ${name}`)
  return value
}

// ---- Issue Credential 2.0 ------------------------------------------------------------------------------------------

export type SdVcFormat = DidCommCredentialFormat & {
  formatKey: 'utopiaSdVc'
  credentialRecordType: 'UtopiaCredential'
  credentialFormats: {
    createProposal: never
    acceptProposal: never
    createOffer: OfferData & { exchangeId: string }
    acceptOffer: Record<string, never>
    createRequest: never
    acceptRequest: Record<string, never>
  }
  formatData: { proposal: never; offer: OfferData; request: Presentation; credential: Credential }
}

export type IssuerSide = {
  /** The offer is about to be sent, as this Credo record. */
  offering(exchangeId: string, record: DidCommCredentialExchangeRecord): Promise<void>
  /** Check a request against the offer it answers, or throw. */
  checkRequest(record: DidCommCredentialExchangeRecord, request: Presentation, offer: OfferData): Promise<void>
  /** Bind the offered credential to the holder that signed the request, and sign it. */
  issue(record: DidCommCredentialExchangeRecord, request: Presentation, offer: OfferData): Promise<Credential>
}
export type HolderSide = {
  /** Sign the offer's challenge with the holder DID the credential will be bound to. */
  request(offer: OfferData): Promise<Presentation>
  /** Check a credential received and keep it; returns its record's id. */
  store(credential: Credential, request: Presentation, offer: OfferData): Promise<string>
}

export class SdVcFormatService implements DidCommCredentialFormatService<SdVcFormat> {
  readonly formatKey = 'utopiaSdVc' as const
  readonly credentialRecordType = 'UtopiaCredential' as const

  constructor(private readonly sides: { issuer?: IssuerSide; holder?: HolderSide }) {}

  #issuer() {
    if (!this.sides.issuer) throw new Error('this agent does not issue credentials')
    return this.sides.issuer
  }
  #holder() {
    if (!this.sides.holder) throw new Error('this agent does not hold credentials')
    return this.sides.holder
  }
  #make(format: string, data: unknown, attachmentId?: string) {
    const spec = new DidCommCredentialFormatSpec({ format, attachmentId })
    return { format: spec, attachment: attach(data, spec.attachmentId) }
  }

  createProposal = unsupported('a credential proposal')
  processProposal = unsupported('a credential proposal')
  acceptProposal = unsupported('a credential proposal')
  createRequest = unsupported('a request without an offer')

  async createOffer(_: AgentContext, options: Parameters<DidCommCredentialFormatService<SdVcFormat>['createOffer']>[1]) {
    const payload = options.credentialFormats.utopiaSdVc
    if (!payload) throw new Error('nothing to offer')
    const { exchangeId, credential, challenge, domain } = payload
    await this.#issuer().offering(exchangeId, options.credentialExchangeRecord)
    return this.#make(FORMATS.offer, { credential, challenge, domain } satisfies OfferData, options.attachmentId)
  }

  async processOffer(_: AgentContext, { attachment }: { attachment: DidCommAttachment }) {
    this.#holder()
    const offer = read<OfferData>(attachment)
    text(offer.challenge, 'challenge')
    text(offer.domain, 'domain')
    if (offer.credential === null || typeof offer.credential !== 'object') throw new Error('the offer has no credential')
  }

  async acceptOffer(_: AgentContext, options: { attachmentId?: string; offerAttachment: DidCommAttachment }) {
    return this.#make(FORMATS.request, await this.#holder().request(read<OfferData>(options.offerAttachment)), options.attachmentId)
  }

  async processRequest(agentContext: AgentContext, options: { attachment: DidCommAttachment; credentialExchangeRecord: DidCommCredentialExchangeRecord }) {
    const offer = await this.#offer(agentContext, options.credentialExchangeRecord)
    await this.#issuer().checkRequest(options.credentialExchangeRecord, read<Presentation>(options.attachment), offer)
  }

  // Credo doesn't hand processRequest the offer: get it from the exchange. Without one there is nothing to request.
  async #offer(agentContext: AgentContext, record: DidCommCredentialExchangeRecord) {
    const message = await agentContext.dependencyManager.resolve(DidCommMessageRepository).findAgentMessage(agentContext, {
      associatedRecordId: record.id,
      messageClass: DidCommOfferCredentialV2Message,
      role: DidCommMessageRole.Sender,
    })
    const spec = message?.formats.find((f) => f.format === FORMATS.offer)
    const attachment = message?.offerAttachments.find((a) => a.id === spec?.attachmentId)
    if (!attachment) throw new Error('nothing was offered')
    return read<OfferData>(attachment)
  }

  async acceptRequest(
    _: AgentContext,
    options: { attachmentId?: string; credentialExchangeRecord: DidCommCredentialExchangeRecord; offerAttachment?: DidCommAttachment; requestAttachment: DidCommAttachment },
  ) {
    if (!options.offerAttachment) throw new Error('nothing was offered')
    // What is signed is what was offered, whatever the request says
    const credential = await this.#issuer().issue(options.credentialExchangeRecord, read<Presentation>(options.requestAttachment), read<OfferData>(options.offerAttachment))
    return this.#make(FORMATS.credential, credential, options.attachmentId)
  }

  async processCredential(
    _: AgentContext,
    options: { attachment: DidCommAttachment; credentialExchangeRecord: DidCommCredentialExchangeRecord; offerAttachment: DidCommAttachment; requestAttachment: DidCommAttachment },
  ) {
    const credentialRecordId = await this.#holder().store(
      read<Credential>(options.attachment),
      read<Presentation>(options.requestAttachment),
      read<OfferData>(options.offerAttachment),
    )
    options.credentialExchangeRecord.credentials.push({ credentialRecordType: this.credentialRecordType, credentialRecordId })
  }

  async shouldAutoRespondToProposal() {
    return false
  }
  // A wallet asks its holder first
  async shouldAutoRespondToOffer() {
    return false
  }
  // processRequest and processCredential have already refused anything wrong
  async shouldAutoRespondToRequest() {
    return true
  }
  async shouldAutoRespondToCredential() {
    return true
  }
  async deleteCredentialById() {}

  supportsFormat(format: string) {
    return format === FORMATS.offer || format === FORMATS.request || format === FORMATS.credential
  }
}

// ---- Present Proof 2.0 ---------------------------------------------------------------------------------------------

export type SdVpFormat = DidCommProofFormat & {
  formatKey: 'utopiaSdVp'
  proofFormats: {
    createProposal: never
    acceptProposal: never
    createRequest: PresentationRequestData & { exchangeId: string }
    acceptRequest: Record<string, never>
    getCredentialsForRequest: { input: never; output: never }
    selectCredentialsForRequest: { input: never; output: never }
  }
  formatData: { proposal: never; request: PresentationRequestData; presentation: Presentation }
}

export type VerifierSide = {
  requesting(exchangeId: string, record: DidCommProofExchangeRecord): Promise<void>
  /** Check a presentation against the request it answers, or throw. */
  check(record: DidCommProofExchangeRecord, presentation: Presentation, request: PresentationRequestData): Promise<void>
}
export type PresenterSide = { present(request: PresentationRequestData): Promise<Presentation> }

export class SdVpFormatService implements DidCommProofFormatService<SdVpFormat> {
  readonly formatKey = 'utopiaSdVp' as const

  constructor(private readonly sides: { verifier?: VerifierSide; presenter?: PresenterSide }) {}

  #verifier() {
    if (!this.sides.verifier) throw new Error('this agent does not ask for presentations')
    return this.sides.verifier
  }
  #presenter() {
    if (!this.sides.presenter) throw new Error('this agent does not present credentials')
    return this.sides.presenter
  }
  #make(format: string, data: unknown, attachmentId?: string) {
    const spec = new DidCommProofFormatSpec({ format, attachmentId })
    return { format: spec, attachment: attach(data, spec.attachmentId) }
  }

  createProposal = unsupported('a presentation proposal')
  processProposal = unsupported('a presentation proposal')
  acceptProposal = unsupported('a presentation proposal')
  getCredentialsForRequest = unsupported('credential selection')
  selectCredentialsForRequest = unsupported('credential selection')

  async createRequest(_: AgentContext, options: Parameters<DidCommProofFormatService<SdVpFormat>['createRequest']>[1]) {
    const payload = options.proofFormats.utopiaSdVp
    if (!payload) throw new Error('nothing to ask for')
    const { exchangeId, query, challenge, domain } = payload
    await this.#verifier().requesting(exchangeId, options.proofRecord)
    return this.#make(FORMATS.presentationRequest, { query, challenge, domain } satisfies PresentationRequestData, options.attachmentId)
  }

  async processRequest(_: AgentContext, { attachment }: { attachment: DidCommAttachment }) {
    this.#presenter()
    const request = read<PresentationRequestData>(attachment)
    text(request.challenge, 'challenge')
    text(request.domain, 'domain')
    checkQuery(request.query)
  }

  async acceptRequest(_: AgentContext, options: { attachmentId?: string; requestAttachment: DidCommAttachment }) {
    return this.#make(FORMATS.presentation, await this.#presenter().present(read<PresentationRequestData>(options.requestAttachment)), options.attachmentId)
  }

  async processPresentation(_: AgentContext, options: { attachment: DidCommAttachment; requestAttachment: DidCommAttachment; proofRecord: DidCommProofExchangeRecord }) {
    await this.#verifier().check(options.proofRecord, read<Presentation>(options.attachment), read<PresentationRequestData>(options.requestAttachment))
    return true
  }

  async shouldAutoRespondToProposal() {
    return false
  }
  async shouldAutoRespondToRequest() {
    return false
  }
  async shouldAutoRespondToPresentation() {
    return true
  }
  supportsFormat(format: string) {
    return format === FORMATS.presentationRequest || format === FORMATS.presentation
  }
}

/** A query must name types, say why, and point only into the credential's subject. */
export function checkQuery(query: unknown): asserts query is QueryItem[] {
  if (!Array.isArray(query) || !query.length) throw new Error('the request asks for nothing')
  for (const item of query as Partial<QueryItem>[]) {
    text(item?.type, 'credential type')
    text(item?.reason, 'reason')
    if (item.accept !== undefined || item.id !== undefined) {
      text(item.id, 'credential id')
      if (item.accept !== undefined && (item.accept !== true || query.length > 1 || !Array.isArray(item.reveal) || item.reveal.length)) {
        throw new Error('to agree to terms is a request of its own, for the whole credential')
      }
    }
    if (!Array.isArray(item.reveal)) throw new Error('reveal must be a list of JSON pointers')
    for (const pointer of item.reveal) {
      if (typeof pointer !== 'string' || !/^\/credentialSubject(\/[^/]+)+$/.test(pointer)) throw new Error(`can't ask for ${JSON.stringify(pointer)}: only for claims in /credentialSubject/`)
    }
  }
}
