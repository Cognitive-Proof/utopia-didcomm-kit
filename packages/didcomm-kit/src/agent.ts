// A service's side: an issuer and verifier over DIDComm v2, on the service's own Express app.
//
// Someone asks for a card, or to log in → an out-of-band 2.0 invitation (a QR code). The wallet takes it: its first
// message makes the connection → the offer or the presentation request goes out on it → the wallet answers.
//
// Each exchange is a document in `didcomm_exchanges`, and Credo's own records and keys are in the same database, so
// an exchange carries on after a restart, on any instance. What a service does about an exchange (its handlers) can't
// be in the database: handlers are registered at startup, by the exchange's kind.
import 'reflect-metadata'

import { randomUUID } from 'node:crypto'

import {
  Agent,
  type BaseRecord,
  DidsModule,
  KeyDidResolver,
  Kms,
  LogLevel,
  PeerDidResolver,
  WebDidResolver,
} from '@credo-ts/core'
import {
  DidCommAutoAcceptCredential,
  DidCommAutoAcceptProof,
  DidCommConnectionEventTypes,
  type DidCommConnectionStateChangedEvent,
  DidCommCredentialEventTypes,
  DidCommCredentialProblemReportReason,
  DidCommCredentialState,
  type DidCommCredentialStateChangedEvent,
  DidCommCredentialV2ProblemReportMessage,
  DidCommCredentialV2Protocol,
  DidCommHttpOutboundTransport,
  DidCommModule,
  DidCommProofEventTypes,
  DidCommProofState,
  type DidCommProofStateChangedEvent,
  DidCommProofV2Protocol,
  DidCommWsOutboundTransport,
} from '@credo-ts/didcomm'
import { agentDependencies, DidCommHttpInboundTransport, NodeKeyManagementService } from '@credo-ts/node'
import jsonld from 'jsonld'

import {
  type Credential,
  credentialsOf,
  credentialTypeIds,
  errorText,
  type Presentation,
  type QueryItem,
  reportText,
  signCredential,
  signPublicCredential,
  verifyHolder,
} from './credentials.js'
import type { Db } from './db.js'
import { createDocumentLoader, type DocumentLoader, type HostMap, type Json } from './documents.js'
import { purge } from './forget.js'
import { checkQuery, type FormatNames, type IssuerSide, SdVcFormatService, SdVpFormatService, type VerifierSide } from './formats.js'
import { Hold } from './hold.js'
import { type IssuerOptions, loadIdentity } from './identity.js'
import { createLogger } from './log.js'
import { MongoKeyStorage, MongoStorageModule, MongoStorageService } from './storage.js'

/** How long a presentation request can be answered. */
export const CHALLENGE_TTL_MS = 10 * 60_000
const LEASE_MS = 60_000
const DEFAULT_KIND = 'default'

export type OfferState = 'connected' | 'offered' | 'issued' | 'declined' | 'failed'
export type StateEvent = {
  id: string
  kind: string
  state: OfferState
  connectionId?: string
  /** The did:key the credential is bound to, once issued. */
  holder?: string
  error?: string
}
export type PresentationResult =
  | { id: string; kind: string; presentation: Presentation; holder: string; challenge: string; domain: string; connectionId: string; declined?: undefined }
  /** `error` says why when it wasn't the holder's choice: expired, or a presentation that didn't match the request. */
  | { id: string; kind: string; declined: true; error?: string; connectionId?: string }
export type StateHandler = (event: StateEvent) => unknown
export type ResultHandler = (result: PresentationResult) => unknown

export type AgentOptions = {
  /** The service's Express app. The agent adds POST /didcomm and GET /.well-known/did.json: mount it before any body parser. */
  app: any
  /** Where wallets reach the service, e.g. https://citizens.utopia-world.dev */
  publicUrl: string
  /** The service's MongoDB database (a `Db` from the mongodb driver). */
  db: Db
  /** Encrypts the agent's DIDComm keys in the database: 16 characters or more. */
  walletKey: string
  /** The service's name, as wallets show it. */
  label: string
  /** The credential types' JSON-LD contexts, by URL. No others are used. */
  contexts: Record<string, unknown>
  /** An issuer's signing key and certificates. Without it the agent only asks for presentations. */
  issuer?: IssuerOptions
  /** Handlers by exchange kind, so that they are there after a restart. */
  onState?: Record<string, StateHandler>
  onResult?: Record<string, ResultHandler>
  /** Called with the complete credential just before it is signed; throw to refuse. For the `full` SHACL shape. */
  checkCredential?: (credential: Json) => unknown
  /** Published hosts served elsewhere, for local runs: { 'hospital.utopia-world.dev': 'http://localhost:4103' } */
  hosts?: HostMap
  /**
   * The names offers and requests go out with. Default 'cognitive-proof'; 'utopia' while there are wallets that only
   * know the names before 0.2. Both are always understood, and answers use the names the other side started with.
   */
  formatNames?: FormatNames
  /** Default Warn. From Info up, no message contents are logged; Debug and below log them. */
  logLevel?: LogLevel
}

type Common = {
  /** Which registered handler follows the exchange. Default 'default'. */
  kind?: string
  /** Use an open connection: no invitation. */
  connectionId?: string
  /** What the invitation says it's for. */
  goal?: string
}
export type OfferOptions = Common & {
  /** The credential, unsigned and with no credentialSubject.id: the wallet's holder DID goes there. */
  credential: Json
  /** Only issue to this did:key (e.g. the holder of a presentation just checked). */
  holder?: string
  /** A handler for this exchange only. Lost on a restart, when the one registered for `kind` takes over. */
  onState?: StateHandler
}
export type RequestOptions = Common & {
  query: QueryItem[]
  /** The verifier's host name, which the holder signs. */
  domain: string
  /** As onState of offerCredential. */
  onResult?: ResultHandler
}

type State = 'invited' | OfferState | 'requested' | 'presented'
export type Exchange = {
  _id: string
  type: 'offer' | 'request'
  kind: string
  state: State
  /** Every state reached, so each is reported once. */
  notified: State[]
  challenge: string
  domain: string
  payload?: { credential: Json } | { query: QueryItem[] }
  boundTo?: string
  holder?: string
  error?: string
  outOfBandId?: string
  connectionId?: string
  credoId?: string
  lease?: Date
  /** Still needs something from this agent (to be sent, or reported). */
  open: boolean
  /** Being deleted: nothing happens in it any more. */
  forgetting?: true
  expiresAt?: Date
  createdAt: Date
  updatedAt: Date
}

const LIVE = { forgetting: { $ne: true } }
const FINAL: State[] = ['issued', 'declined', 'failed', 'presented']
// What a state can follow. 'failed' can follow 'issued': the wallet refused what it received.
const BEFORE: Record<State, State[]> = {
  invited: [],
  connected: ['invited'],
  offered: ['connected'],
  requested: ['connected'],
  issued: ['connected', 'offered'],
  presented: ['connected', 'requested'],
  declined: ['invited', 'connected', 'offered', 'requested'],
  failed: ['invited', 'connected', 'offered', 'requested', 'issued'],
}

export type KitAgent = {
  readonly did: string
  readonly didDocument: Json
  /** Contexts, the agent's own DID, did:key and did:web; nothing else. */
  readonly documentLoader: DocumentLoader
  /** The Credo agent, for what the kit doesn't cover. */
  readonly credo: Agent
  offerCredential(options: OfferOptions & { connectionId: string }): Promise<{ id: string; invitationUrl?: undefined }>
  offerCredential(options: OfferOptions & { connectionId?: undefined }): Promise<{ id: string; invitationUrl: string }>
  requestPresentation(options: RequestOptions & { connectionId: string }): Promise<{ id: string; challenge: string; expiresAt: Date; invitationUrl?: undefined }>
  requestPresentation(options: RequestOptions & { connectionId?: undefined }): Promise<{ id: string; challenge: string; expiresAt: Date; invitationUrl: string }>
  /** Register a handler by kind; do it at startup. Reports what a restart left unreported. */
  onState(kind: string, handler: StateHandler): void
  onResult(kind: string, handler: ResultHandler): void
  /** Where an exchange is. */
  getExchange(id: string): Promise<{ id: string; kind: string; state: State; error?: string; expiresAt?: Date } | null>
  /**
   * Delete everything kept for an exchange, whatever its state: its document, Credo's records and messages and, unless
   * another exchange uses it, its connection with the invitation, DIDs and keys. Nothing happens for an unknown id. Can
   * be called in a handler, as the last thing it does: the wallet still gets its answer.
   */
  forget(id: string): Promise<void>
  /** Forget the exchanges in which nothing has happened since `date`, finished or not. Returns how many. */
  forgetOlderThan(date: Date): Promise<number>
  /** Sign a public credential (such as a status list) with the issuer key: ecdsa-rdfc-2019. */
  sign(credential: Json): Promise<Credential>
  /** Carry on with exchanges that stopped halfway. Runs at startup and as messages arrive. */
  resume(): Promise<void>
  /** Resolves once the work started by messages is done. */
  whenIdle(): Promise<void>
  shutdown(): Promise<void>
}

/** Thrown while Credo handles a credential request: Credo sends the wallet the report. */
class IssuanceRefused extends Error {
  readonly problemReport: DidCommCredentialV2ProblemReportMessage
  constructor(message: string) {
    super(message)
    this.problemReport = new DidCommCredentialV2ProblemReportMessage({
      description: { en: message, code: DidCommCredentialProblemReportReason.IssuanceAbandoned },
    })
  }
}

export async function createAgent(options: AgentOptions): Promise<KitAgent> {
  const publicUrl = options.publicUrl.replace(/\/$/, '')
  const identity = await loadIdentity(publicUrl, options.issuer)
  const documentLoader = createDocumentLoader({ contexts: options.contexts, didDocuments: { [identity.did]: identity.didDocument }, hosts: options.hosts })
  const hold = new Hold()
  const exchanges = options.db.collection('didcomm_exchanges')
  await exchanges.createIndex({ outOfBandId: 1 })
  await exchanges.createIndex({ credoId: 1 })
  await exchanges.createIndex({ open: 1, updatedAt: 1 })
  await exchanges.createIndex({ updatedAt: 1 })
  await exchanges.createIndex({ forgetting: 1 }, { sparse: true })

  const stateHandlers = new Map(Object.entries(options.onState ?? {}))
  const resultHandlers = new Map(Object.entries(options.onResult ?? {}))
  // Handlers given with an exchange, by its id
  const ownHandlers = new Map<string, StateHandler | ResultHandler>()

  // ---- The exchange documents ----

  const find = (filter: Record<string, unknown>): Promise<Exchange | null> => exchanges.findOne({ ...filter, ...LIVE })

  /** Move an exchange on, once: false if it had already moved past. */
  async function moveTo(exchange: Pick<Exchange, '_id'>, state: State, extra: Partial<Exchange> = {}) {
    const result = await exchanges.updateOne(
      { _id: exchange._id, state: { $in: BEFORE[state] }, ...LIVE },
      { $set: { ...extra, state, open: true, updatedAt: new Date() }, ...(FINAL.includes(state) ? { $unset: { payload: '' } } : {}) },
    )
    if (result.modifiedCount === 0) return false
    report(exchange._id, state)
    return true
  }

  // Reports are made one at a time per exchange, in order
  const queues = new Map<string, Promise<unknown>>()
  function report(id: string, state: State) {
    hold.track(() => {
      const next = (queues.get(id) ?? Promise.resolve()).catch(() => undefined).then(() => deliver(id, state))
      queues.set(id, next)
      return next.finally(() => queues.get(id) === next && queues.delete(id))
    })
  }

  /** Tell the service about a state. At least once: a handler that throws is called again by resume(). */
  async function deliver(id: string, state: State) {
    const now = new Date()
    const claimed = await exchanges.updateOne(
      { _id: id, ...LIVE, notified: { $ne: state }, $or: [{ lease: { $exists: false } }, { lease: { $lt: now } }] },
      { $set: { lease: new Date(now.getTime() + LEASE_MS) } },
    )
    if (claimed.modifiedCount === 0) return
    const exchange = await find({ _id: id })
    if (!exchange) return
    const event = exchange.type === 'offer' ? stateEvent(exchange, state) : await resultOf(exchange, state)
    const handler = ownHandlers.get(id) ?? (exchange.type === 'offer' ? stateHandlers : resultHandlers).get(exchange.kind)
    try {
      if (event) {
        if (!handler) {
          console.warn(`didcomm: no handler for ${exchange.type}s of kind "${exchange.kind}" yet`)
          await exchanges.updateOne({ _id: id }, { $unset: { lease: '' } })
          return
        }
        await (handler as (event: unknown) => unknown)(event)
      }
    } catch (error) {
      await exchanges.updateOne({ _id: id }, { $unset: { lease: '' } })
      throw error
    }
    const final = FINAL.includes(state)
    await exchanges.updateOne({ _id: id }, { $addToSet: { notified: state }, $unset: { lease: '' } })
    // Nothing more to do for it, unless it has moved on meanwhile or is still to be sent
    if (state !== 'connected') await exchanges.updateOne({ _id: id, state }, { $set: { open: false } })
    if (final && exchange.type === 'request') await dropCopies(exchange)
    if (final && state !== 'issued') ownHandlers.delete(id)
  }

  const stateEvent = (exchange: Exchange, state: State): StateEvent | undefined =>
    state === 'invited'
      ? undefined
      : {
          id: exchange._id,
          kind: exchange.kind,
          state: state as OfferState,
          ...(exchange.connectionId ? { connectionId: exchange.connectionId } : {}),
          ...(exchange.holder && state === 'issued' ? { holder: exchange.holder } : {}),
          ...(exchange.error && FINAL.includes(state) ? { error: exchange.error } : {}),
        }

  async function resultOf(exchange: Exchange, state: State): Promise<PresentationResult | undefined> {
    const { _id: id, kind, connectionId, error } = exchange
    if (state === 'declined' || state === 'failed') return { id, kind, declined: true, ...(error ? { error } : {}), ...(connectionId ? { connectionId } : {}) }
    if (state !== 'presented') return undefined
    const data = await credo.didcomm.proofs.getFormatData(exchange.credoId!)
    const presentation = (data.presentation as { sdVp?: Presentation } | undefined)?.sdVp
    if (!presentation) throw new Error(`the presentation for ${id} is gone`)
    return { id, kind, presentation, holder: exchange.holder!, challenge: exchange.challenge, domain: exchange.domain, connectionId: connectionId! }
  }

  /** Drop Credo's copies of what was exchanged: a service keeps only what it chooses to. */
  async function dropCopies(exchange: Exchange) {
    if (!exchange.credoId) return
    const api = exchange.type === 'offer' ? credo.didcomm.credentials : credo.didcomm.proofs
    await api.deleteById(exchange.credoId, { deleteAssociatedDidCommMessages: true } as never).catch(() => undefined)
  }

  async function forget(id: string) {
    // Marked first: a restart before the end finishes it, in resume()
    const marked = await exchanges.updateOne({ _id: id }, { $set: { forgetting: true, updatedAt: new Date() }, $unset: { payload: '' } })
    if (marked.matchedCount) await finishForgetting(await exchanges.findOne({ _id: id }))
  }
  async function finishForgetting(exchange: Exchange | null) {
    if (!exchange) return
    // The answer to the wallet's last message still needs the connection and its keys
    await hold.whenHandled()
    await purge(credo, storage, exchange, async (connectionId) => (await exchanges.countDocuments({ connectionId, _id: { $ne: exchange._id }, ...LIVE }, { limit: 1 })) > 0)
    await exchanges.deleteOne({ _id: exchange._id })
    ownHandlers.delete(exchange._id)
  }

  // ---- What the format services ask ----

  const byCredoId = async (id: string) => {
    const exchange = await find({ credoId: id })
    if (!exchange) throw new Error('no such exchange')
    return exchange
  }
  const attachRecord = async (exchangeId: string, credoId: string) => {
    const attached = await exchanges.updateOne({ _id: exchangeId, ...LIVE }, { $set: { credoId } })
    if (!attached.matchedCount) throw new Error('the exchange was forgotten')
  }
  const issuerSide: IssuerSide = {
    offering: (exchangeId, record) => attachRecord(exchangeId, record.id),
    async checkRequest(record, request) {
      const exchange = await byCredoId(record.id)
      await refusing(exchange, async () => {
        if (FINAL.includes(exchange.state)) throw new Error('this offer is closed')
        const checked = await verifyHolder(request, { challenge: exchange.challenge, domain: exchange.domain, documentLoader })
        if (!checked.verified) throw new Error(`the credential request does not check out: ${checked.error}`)
        if (exchange.boundTo && checked.holder !== exchange.boundTo) throw new Error('this credential is for another holder')
        if (credentialsOf(request).length) throw new Error('a credential request carries no credentials')
        await exchanges.updateOne({ _id: exchange._id }, { $set: { holder: checked.holder } })
      })
    },
    async issue(record, request, offer) {
      const exchange = await byCredoId(record.id)
      return refusing(exchange, async () => {
        const { id: _none, ...subject } = offer.credential.credentialSubject as Json
        const credential = { ...offer.credential, credentialSubject: { id: exchange.holder ?? request.holder, ...subject } }
        await options.checkCredential?.(credential)
        return signCredential(credential, { signer: identity.signer!, documentLoader })
      })
    },
  }
  /** An issuing step that, when it fails, ends the exchange and tells the wallet. */
  async function refusing<T>(exchange: Exchange, step: () => Promise<T>): Promise<T> {
    try {
      return await step()
    } catch (error) {
      await moveTo(exchange, 'failed', { error: errorText(error) })
      throw new IssuanceRefused(errorText(error))
    }
  }
  const verifierSide: VerifierSide = {
    requesting: (exchangeId, record) => attachRecord(exchangeId, record.id),
    async check(record, presentation) {
      const exchange = await byCredoId(record.id)
      try {
        if (FINAL.includes(exchange.state)) throw new Error('this request is closed')
        if (exchange.expiresAt! < new Date()) throw new Error('the request has expired')
        const checked = await verifyHolder(presentation, { challenge: exchange.challenge, domain: exchange.domain, documentLoader })
        if (!checked.verified) throw new Error(`the presentation does not check out: ${checked.error}`)
        const credentials = credentialsOf(presentation)
        const { query } = exchange.payload as { query: QueryItem[] }
        const types = credentials.flatMap(credentialTypeIds)
        for (const { type, id } of query) {
          if (!types.includes(type)) throw new Error(`the presentation has no ${type}`)
          if (id && !credentials.some((c) => c.id === id && credentialTypeIds(c).includes(type))) throw new Error(`the presentation has no ${id}`)
        }
        // Showing something isn't agreeing to it, nor the other way round
        if (checked.statement !== (query[0]!.accept ? 'accept' : undefined)) throw new Error(query[0]!.accept ? 'the presentation accepts nothing' : 'the presentation states more than was asked for')
        if (credentials.length > query.length) throw new Error('the presentation has more than was asked for')
        await exchanges.updateOne({ _id: exchange._id }, { $set: { holder: checked.holder } })
      } catch (error) {
        // Credo answers with a problem report
        await moveTo(exchange, 'failed', { error: errorText(error) })
        throw error
      }
    },
  }

  // ---- The Credo agent ----

  const storage = new MongoStorageService<BaseRecord>(options.db)
  await storage.createIndexes()
  const credo: Agent = new Agent({
    config: { logger: createLogger(options.logLevel ?? LogLevel.Warn), allowInsecureHttpUrls: publicUrl.startsWith('http://') },
    dependencies: agentDependencies,
    modules: {
      storage: new MongoStorageModule(storage),
      kms: new Kms.KeyManagementModule({ backends: [new NodeKeyManagementService(new MongoKeyStorage(options.db, options.walletKey))] }),
      dids: new DidsModule({ resolvers: [new PeerDidResolver(), new KeyDidResolver(), new WebDidResolver()] }),
      didcomm: new DidCommModule({
        endpoints: [`${publicUrl}/didcomm`],
        didcommVersions: ['v2'],
        transports: {
          // On the service's app: no port of its own
          inbound: [new DidCommHttpInboundTransport({ app: hold.markingHandled(options.app), path: '/didcomm' })],
          // Wallets usually sit behind a mediator, reached over https or wss
          outbound: [new DidCommHttpOutboundTransport(), new DidCommWsOutboundTransport()],
        },
        // Out-of-band 2.0 has no handshake: the connection is made when the wallet's first message arrives
        connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
        credentials: {
          autoAcceptCredentials: DidCommAutoAcceptCredential.ContentApproved,
          credentialProtocols: [new DidCommCredentialV2Protocol({ credentialFormats: [new SdVcFormatService({ issuer: issuerSide, formatNames: options.formatNames })] })],
        },
        proofs: {
          autoAcceptProofs: DidCommAutoAcceptProof.ContentApproved,
          proofProtocols: [new DidCommProofV2Protocol({ proofFormats: [new SdVpFormatService({ verifier: verifierSide, formatNames: options.formatNames })] })],
        },
        mediator: false,
        mediationRecipient: false,
      }),
    },
  }) as unknown as Agent

  // The wallet took an invitation: send what the invitation was for
  credo.events.on<DidCommConnectionStateChangedEvent>(DidCommConnectionEventTypes.DidCommConnectionStateChanged, ({ payload }) =>
    hold.track(async () => {
      const { id: connectionId, outOfBandId, isReady } = payload.connectionRecord
      if (!outOfBandId || !isReady) return
      const exchange = await find({ outOfBandId, state: 'invited' })
      // Only the first wallet gets it, once
      if (exchange && (await moveTo(exchange, 'connected', { connectionId }))) await send(exchange._id)
    }),
  )

  credo.events.on<DidCommCredentialStateChangedEvent>(DidCommCredentialEventTypes.DidCommCredentialStateChanged, ({ payload }) =>
    hold.track(async () => {
      const { id, state, errorMessage } = payload.credentialExchangeRecord
      if (state !== DidCommCredentialState.CredentialIssued && state !== DidCommCredentialState.Done && state !== DidCommCredentialState.Abandoned) return
      const exchange = await find({ credoId: id })
      if (!exchange) return
      if (state === DidCommCredentialState.Abandoned) {
        // A wallet that declines the offer sends a problem report: issuance-abandoned
        const declined = exchange.state !== 'issued' && /declined|issuance-abandoned/.test(errorMessage ?? '')
        await moveTo(exchange, declined ? 'declined' : 'failed', errorMessage && !declined ? { error: reportText(errorMessage) } : {})
      } else await moveTo(exchange, 'issued')
      // The wallet has it: the credential's data needn't stay in Credo's records
      if (state !== DidCommCredentialState.CredentialIssued) await dropCopies(exchange)
    }),
  )

  credo.events.on<DidCommProofStateChangedEvent>(DidCommProofEventTypes.ProofStateChanged, ({ payload }) =>
    hold.track(async () => {
      const { id, state, errorMessage } = payload.proofRecord
      if (state !== DidCommProofState.Done && state !== DidCommProofState.Abandoned) return
      const exchange = await find({ credoId: id })
      if (!exchange) return
      if (state === DidCommProofState.Done) await moveTo(exchange, 'presented')
      else await moveTo(exchange, 'declined', errorMessage && !/declined/i.test(errorMessage) ? { error: reportText(errorMessage) } : {})
    }),
  )

  /** Send an exchange's offer or request on its connection. */
  async function send(id: string) {
    const now = new Date()
    const claimed = await exchanges.updateOne(
      { _id: id, ...LIVE, state: 'connected', sending: { $not: { $gt: new Date(now.getTime() - LEASE_MS) } } },
      { $set: { sending: now } },
    )
    if (claimed.modifiedCount === 0) return
    const exchange = await find({ _id: id })
    if (!exchange) return
    const { challenge, domain, connectionId } = exchange
    try {
      if (exchange.expiresAt && exchange.expiresAt < now) throw new Error('the request has expired')
      if (exchange.type === 'offer') {
        const { credential } = exchange.payload as { credential: Json }
        await credo.didcomm.credentials.offerCredential({
          connectionId: connectionId!,
          protocolVersion: 'v2',
          credentialFormats: { sdVc: { exchangeId: id, credential, challenge, domain } } as never,
        })
        await moveTo(exchange, 'offered')
      } else {
        const { query } = exchange.payload as { query: QueryItem[] }
        await credo.didcomm.proofs.requestProof({
          connectionId: connectionId!,
          protocolVersion: 'v2',
          proofFormats: { sdVp: { exchangeId: id, query, challenge, domain } } as never,
        })
        await moveTo(exchange, 'requested')
      }
    } catch (error) {
      console.error(`didcomm: could not send ${exchange.type} ${id}: ${errorText(error)}`)
      await moveTo(exchange, 'failed', { error: errorText(error) })
    }
  }

  async function start(exchange: Pick<Exchange, 'type' | 'domain' | 'payload' | 'boundTo' | 'expiresAt'>, common: Common, own?: StateHandler | ResultHandler) {
    const id = randomUUID()
    const now = new Date()
    const { connectionId } = common
    if (connectionId) (await credo.didcomm.connections.getById(connectionId)).assertReady()
    const invitation = connectionId
      ? undefined
      : await credo.didcomm.oob.createInvitation({
          didCommVersion: 'v2',
          multiUseInvitation: false,
          label: options.label,
          goal: common.goal ?? (exchange.type === 'offer' ? `Receive a credential from ${options.label}` : `Show a credential to ${options.label}`),
          goalCode: exchange.type === 'offer' ? 'issue-vc' : 'request-proof',
        })
    const doc: Exchange = {
      _id: id,
      kind: common.kind ?? DEFAULT_KIND,
      state: connectionId ? 'connected' : 'invited',
      notified: connectionId ? ['connected'] : [],
      challenge: randomUUID(),
      open: Boolean(connectionId),
      createdAt: now,
      updatedAt: now,
      ...Object.fromEntries(Object.entries({ ...exchange, connectionId, outOfBandId: invitation?.id }).filter(([, v]) => v !== undefined)),
    } as unknown as Exchange
    if (own) ownHandlers.set(id, own)
    await exchanges.insertOne(doc)
    if (!invitation) {
      await send(id)
      return { doc }
    }
    const message = invitation.outOfBandInvitation.v2Invitation ?? invitation.outOfBandInvitation
    return { doc, invitationUrl: message.toUrl({ domain: `${publicUrl}/invite` }) }
  }

  async function resume() {
    const stale = new Date(Date.now() - LEASE_MS)
    const forgetting: Exchange[] = await exchanges.find({ forgetting: true, updatedAt: { $lt: stale } }).limit(100).toArray()
    for (const exchange of forgetting) hold.track(() => finishForgetting(exchange))
    const open: Exchange[] = await exchanges.find({ open: true, ...LIVE }).sort({ updatedAt: 1 }).limit(100).toArray()
    for (const exchange of open) {
      if (exchange.state === 'connected' && exchange.updatedAt < stale) hold.track(() => send(exchange._id))
      if (!exchange.notified.includes(exchange.state)) report(exchange._id, exchange.state)
    }
  }

  let resumedAt = Date.now()
  options.app.use('/didcomm', hold.middleware)
  options.app.use('/didcomm', (_req: unknown, _res: unknown, next: () => void) => {
    if (Date.now() - resumedAt > LEASE_MS) {
      resumedAt = Date.now()
      hold.track(resume)
    }
    next()
  })
  await credo.initialize()
  options.app.get('/.well-known/did.json', (_req: unknown, res: any) => {
    res.type('application/did+json').set('Cache-Control', 'public, max-age=300').set('Access-Control-Allow-Origin', '*')
    res.send(JSON.stringify(identity.didDocument))
  })

  const agent = {
    did: identity.did,
    didDocument: identity.didDocument,
    documentLoader,
    credo,
    async offerCredential({ credential, holder, onState, ...common }: OfferOptions) {
      if (!identity.signer) throw new Error('this agent has no issuer key')
      if ((credential.credentialSubject as Json | undefined)?.id !== undefined) throw new Error('credentialSubject.id is the wallet’s to give: leave it out')
      if (credential.issuer !== identity.did) throw new Error(`the credential's issuer must be ${identity.did}`)
      // Now rather than when the wallet asks: an undefined or redefined term can't be signed
      await jsonld.expand(credential, { documentLoader, safe: true }).catch((error: unknown) => {
        throw new Error(`the credential is not valid JSON-LD: ${errorText(error)}`)
      })
      const domain = new URL(publicUrl).host
      const { doc, invitationUrl } = await start({ type: 'offer', domain, payload: { credential }, boundTo: holder }, common, onState)
      return { id: doc._id, ...(invitationUrl ? { invitationUrl } : {}) }
    },
    async requestPresentation({ query, domain, onResult, ...common }: RequestOptions) {
      checkQuery(query)
      if (!domain) throw new Error('domain is required')
      const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS)
      const { doc, invitationUrl } = await start({ type: 'request', domain, payload: { query }, expiresAt }, common, onResult)
      return { id: doc._id, challenge: doc.challenge, expiresAt, ...(invitationUrl ? { invitationUrl } : {}) }
    },
    onState(kind: string, handler: StateHandler) {
      stateHandlers.set(kind, handler)
      hold.track(resume)
    },
    onResult(kind: string, handler: ResultHandler) {
      resultHandlers.set(kind, handler)
      hold.track(resume)
    },
    async getExchange(id: string) {
      const exchange = await find({ _id: id })
      if (!exchange) return null
      const { kind, state, error, expiresAt } = exchange
      return { id, kind, state, ...(error ? { error } : {}), ...(expiresAt ? { expiresAt } : {}) }
    },
    // Tracked, so that a /didcomm answer waits for it even if the handler doesn't
    forget: (id: string) => hold.run(() => forget(id)),
    async forgetOlderThan(date: Date) {
      if (!(date instanceof Date) || Number.isNaN(date.getTime())) throw new Error('forgetOlderThan needs a date')
      let count = 0
      for (;;) {
        const old: Exchange[] = await exchanges.find({ updatedAt: { $lt: date }, ...LIVE }).limit(100).toArray()
        if (!old.length) return count
        for (const { _id } of old) await hold.run(() => forget(_id))
        count += old.length
      }
    },
    async sign(credential: Json) {
      if (!identity.signer) throw new Error('this agent has no issuer key')
      return signPublicCredential(credential, { signer: identity.signer, documentLoader })
    },
    resume,
    whenIdle: () => hold.whenIdle(),
    async shutdown() {
      await hold.whenIdle()
      await credo.shutdown()
    },
  }
  await resume()
  return agent as unknown as KitAgent
}
