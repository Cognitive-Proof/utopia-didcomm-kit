// A headless wallet: the holder's side, for scenarios and tests. It collects credentials and answers presentation
// requests over DIDComm v2, directly (the service must reach its port) or through a mediator.
//
// It has one holder did:key, which every credential is bound to. Before anything is disclosed, `onRequest` gets the
// reasons and the exact values; what is sent is what was asked for and nothing else.
import 'reflect-metadata'

import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import path from 'node:path'

import { Agent, type BaseRecord, ConsoleLogger, DidsModule, KeyDidResolver, Kms, LogLevel, PeerDidResolver, WebDidResolver } from '@credo-ts/core'
import {
  DidCommAutoAcceptCredential,
  DidCommAutoAcceptProof,
  DidCommCredentialEventTypes,
  DidCommCredentialState,
  type DidCommCredentialStateChangedEvent,
  DidCommCredentialV2Protocol,
  DidCommHttpOutboundTransport,
  DidCommMediatorPickupStrategy,
  DidCommModule,
  DidCommProofEventTypes,
  DidCommProofState,
  type DidCommProofStateChangedEvent,
  DidCommProofV2Protocol,
} from '@credo-ts/didcomm'
import { agentDependencies, DidCommHttpInboundTransport, NodeKeyManagementService } from '@credo-ts/node'

import {
  atPointer,
  type Credential,
  credentialTypeIds,
  deriveCredential,
  deriveWhole,
  issuerOf,
  MANDATORY_POINTERS,
  type Presentation,
  type QueryItem,
  reportText,
  type Signer,
  type Statement,
  signPresentation,
  verifyBaseCredential,
} from './credentials.js'
import { createDocumentLoader, didKeyDocument, fetchJson, type HostMap, type Json } from './documents.js'
import { FileDb } from './file-db.js'
import { type HolderSide, type OfferData, type PresentationRequestData, type PresenterSide, SdVcFormatService, SdVpFormatService } from './formats.js'
import { useRouteProofs } from './mediator-route.js'
import { MongoKeyStorage, MongoStorageModule, MongoStorageService } from './storage.js'

export type StoredCredential = { id: string; types: string[]; receivedAt: string; credential: Credential }
export type Disclosure = {
  type: string
  reason: string
  /** The stored credential that would answer, if there is one. */
  credentialId?: string
  /** What would be shown: pointer → value. */
  reveals: Record<string, unknown>
  /** Asked for, but not in the credential. */
  missing: string[]
}
export type RequestView = { connectionId: string; goal?: string; domain: string; disclosures: Disclosure[] }
export type OfferView = { connectionId: string; goal?: string; credential: Json }
/** A request to agree to terms. All of them are in `credential`: show every one, and ask. */
export type AcceptView = { connectionId: string; goal?: string; domain: string; reason: string; credentialId: string; credential: Json }
export type Outcome =
  | { type: 'received'; credential: StoredCredential; connectionId: string }
  | { type: 'presented'; request: RequestView; connectionId: string }
  | { type: 'accepted'; request: AcceptView; connectionId: string }
  | { type: 'declined'; what: 'offer' | 'request'; reason: string; connectionId: string }
  | { type: 'failed'; error: string; connectionId: string }

export type WalletOptions = {
  /** Where the wallet keeps its keys and credentials. */
  dir: string
  /** Encrypts the keys. Without it, a random one is made and kept beside them in `dir`. */
  walletKey?: string
  label?: string
  /** A single-use invitation from a Cognitive-Proof mediator. Needed once: the wallet stays enrolled. */
  mediatorInvitation?: string
  /** Direct (no mediator): the name services reach this machine by, and the port. Default 127.0.0.1, and a free port kept for later runs. */
  host?: string
  port?: number
  /** Published hosts served elsewhere, for local runs: { 'citizens.utopia-world.dev': 'http://localhost:4101' } */
  hosts?: HostMap
  /** JSON-LD contexts known beforehand. Others are fetched over https once, and kept. */
  contexts?: Record<string, unknown>
  /** Take this offer? Default no. */
  onOffer?: (offer: OfferView) => boolean | Promise<boolean>
  /** Answer this request? Default no. */
  onRequest?: (request: RequestView) => boolean | Promise<boolean>
  /** Agree to these terms? Default no, and never asked through onRequest: showing a credential isn't agreeing to it. */
  onAccept?: (request: AcceptView) => boolean | Promise<boolean>
  onOutcome?: (outcome: Outcome) => void
  logLevel?: LogLevel
}

export type Wallet = {
  /** The holder: every credential in this wallet is bound to it. */
  readonly did: string
  readonly credo: Agent
  readonly mediated: boolean
  /** Take an out-of-band invitation: returns the connection. What the service sends on it goes to onOffer and onRequest. */
  connect(invitationUrl: string): Promise<{ connectionId: string }>
  /** The next outcome on a connection (any connection, if none is given), including one that has already happened. */
  next(options?: { connectionId?: string; timeoutMs?: number }): Promise<Outcome>
  credentials(): Promise<StoredCredential[]>
  remove(id: string): Promise<void>
  /** What answering a query would disclose. */
  preview(query: QueryItem[]): Promise<Disclosure[]>
  /** Take back an agreement: a signed statement about the credential with this `id`, for whoever must know of it. */
  withdraw(id: string, on: { challenge: string; domain: string }): Promise<Presentation>
  shutdown(): Promise<void>
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer().once('error', reject).listen(0, () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolve(port))
    })
  })
}

/** Settings a wallet keeps between runs: its port (in its connections' DIDs), and its own key if none was given. */
function settings(dir: string): { port?: number; walletKey?: string } & { save(): void } {
  const file = path.join(dir, 'settings.json')
  const kept = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}
  return Object.defineProperty(kept, 'save', { enumerable: false, value: () => writeFileSync(file, JSON.stringify(kept), { mode: 0o600 }) })
}

export async function createWallet(options: WalletOptions): Promise<Wallet> {
  mkdirSync(options.dir, { recursive: true, mode: 0o700 })
  const db = new FileDb(options.dir)
  try {
    return await open(options, db)
  } catch (error) {
    db.close()
    throw error
  }
}

async function open(options: WalletOptions, db: FileDb): Promise<Wallet> {
  const kept = settings(options.dir)
  const walletKey = options.walletKey ?? (kept.walletKey ??= randomBytes(32).toString('base64url'))
  const storage = new MongoStorageService<BaseRecord>(db)

  const loader = createDocumentLoader({
    contexts: options.contexts,
    hosts: options.hosts,
    async fetchContext(url) {
      const id = `context:${url}`
      const known = await credo.genericRecords.findById(id)
      if (known) return known.content
      const context = await fetchJson(url, options.hosts)
      await credo.genericRecords.save({ id, content: context, tags: { kind: 'context' } })
      return context
    },
  })

  // ---- Credentials ----

  const credentials = async (): Promise<StoredCredential[]> => {
    const records = await credo.genericRecords.findAllByQuery({ kind: 'credential' })
    return records
      .map((r) => ({ id: r.id, types: r.content.types as string[], receivedAt: r.content.receivedAt as string, credential: r.content.credential as Credential }))
      .sort((a, b) => b.receivedAt.localeCompare(a.receivedAt))
  }
  /** The newest credential of a type that is still valid, or the very one that is asked for. */
  const pick = (all: StoredCredential[], { type, id }: Pick<QueryItem, 'type' | 'id'>) =>
    all.find((c) => c.types.includes(type) && (!id || c.credential.id === id) && !(Date.parse(String(c.credential.validUntil)) < Date.now()))

  const preview = async (query: QueryItem[]): Promise<Disclosure[]> => {
    const all = await credentials()
    return query.map(({ type, id, reason, reveal }) => {
      const found = pick(all, { type, id })
      const values = reveal.map((pointer) => [pointer, atPointer(found?.credential, pointer)] as const)
      return {
        type,
        reason,
        ...(found ? { credentialId: found.id } : {}),
        reveals: Object.fromEntries(values.filter(([, value]) => value !== undefined)),
        missing: values.filter(([, value]) => value === undefined).map(([pointer]) => pointer),
      }
    })
  }

  const holderSide: HolderSide = {
    request: ({ challenge, domain }) => signPresentation({ signer, challenge, domain, documentLoader: loader }),
    async store(credential, _request, offer: OfferData) {
      const { id: subject, ...claims } = credential.credentialSubject
      if (subject !== did) throw new Error('the credential is bound to another holder')
      const { proof: _proof, ...unsigned } = credential
      const offered = { ...unsigned, credentialSubject: claims }
      if (canonical(offered) !== canonical(offer.credential)) throw new Error('the credential is not the one offered')
      const checked = await verifyBaseCredential(credential, loader)
      if (!checked.verified) throw new Error(`the credential does not verify: ${checked.error}`)
      const record = await credo.genericRecords.save({
        content: { credential, types: credentialTypeIds(credential), receivedAt: new Date().toISOString() },
        tags: { kind: 'credential' },
      })
      return record.id
    },
  }
  // What the holder was shown for a request, by its challenge: that is what is sent, not something that came in since
  const shown = new Map<string, string[]>()
  const presenterSide: PresenterSide = {
    async present({ query, challenge, domain }: PresentationRequestData): Promise<Presentation> {
      const ids = shown.get(challenge)
      shown.delete(challenge)
      if (!ids) throw new Error('this request was not shown to the holder')
      const all = await credentials()
      const derived = []
      for (const [i, { type, reveal, accept }] of query.entries()) {
        const found = all.find((c) => c.id === ids[i])
        if (!found) throw new Error(`no ${type} in this wallet`)
        if (accept) return signPresentation({ credentials: [await deriveWhole(found.credential, loader)], statement: 'accept', signer, challenge, domain, documentLoader: loader })
        // Only what was asked for and is there. The mandatory fields come with every derived proof.
        const pointers = reveal.filter((p) => !MANDATORY_POINTERS.includes(p) && atPointer(found.credential, p) !== undefined)
        derived.push(await deriveCredential(found.credential, pointers, loader))
      }
      return signPresentation({ credentials: derived, signer, challenge, domain, documentLoader: loader })
    },
  }

  // ---- The Credo agent ----

  const enrolled = () => credo.didcomm.mediationRecipient.findDefaultMediator()
  // Decided before the agent exists: a wallet that has enrolled with a mediator stays behind it
  const mediated = Boolean(options.mediatorInvitation) || (await db.collection('didcomm_records').countDocuments({ type: 'MediationRecord' })) > 0
  const host = options.host ?? '127.0.0.1'
  if (!mediated) {
    kept.port = options.port ?? kept.port ?? (await freePort())
  }
  kept.save()

  const credo: Agent = new Agent({
    config: { logger: new ConsoleLogger(options.logLevel ?? LogLevel.Off), allowInsecureHttpUrls: true },
    dependencies: agentDependencies,
    modules: {
      storage: new MongoStorageModule(storage),
      kms: new Kms.KeyManagementModule({ backends: [new NodeKeyManagementService(new MongoKeyStorage(db, walletKey))] }),
      dids: new DidsModule({ resolvers: [new PeerDidResolver(), new KeyDidResolver(), new WebDidResolver()] }),
      didcomm: new DidCommModule({
        ...(mediated
          ? {
              transports: { outbound: [new DidCommHttpOutboundTransport()] },
              mediationRecipient: {
                mediationProtocolVersions: ['v2'],
                mediatorPickupStrategy: DidCommMediatorPickupStrategy.PickUpV4,
                mediatorPollingInterval: 1000,
              },
            }
          : {
              endpoints: [`http://${host}:${kept.port}/didcomm`],
              transports: {
                inbound: [new DidCommHttpInboundTransport({ port: kept.port!, path: '/didcomm' })],
                outbound: [new DidCommHttpOutboundTransport()],
              },
              mediationRecipient: false,
            }),
        didcommVersions: ['v1', 'v2'],
        connections: { autoAcceptConnections: true },
        credentials: {
          // An offer waits for onOffer (the format service never answers one by itself)
          autoAcceptCredentials: DidCommAutoAcceptCredential.ContentApproved,
          credentialProtocols: [new DidCommCredentialV2Protocol({ credentialFormats: [new SdVcFormatService({ holder: holderSide })] })],
        },
        proofs: {
          autoAcceptProofs: DidCommAutoAcceptProof.ContentApproved,
          proofProtocols: [new DidCommProofV2Protocol({ proofFormats: [new SdVpFormatService({ presenter: presenterSide })] })],
        },
        mediator: false,
      } as never),
    },
  }) as unknown as Agent

  // ---- What happened ----

  const waiting: { outcomes: Outcome[]; wake: Set<() => void> } = { outcomes: [], wake: new Set() }
  const happened = (outcome: Outcome) => {
    waiting.outcomes.push(outcome)
    options.onOutcome?.(outcome)
    for (const wake of [...waiting.wake]) wake()
  }
  const failed = (connectionId: string) => (error: unknown) => happened({ type: 'failed', error: (error as Error).message, connectionId })
  // Out-of-band 2.0 has no label: an invitation says what it's for
  const goalOf = async (connectionId: string) => (await credo.didcomm.connections.findById(connectionId))?.theirLabel ?? undefined
  const requests = new Map<string, Outcome>()

  credo.events.on<DidCommCredentialStateChangedEvent>(DidCommCredentialEventTypes.DidCommCredentialStateChanged, ({ payload }) => {
    const { id, state, connectionId = '', errorMessage } = payload.credentialExchangeRecord
    const act = async () => {
      if (state === DidCommCredentialState.OfferReceived) {
        const { offer } = (await credo.didcomm.credentials.getFormatData(id)) as { offer?: { utopiaSdVc?: OfferData } }
        const goal = await goalOf(connectionId)
        const view = { connectionId, ...(goal ? { goal } : {}), credential: offer!.utopiaSdVc!.credential }
        if (await (options.onOffer ?? (() => false))(view)) await credo.didcomm.credentials.acceptOffer({ credentialExchangeRecordId: id })
        else {
          await credo.didcomm.credentials.declineOffer({ credentialExchangeRecordId: id, sendProblemReport: true, problemReportDescription: 'Offer declined' })
          happened({ type: 'declined', what: 'offer', reason: 'declined', connectionId })
        }
      } else if (state === DidCommCredentialState.Done) {
        const recordId = payload.credentialExchangeRecord.credentials[0]?.credentialRecordId
        const credential = (await credentials()).find((c) => c.id === recordId)
        if (credential) happened({ type: 'received', credential, connectionId })
      } else if (state === DidCommCredentialState.Abandoned) throw new Error(errorMessage ? reportText(errorMessage) : 'the issuer gave up')
    }
    act().catch(failed(connectionId))
  })

  credo.events.on<DidCommProofStateChangedEvent>(DidCommProofEventTypes.ProofStateChanged, ({ payload }) => {
    const { id, state, connectionId = '', errorMessage } = payload.proofRecord
    const act = async () => {
      if (state === DidCommProofState.RequestReceived) {
        const { request } = (await credo.didcomm.proofs.getFormatData(id)) as { request?: { utopiaSdVp?: PresentationRequestData } }
        const { query, domain, challenge } = request!.utopiaSdVp!
        const goal = await goalOf(connectionId)
        const decline = async (reason: string) => {
          await credo.didcomm.proofs.declineRequest({ proofExchangeRecordId: id, sendProblemReport: true, problemReportDescription: reason })
          happened({ type: 'declined', what: 'request', reason, connectionId })
        }
        const answer = async (credentialIds: string[], outcome: Outcome) => {
          shown.set(challenge, credentialIds)
          requests.set(id, outcome)
          await credo.didcomm.proofs.acceptRequest({ proofExchangeRecordId: id })
        }
        if (query[0]!.accept) {
          const found = pick(await credentials(), query[0]!)
          if (!found) return decline(`no usable ${query[0]!.type} in this wallet`)
          const { proof: _proof, ...credential } = found.credential
          const view: AcceptView = { connectionId, ...(goal ? { goal } : {}), domain, reason: query[0]!.reason, credentialId: found.id, credential }
          if (!(await (options.onAccept ?? (() => false))(view))) return decline('Request declined')
          return answer([found.id], { type: 'accepted', request: view, connectionId })
        }
        const view: RequestView = { connectionId, ...(goal ? { goal } : {}), domain, disclosures: await preview(query) }
        const lacking = view.disclosures.find((d) => !d.credentialId)
        const agreed = await (options.onRequest ?? (() => false))(view)
        if (agreed && !lacking) return answer(view.disclosures.map((d) => d.credentialId!), { type: 'presented', request: view, connectionId })
        await decline(agreed && lacking ? `no usable ${lacking.type} in this wallet` : 'Request declined')
      } else if (state === DidCommProofState.Done) {
        const outcome = requests.get(id)
        requests.delete(id)
        if (outcome) happened(outcome)
      } else if (state === DidCommProofState.Abandoned) throw new Error(errorMessage ? reportText(errorMessage) : 'the verifier refused the presentation')
    }
    act().catch(failed(connectionId))
  })

  await credo.initialize()

  // The holder key: made once, in the wallet's key store, and used only through it
  let holder = await credo.genericRecords.findById('holder')
  if (!holder) {
    const { keyId, publicJwk } = await credo.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
    const { fingerprint } = Kms.PublicJwk.fromPublicJwk(publicJwk)
    holder = await credo.genericRecords.save({ id: 'holder', content: { keyId, did: `did:key:${fingerprint}` }, tags: { kind: 'holder' } })
  }
  const { keyId, did } = holder.content as { keyId: string; did: string }
  const expectedPublicJwk = Kms.PublicJwk.fromFingerprint(did.slice('did:key:'.length)).toJson()
  const signer: Signer = {
    algorithm: 'Ed25519',
    id: (didKeyDocument(did).authentication as string[])[0]!,
    sign: async ({ data }) => (await credo.kms.sign({ keyId, algorithm: 'EdDSA', data, expectedPublicJwk })).signature,
  }

  if (mediated) {
    if (!(await enrolled())) {
      const { connectionRecord: mediator } = await credo.didcomm.oob.receiveInvitationFromUrl(options.mediatorInvitation!, { label: options.label ?? 'utopia-wallet' })
      if (!mediator) throw new Error('the mediator invitation made no connection')
      // The mediator answers every control message on the same request, and requires return_route: all
      await credo.didcomm.connections.sendPing(mediator.id, { responseRequested: false, withReturnRouting: true })
      const mediation = await credo.didcomm.mediationRecipient.provision(mediator)
      if (mediation) await credo.didcomm.mediationRecipient.setDefaultMediator(mediation)
    }
    useRouteProofs(credo)
    await credo.didcomm.mediationRecipient.initiateMessagePickup(undefined, DidCommMediatorPickupStrategy.PickUpV4)
  }

  return {
    did,
    credo,
    mediated,
    credentials,
    preview,
    remove: (id) => credo.genericRecords.deleteById(id),
    async connect(invitationUrl) {
      const { connectionRecord } = await credo.didcomm.oob.receiveInvitationFromUrl(invitationUrl, { label: options.label ?? 'utopia-wallet' })
      if (!connectionRecord) throw new Error('the invitation made no connection')
      // Out-of-band 2.0 has no handshake: our first message is what makes the service's side of the connection
      await credo.didcomm.connections.sendPing(connectionRecord.id, { responseRequested: false })
      return { connectionId: connectionRecord.id }
    },
    next({ connectionId, timeoutMs = 60_000 } = {}) {
      return new Promise((resolve, reject) => {
        const look = () => {
          const at = waiting.outcomes.findIndex((o) => !connectionId || o.connectionId === connectionId)
          if (at < 0) return false
          clearTimeout(timer)
          waiting.wake.delete(look)
          resolve(waiting.outcomes.splice(at, 1)[0]!)
          return true
        }
        const timer = setTimeout(() => {
          waiting.wake.delete(look)
          reject(new Error(`nothing from the service after ${timeoutMs / 1000} s`))
        }, timeoutMs)
        if (!look()) waiting.wake.add(look)
      })
    },
    async withdraw(id, { challenge, domain }) {
      const found = (await credentials()).find((c) => c.credential.id === id)
      if (!found) throw new Error(`no ${id} in this wallet`)
      const statement: Statement = 'withdraw'
      return signPresentation({ credentials: [await deriveWhole(found.credential, loader)], statement, signer, challenge, domain, documentLoader: loader })
    },
    async shutdown() {
      await credo.shutdown()
      db.close()
    },
  }
}

/** JSON with sorted keys, to compare documents whatever order their keys came in. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v))
}

export { credentialTypeIds, issuerOf }
