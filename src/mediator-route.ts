// Registering a connection's DID with a Cognitive-Proof DIDComm mediator (Cognitive-Proof/didcomm-mediator-durable-
// object), for a Credo agent that is the mediator's client.
//
// Credo's Coordinate Mediation 2.0 client registers did:key entries for a new connection; this mediator keeps routes
// for did:peer DIDs only, and a DID other than the controller (the DID the agent enrolled with) needs proof first: the
// mediator answers its keylist-update with a challenge, and the agent sends it again with a `proof`, a DIDComm v2
// message authcrypted by the new DID to the mediator (type https://cognitive-proof.org/route-proof/1.0/add, body
// { controller, nonce }). Credo drops the `challenge` field when it parses the answer, so these two messages are sent
// and read here, packed with Credo's own DIDComm v2 envelope code.
//
// The mediator also answers every control message on the same request and refuses one without return_route: all.
// Credo's Pickup 4.0 messages-received (the acknowledgement of a delivery) doesn't ask for it, so the mediator would
// drop the acknowledgement and deliver the same messages again on every poll.
//
// useRouteProofs(agent) does both: acknowledgements ask for return routing, and it puts route proofs in place of Credo's own registration of a new connection DID (which sends the short
// form of a did:peer:4, which the mediator can't resolve, and throws when the mediator doesn't confirm it).
import {
  type Agent,
  didDocumentToNumAlgo4Did,
  type DidDocument,
  getPublicJwkFromVerificationMethod,
  isShortFormDidPeer4,
  Kms,
} from '@credo-ts/core'
import {
  type DidCommV2EncryptedMessage,
  type DidCommMessage,
  DidCommMessagePickupV4Protocol,
  DidCommRoutingService,
  ReturnRouteTypes,
  DidCommV2EnvelopeService,
  type DidCommV2KeyAgreementJwk,
  type DidCommV2PlaintextMessage,
} from '@credo-ts/didcomm'

const CM = 'https://didcomm.org/coordinate-mediation/2.0/'
const ROUTE_PROOF = 'https://cognitive-proof.org/route-proof/1.0/add'

type AnyAgent = Agent<{ didcomm: never }> | Agent
const absolute = (did: string, id: string) => (id.startsWith('#') ? did + id : id)

/** The long form of a did:peer:4 (the form the mediator resolves); any other DID as it is. */
async function routable(agent: AnyAgent, did: string) {
  if (!isShortFormDidPeer4(did)) return did
  const { didDocument } = await agent.dids.resolveCreatedDidDocumentWithKeys(did)
  return didDocumentToNumAlgo4Did(didDocument).longFormDid
}

/** One of our DIDs' key agreement key, with its KMS key id. `did` is how the key's DID URL is written. */
async function ownKeyAgreement(agent: AnyAgent, recordDid: string, did: string) {
  const { didDocument, keys } = await agent.dids.resolveCreatedDidDocumentWithKeys(recordDid)
  for (const ref of didDocument.keyAgreement ?? []) {
    const vm = typeof ref === 'string' ? didDocument.dereferenceVerificationMethod(ref) : ref
    const jwk = getPublicJwkFromVerificationMethod(vm)
    if (!jwk.is(Kms.X25519PublicJwk)) continue
    const key = keys?.find((k) => vm.id.endsWith(k.didDocumentRelativeKeyId))
    if (!key) continue
    jwk.keyId = key.kmsKeyId
    jwk.kmsBackend = key.kmsBackend
    return { key: jwk as DidCommV2KeyAgreementJwk & { keyId: string }, kid: `${did}#${vm.id.split('#')[1]}` }
  }
  throw new Error(`no X25519 key agreement key of ours for ${recordDid}`)
}

async function theirKeyAgreement(agent: AnyAgent, did: string) {
  const { didDocument } = await agent.dids.resolve(did)
  if (!didDocument) throw new Error(`cannot resolve ${did}`)
  const doc = didDocument as DidDocument
  for (const ref of doc.keyAgreement ?? []) {
    const vm = typeof ref === 'string' ? doc.dereferenceVerificationMethod(ref) : ref
    const jwk = getPublicJwkFromVerificationMethod(vm)
    if (jwk.is(Kms.X25519PublicJwk)) return { key: jwk as DidCommV2KeyAgreementJwk, kid: absolute(did, vm.id), doc }
  }
  throw new Error(`no X25519 key agreement key in ${did}`)
}

function endpointOf(doc: DidDocument) {
  for (const service of doc.service ?? []) {
    const endpoint = service.serviceEndpoint as unknown
    const uri = typeof endpoint === 'string' ? endpoint : (endpoint as { uri?: string })?.uri
    if (uri?.startsWith('http')) return uri
  }
  throw new Error(`no HTTP endpoint for ${doc.id}`)
}

function plaintext(type: string, from: string, to: string, body: Record<string, unknown>): DidCommV2PlaintextMessage {
  const now = Math.floor(Date.now() / 1000)
  return {
    id: crypto.randomUUID(),
    typ: 'application/didcomm-plain+json',
    type,
    from,
    to: [to],
    created_time: now,
    expires_time: now + 120,
    body,
  } as DidCommV2PlaintextMessage
}

/**
 * Register `routeDid` (one of the agent's DIDs, routing through the mediator) with the mediator of the mediation
 * connection `mediatorConnectionId`, answering the mediator's challenge. Resolves once the mediator reports success.
 */
export async function registerRoute(agent: AnyAgent, mediatorConnectionId: string, routeDid: string) {
  const didcomm = (agent as Agent).didcomm
  const connection = await didcomm.connections.getById(mediatorConnectionId)
  const mediation = await didcomm.mediationRecipient.findByConnectionId(mediatorConnectionId)
  const mediatorDid = mediation?.routingDid ?? connection.theirDid
  if (!connection.did || !mediatorDid) throw new Error('the mediation connection is not ready')
  const controller = connection.did
  const route = await routable(agent, routeDid)

  const envelope = agent.dependencyManager.resolve(DidCommV2EnvelopeService)
  const ctx = agent.context
  const mediator = await theirKeyAgreement(agent, mediatorDid)
  const endpoint = endpointOf(mediator.doc)
  const ours = await ownKeyAgreement(agent, controller, controller)

  // A control message from the controller to the mediator, answered in the HTTP response
  async function control(type: string, body: Record<string, unknown>) {
    const message = { ...plaintext(type, controller, mediatorDid!, body), return_route: 'all' }
    const packed = await envelope.pack(ctx, message, {
      recipients: [{ key: mediator.key, kid: mediator.kid }],
      senderKey: ours.key,
      senderKeySkid: ours.kid,
    })
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/didcomm-encrypted+json' },
      body: JSON.stringify(packed),
    })
    if (response.status !== 200) throw new Error(`mediator answered ${type.split('/').pop()} with HTTP ${response.status}`)
    const { plaintext: reply } = await envelope.unpack(ctx, (await response.json()) as DidCommV2EncryptedMessage, {
      recipientKey: ours.key,
      matchedKid: ours.kid,
      resolveSenderKey: async (skid) => (skid === mediator.kid ? mediator.key : null),
    })
    return reply as DidCommV2PlaintextMessage & { body: Record<string, unknown> }
  }

  type Update = { recipient_did: string; action: string; result: string; challenge?: string }
  const first = await control(`${CM}keylist-update`, { updates: [{ recipient_did: route, action: 'add' }] })
  const asked = (first.body.updates ?? first.body.updated) as Update[] | undefined
  const challenged = asked?.find((u) => u.recipient_did === route)
  if (challenged?.result === 'no_change' || challenged?.result === 'success') return
  if (!challenged?.challenge) throw new Error(`mediator did not challenge the route: ${JSON.stringify(first.body)}`)

  // The proof: the route DID itself authcrypts the nonce and the controller to the mediator
  const routeKey = await ownKeyAgreement(agent, routeDid, route)
  const proof = await envelope.pack(ctx, plaintext(ROUTE_PROOF, route, mediatorDid, { controller, nonce: challenged.challenge }), {
    recipients: [{ key: mediator.key, kid: mediator.kid }],
    senderKey: routeKey.key,
    senderKeySkid: routeKey.kid,
  })
  const second = await control(`${CM}keylist-update`, { updates: [{ recipient_did: route, action: 'add', proof }] })
  const result = ((second.body.updated ?? []) as Update[]).find((u) => u.recipient_did === route)?.result
  if (result !== 'success') throw new Error(`mediator refused the route proof: ${JSON.stringify(second.body)}`)
}

/**
 * Make a Credo agent a client of this mediator: register each new connection DID by route proof, and acknowledge
 * deliveries on a return route.
 */
export function useRouteProofs(agent: AnyAgent) {
  acknowledgeOnReturnRoute()
  const routing = agent.dependencyManager.resolve(DidCommRoutingService)
  const original = routing.registerRecipientDidForV2Routing.bind(routing)
  routing.registerRecipientDidForV2Routing = async (agentContext, options, did) => {
    if (!options.mediatorId) return original(agentContext, options, did)
    const mediation = (await (agent as Agent).didcomm.mediationRecipient.getMediators()).find((m: { id: string }) => m.id === options.mediatorId) as { connectionId: string; protocolVersion?: string } | undefined
    if (!mediation || mediation.protocolVersion !== 'v2') return original(agentContext, options, did)
    await registerRoute(agent, mediation.connectionId, did)
  }
}

let acknowledging = false
/** Credo's Pickup 4.0 acknowledgements (messages-received) ask for return routing, as this mediator requires. */
function acknowledgeOnReturnRoute() {
  if (acknowledging) return
  acknowledging = true
  const proto = DidCommMessagePickupV4Protocol.prototype as unknown as {
    processDelivery: (...args: unknown[]) => Promise<DidCommMessage | undefined>
  }
  const processDelivery = proto.processDelivery
  proto.processDelivery = async function (this: unknown, ...args: unknown[]) {
    const reply = await processDelivery.apply(this, args)
    reply?.setReturnRouting(ReturnRouteTypes.all)
    return reply
  }
}
