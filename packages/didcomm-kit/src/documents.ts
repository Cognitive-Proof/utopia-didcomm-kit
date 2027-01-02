// Where JSON-LD contexts and DID documents come from. Contexts are pinned: the ones the specifications define, plus
// the ones the caller gives. Only a wallet (which can't know every issuer's context in advance) may fetch others.
import { named as credentialsContexts } from '@digitalbazaar/credentials-context'
import * as dataIntegrityContext from '@digitalbazaar/data-integrity-context'
import * as multikeyContext from '@digitalbazaar/multikey-context'

export type Json = Record<string, unknown>
export type DocumentLoader = (url: string) => Promise<{ contextUrl: null; documentUrl: string; document: unknown }>
/** Published origins that are served somewhere else, e.g. `{ 'citizens.utopia-world.dev': 'http://localhost:4101' }`. */
export type HostMap = Record<string, string>

export const VC_V2 = 'https://www.w3.org/ns/credentials/v2'
/** Presentations that say more than "I hold this": what their holder states about the one credential in them. */
export const STATEMENTS = 'https://utopia-world.dev/contexts/HolderStatement/v1.jsonld'
const STATEMENTS_CONTEXT = {
  '@context': {
    '@protected': true,
    // The holder agrees to the terms in the credential
    AcceptancePresentation: 'https://utopia-world.dev/vocab/AcceptancePresentation',
    // The holder takes back that agreement
    WithdrawalPresentation: 'https://utopia-world.dev/vocab/WithdrawalPresentation',
  },
}
/** When each credential of a status list was revoked. From the CAWG ZCAP Delegation Profile, schemas/revocation-dates-v3.jsonld. */
export const REVOCATION_DATES = 'https://cawg.io/delegation/revocation-dates/v3'
const REVOCATION_DATES_CONTEXT = {
  '@context': {
    '@protected': true,
    RevocationDatesCredential: 'https://cawg.io/delegation/revocation-dates/v3#RevocationDatesCredential',
    RevocationDates: 'https://cawg.io/delegation/revocation-dates/v3#RevocationDates',
    revocations: {
      '@id': 'https://cawg.io/delegation/revocation-dates/v3#revocations',
      '@container': '@set',
    },
    statusListIndex: 'https://www.w3.org/ns/credentials/status#statusListIndex',
    revokedAt: {
      '@id': 'https://cawg.io/delegation/revocation-dates/v3#revokedAt',
      '@type': 'http://www.w3.org/2001/XMLSchema#dateTime',
    },
    keyCompromised: {
      '@id': 'https://cawg.io/delegation/revocation-dates/v3#keyCompromised',
      '@type': 'http://www.w3.org/2001/XMLSchema#boolean',
    },
    compromisedSince: {
      '@id': 'https://cawg.io/delegation/revocation-dates/v3#compromisedSince',
      '@type': 'http://www.w3.org/2001/XMLSchema#dateTime',
    },
  },
}
const MULTIKEY = 'https://w3id.org/security/multikey/v1'

const PINNED = new Map<string, unknown>([
  ...[...credentialsContexts.values()].map((c: { id: string; context: unknown }) => [c.id, c.context] as [string, unknown]),
  ...(dataIntegrityContext.contexts as Map<string, unknown>),
  ...(multikeyContext.contexts as Map<string, unknown>),
  [STATEMENTS, STATEMENTS_CONTEXT],
  [REVOCATION_DATES, REVOCATION_DATES_CONTEXT],
])

const isLocal = (hostname: string) => hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname.endsWith('.localhost')

/** The URL to fetch for a published https URL, given the host map. */
export function mapUrl(url: string, hosts: HostMap = {}): string {
  const u = new URL(url)
  const target = hosts[u.host]
  return target ? target.replace(/\/$/, '') + u.pathname + u.search : url
}

/** The https URL of a did:web document (http when the host is this machine). */
export function didWebUrl(did: string): string {
  const [host, ...path] = did.slice('did:web:'.length).split(':').map(decodeURIComponent)
  if (!host || /[/?#@\\]/.test(host)) throw new Error(`not a did:web: ${did}`)
  const { hostname } = new URL(`https://${host}`)
  return `${isLocal(hostname) ? 'http' : 'https'}://${host}${path.length ? `/${path.join('/')}` : '/.well-known'}/did.json`
}

export async function fetchJson(url: string, hosts: HostMap = {}): Promise<Json> {
  const target = mapUrl(url, hosts)
  const u = new URL(target)
  if (u.protocol !== 'https:' && !Object.values(hosts).some((h) => target.startsWith(h)) && !isLocal(u.hostname)) {
    throw new Error(`refusing to fetch ${target} without https`)
  }
  const response = await fetch(target, { redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { accept: 'application/ld+json, application/json' } })
  if (!response.ok) throw new Error(`${target} answered ${response.status}`)
  const text = await response.text()
  if (text.length > 1_000_000) throw new Error(`${target} is too large`)
  return JSON.parse(text) as Json
}

/** The controller document of an Ed25519 did:key. */
export function didKeyDocument(did: string): Json {
  const key = did.slice('did:key:'.length)
  if (!did.startsWith('did:key:z6Mk') || !/^z[1-9A-HJ-NP-Za-km-z]+$/.test(key)) throw new Error(`not an Ed25519 did:key: ${did}`)
  const id = `${did}#${key}`
  const method = { id, type: 'Multikey', controller: did, publicKeyMultibase: key }
  return {
    '@context': ['https://www.w3.org/ns/did/v1', MULTIKEY],
    id: did,
    verificationMethod: [method],
    authentication: [id],
    assertionMethod: [id],
  }
}

export type LoaderOptions = {
  contexts?: Record<string, unknown>
  /** DID documents known without asking: the agent's own. */
  didDocuments?: Record<string, Json>
  hosts?: HostMap
  /** Resolve did:web over the network. Default true. */
  resolveDidWeb?: boolean
  /** How to get a context that isn't pinned; without it, an unknown context is refused. */
  fetchContext?: (url: string) => Promise<unknown>
}

export function createDocumentLoader(options: LoaderOptions = {}): DocumentLoader {
  const contexts = new Map<string, unknown>([...Object.entries(options.contexts ?? {}), ...PINNED])
  return async (url) => {
    const found = (document: unknown) => ({ contextUrl: null, documentUrl: url, document })
    if (contexts.has(url)) return found(contexts.get(url))
    if (url.startsWith('did:')) {
      const did = url.split('#')[0]!
      let doc = options.didDocuments?.[did]
      if (!doc && did.startsWith('did:key:')) doc = didKeyDocument(did)
      if (!doc && did.startsWith('did:web:') && options.resolveDidWeb !== false) doc = await fetchJson(didWebUrl(did), options.hosts)
      if (!doc || doc.id !== did) throw new Error(`cannot resolve ${did}`)
      if (url === did) return found(doc)
      const method = (doc.verificationMethod as Json[] | undefined)?.find((m) => m.id === url || `${did}${m.id}` === url)
      if (!method) throw new Error(`${did} has no ${url}`)
      return found({ '@context': MULTIKEY, ...method })
    }
    if (options.fetchContext && url.startsWith('https://')) {
      const document = await options.fetchContext(url)
      contexts.set(url, document)
      return found(document)
    }
    throw new Error(`context not pinned: ${url}`)
  }
}
