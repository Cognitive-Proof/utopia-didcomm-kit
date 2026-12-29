// Selective-disclosure credentials and holder presentations, with Digital Bazaar's Data Integrity libraries
// (docs/phase-4-contracts.md in utopia-world):
//
//   issuer   signs a base proof        ecdsa-sd-2023, P-256        signCredential
//   holder   derives what it discloses ecdsa-sd-2023               deriveCredential
//   holder   signs the presentation    eddsa-rdfc-2022, Ed25519    signPresentation
//   anyone   checks                                                verifyCredential, verifyPresentation
import { createSignCryptosuite as sdSign, createDiscloseCryptosuite, createVerifyCryptosuite as sdVerify } from '@digitalbazaar/ecdsa-sd-2023-cryptosuite'
import { cryptosuite as ecdsaRdfc2019 } from '@digitalbazaar/ecdsa-rdfc-2019-cryptosuite'
import { cryptosuite as eddsaRdfc2022 } from '@digitalbazaar/eddsa-rdfc-2022-cryptosuite'
import { DataIntegrityProof } from '@digitalbazaar/data-integrity'
import jsigs from 'jsonld-signatures'

import { type DocumentLoader, type Json, STATEMENTS, VC_V2 } from './documents.js'

const { AssertionProofPurpose, AuthenticationProofPurpose } = jsigs.purposes

/** Disclosed by every presentation, whatever the holder chooses. */
export const MANDATORY_POINTERS = ['/issuer', '/validFrom', '/validUntil', '/credentialStatus', '/credentialSubject/id']

export type Signer = { algorithm: string; id: string; sign(options: { data: Uint8Array }): Promise<Uint8Array> }
export type Credential = Json & { '@context': unknown[]; type: string[]; issuer: string | (Json & { id: string }); credentialSubject: Json }
export type Presentation = Json & { holder: string; verifiableCredential?: Credential[]; proof: Json }
export type QueryItem = {
  /** The credential type's id, e.g. https://citizens.utopia-world.dev/credentials/CitizenCard/v1 */
  type: string
  /** JSON pointers to the claims asked for, e.g. /credentialSubject/citizen_number */
  reveal: string[]
  /** Why, in words the wallet shows its holder. */
  reason: string
  /**
   * Ask the holder to agree to the terms in a credential, not to show it: the answer is an AcceptancePresentation of the
   * whole credential. Alone in its request, with `id` and an empty `reveal`.
   */
  accept?: true
  /** The credential's own `id`: that one and no other. */
  id?: string
}
/** What a holder states about the credential in a presentation. Without one, a presentation only shows it. */
export type Statement = 'accept' | 'withdraw'
const STATEMENT_TYPES: Record<Statement, string> = { accept: 'AcceptancePresentation', withdraw: 'WithdrawalPresentation' }

const list = <T>(value: T | T[] | undefined): T[] => (value === undefined ? [] : Array.isArray(value) ? value : [value])
const proofOf = (document: Json) => {
  const proofs = list(document.proof as Json | Json[])
  if (proofs.length !== 1) throw new Error(`expected one proof, found ${proofs.length}`)
  return proofs[0]!
}

/** The message at the bottom of a jsonld-signatures error. */
export function errorText(error: unknown): string {
  const e = error as { errors?: unknown[]; message?: string; cause?: unknown } | undefined
  if (e?.errors?.length) return errorText(e.errors[0])
  return e?.message ?? 'not valid'
}

/** A problem report's text without its code. */
export const reportText = (message: string) => message.replace(/^(issuance-)?abandoned: /, '')

/** Sign a credential with an ecdsa-sd-2023 base proof. For the holder only: a base proof is never presented. */
export async function signCredential(credential: Json, options: { signer: Signer; documentLoader: DocumentLoader }): Promise<Credential> {
  return jsigs.sign(structuredClone(credential), {
    suite: new DataIntegrityProof({ signer: options.signer, cryptosuite: sdSign({ mandatoryPointers: MANDATORY_POINTERS }) }),
    purpose: new AssertionProofPurpose(),
    documentLoader: options.documentLoader,
  })
}

/** Sign a public document that has nothing to hide, such as a status list: ecdsa-rdfc-2019. */
export async function signPublicCredential(credential: Json, options: { signer: Signer; documentLoader: DocumentLoader }): Promise<Credential> {
  return jsigs.sign(structuredClone(credential), {
    suite: new DataIntegrityProof({ signer: options.signer, cryptosuite: ecdsaRdfc2019 }),
    purpose: new AssertionProofPurpose(),
    documentLoader: options.documentLoader,
  })
}

/** The credential with only the mandatory fields and `pointers` left, still provable. */
export async function deriveCredential(credential: Json, pointers: string[], documentLoader: DocumentLoader): Promise<Credential> {
  return jsigs.derive(structuredClone(credential), {
    suite: new DataIntegrityProof({ cryptosuite: createDiscloseCryptosuite({ selectivePointers: pointers }) }),
    purpose: new AssertionProofPurpose(),
    documentLoader,
  })
}

/** Check a derived credential or a status list credential: its proof, by a key the issuer lists under assertionMethod. */
export async function verifyCredential(credential: Json, documentLoader: DocumentLoader): Promise<{ verified: boolean; error?: string }> {
  try {
    const proof = proofOf(credential)
    const suites: Record<string, () => unknown> = { 'ecdsa-sd-2023': sdVerify, 'ecdsa-rdfc-2019': () => ecdsaRdfc2019, 'eddsa-rdfc-2022': () => eddsaRdfc2022 }
    const cryptosuite = suites[proof.cryptosuite as string]?.()
    if (!cryptosuite) throw new Error(`unknown cryptosuite ${proof.cryptosuite}`)
    // The library checks the key is its controller's; that the controller is the issuer is ours to check
    if (String(proof.verificationMethod).split('#')[0] !== issuerOf(credential)) throw new Error('the proof is not by the issuer')
    const result = await jsigs.verify(structuredClone(credential), {
      suite: new DataIntegrityProof({ cryptosuite }),
      purpose: new AssertionProofPurpose(),
      documentLoader,
    })
    return result.verified ? { verified: true } : { verified: false, error: errorText(result.error) }
  } catch (error) {
    return { verified: false, error: errorText(error) }
  }
}

/** Check a credential as its holder receives it (a base proof, which can only be checked by deriving from it). */
export async function verifyBaseCredential(credential: Json, documentLoader: DocumentLoader) {
  try {
    return await verifyCredential(await deriveCredential(credential, ['/credentialSubject'], documentLoader), documentLoader)
  } catch (error) {
    return { verified: false, error: errorText(error) }
  }
}

/** The credential with everything in it shown, as the holder presents it with a statement about it. */
export const deriveWhole = (credential: Json, documentLoader: DocumentLoader) =>
  deriveCredential(
    credential,
    Object.keys(credential)
      .filter((key) => !['@context', 'id', 'type', 'proof'].includes(key) && !MANDATORY_POINTERS.includes(`/${key}`))
      .map((key) => `/${key.replace(/~/g, '~0').replace(/\//g, '~1')}`),
    documentLoader,
  )

/**
 * What a presentation states, undefined if it only shows credentials. Throws if that is unclear. Only as good as the
 * holder's proof: see verifyHolder.
 */
export function statementOf(presentation: Json): Statement | undefined {
  const context = JSON.stringify(presentation['@context'])
  const type = JSON.stringify(presentation.type)
  if (!context?.includes(STATEMENTS) && !Object.values(STATEMENT_TYPES).some((t) => type?.includes(t))) return undefined
  const found = (Object.keys(STATEMENT_TYPES) as Statement[]).find((s) => type === JSON.stringify(['VerifiablePresentation', STATEMENT_TYPES[s]]))
  if (!found || context !== JSON.stringify([VC_V2, STATEMENTS])) throw new Error('an unclear statement')
  if (credentialsOf(presentation).length !== 1) throw new Error('a statement is about one credential')
  return found
}

/** A VC 2.0 presentation of derived credentials (none: just proof of control of `signer`'s did:key). */
export async function signPresentation(options: {
  credentials?: Credential[]
  /** What the holder states about the one credential. */
  statement?: Statement
  signer: Signer
  challenge: string
  domain: string
  documentLoader: DocumentLoader
}): Promise<Presentation> {
  const { credentials = [], statement, signer, challenge, domain, documentLoader } = options
  const presentation = {
    '@context': [VC_V2, ...(statement ? [STATEMENTS] : [])],
    type: ['VerifiablePresentation', ...(statement ? [STATEMENT_TYPES[statement]] : [])],
    holder: signer.id.split('#')[0],
    ...(credentials.length ? { verifiableCredential: credentials } : {}),
  }
  statementOf(presentation) // a statement about none, or several, isn't signed
  return jsigs.sign(presentation, {
    suite: new DataIntegrityProof({ signer, cryptosuite: eddsaRdfc2022 }),
    purpose: new AuthenticationProofPurpose({ challenge, domain }),
    documentLoader,
  })
}

/**
 * Check the holder's side of a presentation: signed by `holder`'s did:key over this challenge and domain, and every
 * credential in it bound to that holder. This does NOT check the credentials: that is the verifier's
 * (POST /verify-presentation). `statement` is there if the holder makes one: a presentation without it agrees to nothing.
 */
export async function verifyHolder(
  presentation: Json,
  options: { challenge: string; domain: string; documentLoader: DocumentLoader },
): Promise<{ verified: boolean; holder?: string; statement?: Statement; error?: string }> {
  try {
    const { challenge, domain, documentLoader } = options
    const holder = presentation.holder
    if (typeof holder !== 'string' || !holder.startsWith('did:key:')) throw new Error('the holder is not a did:key')
    if (!list(presentation.type as string).includes('VerifiablePresentation')) throw new Error('not a VerifiablePresentation')
    const statement = statementOf(presentation)
    const proof = proofOf(presentation)
    if (proof.cryptosuite !== 'eddsa-rdfc-2022' || proof.proofPurpose !== 'authentication') throw new Error('not an eddsa-rdfc-2022 authentication proof')
    if (String(proof.verificationMethod).split('#')[0] !== holder) throw new Error('the proof is not by the holder')
    if (proof.challenge !== challenge) throw new Error('the challenge does not match')
    if (proof.domain !== domain) throw new Error('the domain does not match')
    const result = await jsigs.verify(structuredClone(presentation), {
      suite: new DataIntegrityProof({ cryptosuite: eddsaRdfc2022 }),
      purpose: new AuthenticationProofPurpose({ challenge, domain }),
      documentLoader,
    })
    if (!result.verified) throw new Error(errorText(result.error))
    for (const credential of credentialsOf(presentation)) {
      if (list<Json>(credential.credentialSubject).some((s) => s.id !== holder)) throw new Error('a credential is not bound to the holder')
    }
    return { verified: true, holder, ...(statement ? { statement } : {}) }
  } catch (error) {
    return { verified: false, error: errorText(error) }
  }
}

/** verifyHolder, plus the proof of every credential. Not issuer authorization, revocation or shape. */
export async function verifyPresentation(presentation: Json, options: { challenge: string; domain: string; documentLoader: DocumentLoader }) {
  const result = await verifyHolder(presentation, options)
  if (!result.verified) return result
  for (const credential of credentialsOf(presentation)) {
    const checked = await verifyCredential(credential, options.documentLoader)
    if (!checked.verified) return { verified: false, holder: result.holder, error: `credential: ${checked.error}` }
  }
  return result
}

export const credentialsOf = (presentation: Json) => list(presentation.verifiableCredential as Credential | Credential[])
export const issuerOf = (credential: Json): string | undefined => {
  const issuer = credential.issuer as string | { id: string } | undefined
  return typeof issuer === 'string' ? issuer : issuer?.id
}

/**
 * The ids of a credential's types. Utopia publishes each type's context at …/contexts/<Name>/v1.jsonld and names the
 * type …/credentials/<Name>/v1, so the one gives the other.
 */
export function credentialTypeIds(credential: Json): string[] {
  return list(credential['@context'] as string).flatMap((url) => {
    const match = typeof url === 'string' ? /^(https:\/\/[^/]+)\/contexts\/([^/]+\/v\d+)\.jsonld$/.exec(url) : null
    return match ? [`${match[1]}/credentials/${match[2]}`] : []
  })
}

/** The value at a JSON pointer, or undefined. */
export function atPointer(document: unknown, pointer: string): unknown {
  return pointer
    .split('/')
    .slice(1)
    .map((part) => part.replace(/~1/g, '/').replace(/~0/g, '~'))
    .reduce<unknown>((value, part) => (value !== null && typeof value === 'object' && Object.hasOwn(value, part) ? (value as Json)[part] : undefined), document)
}
