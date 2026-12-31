// An issuer's identity: did:web with one P-256 key, listed twice in the DID document (docs/phase-4-contracts.md):
//   #key-1       Multikey, under assertionMethod: what proofs name
//   #key-1-x509  JsonWebKey, the same key with its certificate chain from the Utopia CA in x5c
// With `publishedKeys`, so is every other key in it, under its own kid.
import { createPrivateKey, type JsonWebKey, X509Certificate } from 'node:crypto'

import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey'

import type { Signer } from './credentials.js'
import type { Json } from './documents.js'

/** A P-256 public key as in a JWKS. `kid` is its fragment in the DID document, x5c its certificate chain, leaf first. */
export type PublishedKey = { kid: string; kty: string; crv: string; x: string; y: string; x5c?: string[] }

export type IssuerOptions = {
  /** The P-256 signing key, PEM (PKCS#8 or SEC1). */
  privateKeyPem: string
  /** The certificate chain for that key, PEM, leaf first. Published as x5c. */
  certificatesPem?: string
  /**
   * Every key the issuer has signed with, and the next one: the DID document lists them all, so what an old key signed
   * still verifies. The signing key must be one of them. Default: the signing key alone, as key-1.
   */
  publishedKeys?: PublishedKey[]
  /** The issuer's DID, when it isn't the did:web of publicUrl (e.g. the published DID in a local run). */
  did?: string
}

export type Identity = { did: string; didDocument: Json; signer?: Signer }

/** did:web for an origin: https://citizens.utopia-world.dev → did:web:citizens.utopia-world.dev (a port becomes %3A). */
export function didWebFor(publicUrl: string): string {
  const url = new URL(publicUrl)
  const path = url.pathname.replace(/\/$/, '')
  return `did:web:${encodeURIComponent(url.host)}${path.split('/').join(':')}`
}

function x5cFor(pem: string, jwk: JsonWebKey): string[] {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []
  if (!blocks.length) throw new Error('the issuer certificates hold no certificate')
  const chain = blocks.map((block) => new X509Certificate(block))
  const leaf = chain[0]!.publicKey.export({ format: 'jwk' })
  if (leaf.x !== jwk.x || leaf.y !== jwk.y) throw new Error('the first issuer certificate is not for the issuer key')
  chain.slice(1).forEach((issuer, i) => {
    if (!chain[i]!.verify(issuer.publicKey)) throw new Error('the issuer certificates are not a chain, leaf first')
  })
  return chain.map((certificate) => certificate.raw.toString('base64'))
}

export async function loadIdentity(publicUrl: string, issuer?: IssuerOptions): Promise<Identity> {
  const did = issuer?.did ?? didWebFor(publicUrl)
  if (!issuer) return { did, didDocument: { '@context': ['https://www.w3.org/ns/did/v1'], id: did } }
  const jwk = createPrivateKey(issuer.privateKeyPem).export({ format: 'jwk' })
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('the issuer key must be P-256')
  const x5c = issuer.certificatesPem ? x5cFor(issuer.certificatesPem, jwk) : undefined
  const own = { kty: jwk.kty, crv: jwk.crv, x: jwk.x!, y: jwk.y! }
  const keys = issuer.publishedKeys ?? [{ kid: 'key-1', ...own }]
  const current = keys.find((key) => key.x === own.x && key.y === own.y)
  if (!current) throw new Error('the issuer key is not one of the published keys')
  const ids = keys.flatMap(({ kid }) => [kid, `${kid}-x509`])
  if (keys.some(({ kid }) => !/^[\w-]+$/.test(kid)) || new Set(ids).size !== ids.length) throw new Error('each published key needs a kid of its own')

  const pairs = await Promise.all(keys.map(async ({ kid, kty, crv, x, y, x5c: chain }) => {
    if (kty !== 'EC' || crv !== 'P-256') throw new Error(`the published key ${kid} must be P-256`)
    const id = `${did}#${kid}`
    const publicJwk = { kty, crv, x, y }
    const { publicKeyMultibase } = await (await EcdsaMultikey.fromJwk({ jwk: publicJwk, id, controller: did })).export({ publicKey: true })
    const certificates = kid === current.kid ? x5c : chain
    return [
      { id, type: 'Multikey', controller: did, publicKeyMultibase },
      { id: `${id}-x509`, type: 'JsonWebKey', controller: did, publicKeyJwk: { ...publicJwk, ...(certificates?.length ? { x5c: certificates } : {}) } },
    ]
  }))
  const methods = pairs.flat()
  const key = await EcdsaMultikey.fromJwk({ jwk: { ...jwk, key_ops: ['sign'] }, secretKey: true, id: `${did}#${current.kid}`, controller: did })
  return {
    did,
    signer: key.signer() as Signer,
    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1', 'https://w3id.org/security/jwk/v1'],
      id: did,
      verificationMethod: methods,
      assertionMethod: methods.map(({ id }) => id),
    },
  }
}
