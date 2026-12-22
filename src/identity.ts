// An issuer's identity: did:web with one P-256 key, listed twice in the DID document (docs/phase-4-contracts.md):
//   #key-1       Multikey, under assertionMethod: what proofs name
//   #key-1-x509  JsonWebKey, the same key with its certificate chain from the Utopia CA in x5c
import { createPrivateKey, type JsonWebKey, X509Certificate } from 'node:crypto'

import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey'

import type { Signer } from './credentials.js'
import type { Json } from './documents.js'

export type IssuerOptions = {
  /** The P-256 signing key, PEM (PKCS#8 or SEC1). */
  privateKeyPem: string
  /** The certificate chain for that key, PEM, leaf first. Published as x5c. */
  certificatesPem?: string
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
  const keyId = `${did}#key-1`
  const x509Id = `${did}#key-1-x509`
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
  const key = await EcdsaMultikey.fromJwk({ jwk: { ...jwk, key_ops: ['sign'] }, secretKey: true, id: keyId, controller: did })
  const { publicKeyMultibase } = await key.export({ publicKey: true })
  const x5c = issuer.certificatesPem ? x5cFor(issuer.certificatesPem, jwk) : undefined
  return {
    did,
    signer: key.signer() as Signer,
    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1', 'https://w3id.org/security/jwk/v1'],
      id: did,
      verificationMethod: [
        { id: keyId, type: 'Multikey', controller: did, publicKeyMultibase },
        { id: x509Id, type: 'JsonWebKey', controller: did, publicKeyJwk: { ...publicJwk, ...(x5c ? { x5c } : {}) } },
      ],
      assertionMethod: [keyId, x509Id],
    },
  }
}
