import { generateKeyPairSync, randomBytes } from 'node:crypto'

import * as Ed25519Multikey from '@digitalbazaar/ed25519-multikey'

import type { Signer } from '../src/credentials.js'

export const CONTEXT_URL = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
export const TYPE_ID = 'https://citizens.utopia-world.dev/credentials/CitizenCard/v1'
const V = 'https://citizens.utopia-world.dev/vocab/'
export const contexts = {
  [CONTEXT_URL]: {
    '@context': {
      '@protected': true,
      CitizenCardCredential: `${V}CitizenCardCredential`,
      ...Object.fromEntries(['citizen_number', 'given_name', 'family_name', 'birth_date', 'portrait'].map((k) => [k, V + k])),
    },
  },
}

export const issuerKeyPem = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string

export const card = (issuer: string, claims: Record<string, unknown> = {}) => ({
  '@context': ['https://www.w3.org/ns/credentials/v2', CONTEXT_URL],
  type: ['VerifiableCredential', 'CitizenCardCredential'],
  issuer,
  validFrom: '2026-12-22T00:00:00Z',
  validUntil: '2031-12-21T23:59:59Z',
  credentialStatus: {
    id: 'https://citizens.utopia-world.dev/status/1#7',
    type: 'BitstringStatusListEntry',
    statusPurpose: 'revocation',
    statusListIndex: '7',
    statusListCredential: 'https://citizens.utopia-world.dev/status/1',
  },
  credentialSubject: {
    citizen_number: 'UT-12345678',
    given_name: 'Ada',
    family_name: 'Starling',
    birth_date: '1990-01-01',
    portrait: `data:image/jpeg;base64,${randomBytes(24_000).toString('base64')}`,
    ...claims,
  } as Record<string, unknown>,
})

export async function holderKey(): Promise<Signer> {
  const key = await Ed25519Multikey.generate()
  const did = `did:key:${key.publicKeyMultibase}`
  key.id = `${did}#${key.publicKeyMultibase}`
  key.controller = did
  return key.signer()
}
