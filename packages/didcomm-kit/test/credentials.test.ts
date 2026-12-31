import { createPublicKey } from 'node:crypto'

import { expect, test } from 'vitest'

import { credentialTypeIds, deriveCredential, deriveWhole, signCredential, signPresentation, signPublicCredential, statementOf, verifyBaseCredential, verifyCredential, verifyPresentation } from '../src/credentials.js'
import { createDocumentLoader, STATEMENTS, VC_V2 } from '../src/documents.js'
import { loadIdentity } from '../src/identity.js'
import { card, contexts, holderKey, issuerKeyPem, TYPE_ID } from './fixtures.js'

const issuer = await loadIdentity('https://citizens.utopia-world.dev', { privateKeyPem: issuerKeyPem() })
const documentLoader = createDocumentLoader({ contexts, didDocuments: { [issuer.did]: issuer.didDocument }, resolveDidWeb: false })
const holder = await holderKey()
const did = holder.id.split('#')[0]!
const unsigned = card(issuer.did)
unsigned.credentialSubject.id = did
const signed = await signCredential(unsigned, { signer: issuer.signer!, documentLoader })
const number = await deriveCredential(signed, ['/credentialSubject/citizen_number'], documentLoader)
const asked = { challenge: 'c-1', domain: 'id.utopia-world.dev' }
const present = (credentials = [number], signer = holder, on = asked) => signPresentation({ credentials, signer, ...on, documentLoader })

test('a derived credential discloses only what was chosen, plus the mandatory fields', async () => {
  expect(number.credentialSubject).toEqual({ id: did, citizen_number: 'UT-12345678' })
  expect(number.credentialStatus).toEqual(unsigned.credentialStatus)
  expect(number.validUntil).toBe(unsigned.validUntil)
  expect(JSON.stringify(number)).not.toContain('Starling')
  expect(await verifyCredential(number, documentLoader)).toEqual({ verified: true })
  expect(credentialTypeIds(number)).toEqual([TYPE_ID])
})

test('the holder can check a base proof; presented as it is, it does not verify', async () => {
  expect(await verifyBaseCredential(signed, documentLoader)).toEqual({ verified: true })
  expect((await verifyCredential(signed, documentLoader)).verified).toBe(false)
})

test('a changed claim, subject, expiry or issuer breaks the proof', async () => {
  for (const change of [
    (c: any) => (c.credentialSubject.citizen_number = 'UT-00000000'),
    (c: any) => (c.credentialSubject.id = 'did:key:z6MkThief'),
    (c: any) => (c.validUntil = '2099-01-01T00:00:00Z'),
    (c: any) => (c.issuer = did),
  ]) {
    const changed = structuredClone(number)
    change(changed)
    expect((await verifyCredential(changed, documentLoader)).verified).toBe(false)
  }
})

test('a presentation verifies for its challenge and domain only', async () => {
  const presentation = await present()
  expect(await verifyPresentation(presentation, { ...asked, documentLoader })).toEqual({ verified: true, holder: did })
  expect((await verifyPresentation(presentation, { ...asked, challenge: 'c-2', documentLoader })).error).toMatch(/challenge/)
  expect((await verifyPresentation(presentation, { ...asked, domain: 'evil.example', documentLoader })).error).toMatch(/domain/)
  expect((await verifyPresentation({ ...presentation, proof: { ...presentation.proof, challenge: 'c-2' } }, { ...asked, challenge: 'c-2', documentLoader })).verified).toBe(false)
})

test("another holder can't present the card", async () => {
  const thief = await holderKey()
  expect((await verifyPresentation(await present([number], thief), { ...asked, documentLoader })).error).toMatch(/not bound to the holder/)
  const claimed = { ...(await present([number], thief)), holder: did }
  expect((await verifyPresentation(claimed, { ...asked, documentLoader })).error).toMatch(/not by the holder/)
})

test('a presentation of a base proof is refused', async () => {
  expect((await verifyPresentation(await present([signed]), { ...asked, documentLoader })).verified).toBe(false)
})

test('a public credential is signed ecdsa-rdfc-2019', async () => {
  const list = await signPublicCredential({ ...unsigned, id: 'urn:x' }, { signer: issuer.signer!, documentLoader })
  expect((list.proof as any).cryptosuite).toBe('ecdsa-rdfc-2019')
  expect(await verifyCredential(list, documentLoader)).toEqual({ verified: true })
})

test('the DID document has the key as Multikey and JsonWebKey, and no private part', () => {
  const methods = issuer.didDocument.verificationMethod as any[]
  expect(methods.map((m) => [m.id.split('#')[1], m.type])).toEqual([['key-1', 'Multikey'], ['key-1-x509', 'JsonWebKey']])
  expect(Object.keys(methods[1].publicKeyJwk).sort()).toEqual(['crv', 'kty', 'x', 'y'])
})

test('after a new key, what the old one signed still verifies', async () => {
  const jwkOf = (pem: string) => createPublicKey(pem).export({ format: 'jwk' }) as { kty: string; crv: string; x: string; y: string }
  const [first, second, third] = [issuerKeyPem(), issuerKeyPem(), issuerKeyPem()]
  const publishedKeys = [{ kid: 'key-1', ...jwkOf(first), x5c: ['old'] }, { kid: 'key-2', ...jwkOf(second) }, { kid: 'key-3', ...jwkOf(third) }]
  const url = 'https://citizens.utopia-world.dev'
  const before = await loadIdentity(url, { privateKeyPem: first })
  const after = await loadIdentity(url, { privateKeyPem: second, publishedKeys })
  const methods = after.didDocument.verificationMethod as any[]
  expect(methods.map((m) => m.id.split('#')[1])).toEqual(['key-1', 'key-1-x509', 'key-2', 'key-2-x509', 'key-3', 'key-3-x509'])
  expect(after.didDocument.assertionMethod).toEqual(methods.map((m) => m.id))
  expect(methods[1].publicKeyJwk.x5c).toEqual(['old'])
  expect(methods[0]).toEqual((before.didDocument.verificationMethod as any[])[0])

  const loader = createDocumentLoader({ contexts, didDocuments: { [after.did]: after.didDocument }, resolveDidWeb: false })
  for (const [identity, kid] of [[before, 'key-1'], [after, 'key-2']] as const) {
    const base = await signCredential(unsigned, { signer: identity.signer!, documentLoader: loader })
    expect(identity.signer!.id).toBe(`${after.did}#${kid}`)
    expect(await verifyCredential(await deriveCredential(base, ['/credentialSubject/citizen_number'], loader), loader)).toEqual({ verified: true })
  }

  await expect(loadIdentity(url, { privateKeyPem: issuerKeyPem(), publishedKeys })).rejects.toThrow('not one of the published keys')
  await expect(loadIdentity(url, { privateKeyPem: second, publishedKeys: [publishedKeys[1]!, { ...publishedKeys[0]!, kid: 'key-2' }] })).rejects.toThrow('a kid of its own')
})

test('agreeing is a statement of its own, and part of what is signed', async () => {
  const whole = await deriveWhole(signed, documentLoader)
  expect(whole.credentialSubject).toEqual(signed.credentialSubject)
  const state = (statement: 'accept' | 'withdraw' | undefined, credentials = [whole]) => signPresentation({ credentials, statement, signer: holder, ...asked, documentLoader })
  const check = (p: any) => verifyPresentation(p, { ...asked, documentLoader })
  for (const statement of ['accept', 'withdraw'] as const) expect(await check(await state(statement))).toEqual({ verified: true, holder: did, statement })
  const shown = await state(undefined)
  expect(await check(shown)).toEqual({ verified: true, holder: did })

  // Neither can be made into the other afterwards
  const accepted = await state('accept')
  for (const changed of [
    { ...shown, '@context': accepted['@context'], type: accepted.type },
    { ...accepted, '@context': shown['@context'], type: shown.type },
    { ...accepted, type: (await state('withdraw')).type },
    { ...accepted, type: 'VerifiablePresentation' },
    { ...shown, '@context': accepted['@context'] },
    { ...accepted, type: [...(accepted.type as string[]), 'WithdrawalPresentation'] },
    { ...accepted, '@context': [VC_V2, { AcceptancePresentation: 'https://evil.example/Nothing' }] },
    { ...accepted, '@context': [VC_V2, STATEMENTS, { x: 'https://evil.example/x' }] },
  ]) expect((await check(changed)).verified).toBe(false)
  for (const credentials of [[], [whole, whole]]) await expect(state('accept', credentials)).rejects.toThrow(/one credential/)
  expect(() => statementOf({ ...shown, '@context': accepted['@context'] })).toThrow(/unclear/)
  expect(() => statementOf({ ...accepted, verifiableCredential: [] })).toThrow(/one credential/)
})
