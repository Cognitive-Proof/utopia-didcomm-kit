import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

import { afterAll, afterEach, beforeAll, expect, test, vi } from 'vitest'

import { createStatusList, type PresentationResult, type StateEvent, verifyCredential, verifyPresentation } from '../src/index.js'
import { createWallet, type Wallet, type WalletOptions } from '../src/wallet.js'
import { card, contexts, issuerKeyPem, TYPE_ID } from './fixtures.js'
import { startService } from './service.js'

const key = issuerKeyPem()
const dbName = `kit-test-${process.pid}-${Date.now()}`
const dir = mkdtempSync(path.join(tmpdir(), 'utopia-kit-'))
const states: StateEvent[] = []
const results: PresentationResult[] = []
const checkCredential = vi.fn()
const start = (port?: number) =>
  startService({
    dbName,
    port,
    issuer: { privateKeyPem: key },
    onState: { card: (e) => states.push(e) },
    onResult: { login: (r) => results.push(r) },
    checkCredential,
  })
let service: Awaited<ReturnType<typeof start>>
const wallets: Wallet[] = []
const wallet = async (name: string, options: Partial<WalletOptions> = {}) => {
  const w = await createWallet({ dir: path.join(dir, name), contexts, onOffer: () => true, onRequest: () => true, ...options })
  wallets.push(w)
  return w
}
let ada: Wallet

const query = (reveal = ['/credentialSubject/citizen_number']) => [{ type: TYPE_ID, reveal, reason: 'To log you in' }]
const ask = (extra: object = {}) => service.agent.requestPresentation({ kind: 'login', domain: 'id.utopia-world.dev', query: query(), ...extra })
const statesOf = (id: string) => states.filter((s) => s.id === id).map((s) => s.state)

beforeAll(async () => {
  service = await start()
  ada = await wallet('ada')
})
afterEach(() => checkCredential.mockReset())
afterAll(async () => {
  for (const w of wallets) await w.shutdown().catch(() => undefined)
  await service.stop(true)
  rmSync(dir, { recursive: true, force: true })
})

test('issue: offered, bound to the wallet, signed, kept', async () => {
  const { id, invitationUrl } = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  const { connectionId } = await ada.connect(invitationUrl)
  const outcome = await ada.next({ connectionId })
  expect(outcome.type).toBe('received')
  await service.agent.whenIdle()
  expect(statesOf(id)).toEqual(['connected', 'offered', 'issued'])
  expect(states.at(-1)).toMatchObject({ kind: 'card', holder: ada.did })
  expect(checkCredential).toHaveBeenCalledOnce()
  expect(checkCredential.mock.calls[0]![0].credentialSubject.id).toBe(ada.did)
  const [stored] = await ada.credentials()
  expect(stored!.credential.credentialSubject.given_name).toBe('Ada')
  // Neither the exchange nor Credo's records keep the card's data
  const dump = JSON.stringify([await service.db.collection('didcomm_exchanges').find().toArray(), await service.db.collection('didcomm_records').find().toArray()])
  expect(dump).not.toContain('Starling')
})

test('present: only what was asked for, and it verifies', async () => {
  const { id, challenge, invitationUrl } = await ask()
  const { connectionId } = await ada.connect(invitationUrl)
  const outcome = await ada.next({ connectionId })
  expect(outcome).toMatchObject({ type: 'presented', request: { domain: 'id.utopia-world.dev', disclosures: [{ reason: 'To log you in', reveals: { '/credentialSubject/citizen_number': 'UT-12345678' } }] } })
  await service.agent.whenIdle()
  const result = results.find((r) => r.id === id)!
  if (result.declined) throw new Error('declined')
  expect(result).toMatchObject({ kind: 'login', challenge, domain: 'id.utopia-world.dev', holder: ada.did })
  expect(result.presentation.verifiableCredential).toHaveLength(1)
  expect(result.presentation.verifiableCredential![0]!.credentialSubject).toEqual({ id: ada.did, citizen_number: 'UT-12345678' })
  expect(await verifyPresentation(result.presentation, { challenge, domain: result.domain, documentLoader: service.agent.documentLoader })).toMatchObject({ verified: true })
  expect(JSON.stringify(await service.db.collection('didcomm_records').find().toArray())).not.toContain('UT-12345678')
})

test('on an open connection: ask, then issue to that holder, with no invitation', async () => {
  const first = await ask()
  const { connectionId: walletSide } = await ada.connect(first.invitationUrl)
  await ada.next({ connectionId: walletSide })
  await service.agent.whenIdle()
  const { connectionId, holder } = results.find((r) => r.id === first.id) as Extract<PresentationResult, { holder: string }>
  const second = await ask({ connectionId })
  expect((second as { invitationUrl?: string }).invitationUrl).toBeUndefined()
  expect((await ada.next({ connectionId: walletSide })).type).toBe('presented')
  const offer = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did), connectionId, holder })
  expect((await ada.next({ connectionId: walletSide })).type).toBe('received')
  await service.agent.whenIdle()
  expect(statesOf(offer.id)).toEqual(['offered', 'issued'])
})

test('declining, either way', async () => {
  const shy = await wallet('shy', { onOffer: () => false, onRequest: () => false })
  const offer = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  expect((await shy.next(await shy.connect(offer.invitationUrl))).type).toBe('declined')
  const request = await ask()
  expect((await shy.next(await shy.connect(request.invitationUrl))).type).toBe('declined')
  await vi.waitFor(() => {
    expect(statesOf(offer.id).at(-1)).toBe('declined')
    expect(results.find((r) => r.id === request.id)).toEqual({ id: request.id, kind: 'login', declined: true, connectionId: expect.any(String) })
  })
})

test('a wallet with no such credential says so', async () => {
  const empty = await wallet('empty')
  const request = await ask()
  expect(await empty.next(await empty.connect(request.invitationUrl))).toMatchObject({ type: 'declined', reason: expect.stringMatching(/no usable/) })
  await vi.waitFor(() => expect(results.find((r) => r.id === request.id)).toMatchObject({ declined: true, error: expect.stringMatching(/no usable/) }))
})

test("a second wallet can't present the first one's card", async () => {
  const thief = await wallet('thief')
  // The thief has a copy of Ada's credential, base proof and all
  const [stolen] = await ada.credentials()
  await thief.credo.genericRecords.save({ content: { credential: stolen!.credential as never, types: stolen!.types, receivedAt: new Date().toISOString() }, tags: { kind: 'credential' } })
  const request = await ask()
  expect((await thief.next(await thief.connect(request.invitationUrl))).type).toBe('failed')
  await vi.waitFor(() => expect(results.find((r) => r.id === request.id)).toMatchObject({ declined: true, error: expect.stringMatching(/not bound to the holder/) }))
})

test('a credential offered to one holder is not issued to another', async () => {
  const other = await wallet('other')
  const offer = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did), holder: ada.did })
  expect((await other.next(await other.connect(offer.invitationUrl))).type).toBe('failed')
  await vi.waitFor(() => expect(states.filter((s) => s.id === offer.id).at(-1)).toMatchObject({ state: 'failed', error: expect.stringMatching(/another holder/) }))
  expect(await other.credentials()).toHaveLength(0)
})

test('a credential that could not be signed is not offered', async () => {
  const offer = (credential: any) => service.agent.offerCredential({ kind: 'card', credential })
  const { agent } = service
  await expect(offer(card(agent.did, { name: 'redefines a VC 2.0 term', nonsense: 1 }))).rejects.toThrow(/not valid JSON-LD/)
  await expect(offer(card('did:web:other.example'))).rejects.toThrow(/issuer/)
  await expect(offer(card(agent.did, { id: ada.did }))).rejects.toThrow(/leave it out/)
})

test('nothing is signed when the check refuses it', async () => {
  checkCredential.mockImplementation(() => {
    throw new Error('birth_date is required')
  })
  const offer = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  expect((await ada.next(await ada.connect(offer.invitationUrl))).type).toBe('failed')
  await vi.waitFor(() => expect(states.filter((s) => s.id === offer.id).at(-1)).toMatchObject({ state: 'failed', error: 'birth_date is required' }))
})

test('an invitation is for one wallet, and a request is answered within ten minutes', async () => {
  const request = await ask()
  await ada.next(await ada.connect(request.invitationUrl))
  const late = await wallet('late')
  await late.connect(request.invitationUrl).catch(() => undefined)
  await expect(late.next({ timeoutMs: 1500 })).rejects.toThrow(/nothing/)
  const expired = await ask()
  await service.db.collection<any>('didcomm_exchanges').updateOne({ _id: expired.id }, { $set: { expiresAt: new Date(Date.now() - 1000) } })
  await ada.connect(expired.invitationUrl)
  await vi.waitFor(() => expect(results.find((r) => r.id === expired.id)).toMatchObject({ declined: true, error: expect.stringMatching(/expired/) }))
})

test('both exchanges carry on after a restart, before and between messages', async () => {
  const port = Number(new URL(service.publicUrl).port)
  const restart = async () => {
    await service.stop()
    service = await start(port)
  }
  // Restarted between the invitation and the wallet's first message
  const early = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  await restart()
  // …and again while the wallet's holder is thinking about the offer
  let decide = (_: boolean) => {}
  const slow = await wallet('slow', { onOffer: () => new Promise((resolve) => (decide = resolve)) })
  const { connectionId } = await slow.connect(early.invitationUrl)
  await vi.waitFor(async () => expect((await service.agent.getExchange(early.id))?.state).toBe('offered'))
  await restart()
  decide(true)
  expect((await slow.next({ connectionId })).type).toBe('received')
  await service.agent.whenIdle()
  expect(statesOf(early.id)).toEqual(['connected', 'offered', 'issued'])

  const request = await ask()
  await restart()
  expect((await ada.next(await ada.connect(request.invitationUrl))).type).toBe('presented')
  await vi.waitFor(() => expect(results.find((r) => r.id === request.id)).toMatchObject({ holder: ada.did }))
})

test('a result whose handler failed is delivered again after a restart', async () => {
  const port = Number(new URL(service.publicUrl).port)
  await service.stop()
  service = await startService({ dbName, port, issuer: { privateKeyPem: key }, onResult: { login: () => Promise.reject(new Error('database down')) } })
  const request = await ask()
  await ada.next(await ada.connect(request.invitationUrl))
  await service.stop()
  expect(results.find((r) => r.id === request.id)).toBeUndefined()
  service = await start(port)
  await vi.waitFor(() => expect(results.find((r) => r.id === request.id)).toMatchObject({ holder: ada.did, presentation: { holder: ada.did } }))
})

test('a wallet keeps its key, credentials and connections between runs', async () => {
  const { did } = ada
  const count = (await ada.credentials()).length
  await ada.shutdown()
  ada = await wallet('ada')
  expect(ada.did).toBe(did)
  expect(await ada.credentials()).toHaveLength(count)
})

test('the status list: random indexes, one-way revocation, a signed list', async () => {
  const url = 'https://citizens.utopia-world.dev/status/1'
  const list = createStatusList({ db: service.db, issuer: service.agent.did, url, sign: service.agent.sign })
  const [a, b] = [await list.allocate(), await list.allocate()]
  expect(a.entry).toEqual({ id: `${url}#${a.index}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(a.index), statusListCredential: url })
  const { decodeList } = await import('@digitalbazaar/vc-bitstring-status-list')
  const read = async () => {
    const credential = await list.credential()
    expect(await verifyCredential(credential, service.agent.documentLoader)).toEqual({ verified: true })
    return decodeList({ encodedList: credential.credentialSubject.encodedList })
  }
  expect((await read()).getStatus(a.index)).toBe(false)
  expect(await list.revoke(a.index)).toBe(true)
  expect(await list.revoke(a.index)).toBe(false)
  const after = await read()
  expect(after.getStatus(a.index)).toBe(true)
  expect(after.getStatus(b.index)).toBe(false)
  await expect(list.revoke((a.index + 1) % 131072)).rejects.toThrow(/never allocated/)
})
