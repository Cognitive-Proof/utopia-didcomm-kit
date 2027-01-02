import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

import { Ajv2020 } from 'ajv/dist/2020.js'
import { afterAll, afterEach, beforeAll, expect, test, vi } from 'vitest'

import { createStatusList, type Json, type PresentationResult, readStatus, type StateEvent, verifyCredential, verifyPresentation } from '../src/index.js'
import { createWallet, type Wallet, type WalletOptions } from '@cognitiveproof/didcomm-test-wallet'
import { card, contexts, issuerKeyPem, TYPE_ID } from './fixtures.js'
import { dump, startService } from './service.js'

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
  await vi.waitFor(async () => expect(await dump(service.db)).not.toContain('Starling')) // once the wallet's receipt is in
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
  expect(await dump(service.db)).not.toContain('UT-12345678')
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

const terms = (n: number) => ({ ...card(service.agent.did, { given_name: `Terms ${n}` }), id: `urn:uuid:${n}` })
const agree = (n: number, extra: object = {}) => ask({ query: [{ type: TYPE_ID, id: `urn:uuid:${n}`, accept: true, reveal: [], reason: 'Do you agree?' }], ...extra })
const resultFor = (id: string) => vi.waitFor(() => results.find((r) => r.id === id) ?? expect.fail('no result yet')) as Promise<any>

test('terms: agreed to only when asked as such, whole, and the very ones asked for', async () => {
  const seen: any[] = []
  const signer = await wallet('signer', { onAccept: (view) => (seen.push(view), true), onRequest: () => expect.fail('asked to show, not to agree') })
  for (const n of [1, 2]) await signer.next(await signer.connect((await service.agent.offerCredential({ kind: 'card', credential: terms(n) })).invitationUrl))
  const request = await agree(1) // not the newest
  expect((await signer.next(await signer.connect(request.invitationUrl))).type).toBe('accepted')
  expect(seen).toMatchObject([{ domain: 'id.utopia-world.dev', reason: 'Do you agree?', credential: { id: 'urn:uuid:1', credentialSubject: { given_name: 'Terms 1', family_name: 'Starling' } } }])
  const { presentation, challenge, domain } = await resultFor(request.id)
  const loader = { documentLoader: service.agent.documentLoader }
  expect(await verifyPresentation(presentation, { challenge, domain, ...loader })).toEqual({ verified: true, holder: signer.did, statement: 'accept' })
  expect(presentation.verifiableCredential[0].credentialSubject).toEqual(seen[0].credential.credentialSubject)

  const on = { challenge: 'urn:uuid:1', domain: 'id.utopia-world.dev' }
  expect(await verifyPresentation(await signer.withdraw('urn:uuid:1', on), { ...on, ...loader })).toEqual({ verified: true, holder: signer.did, statement: 'withdraw' })
  await expect(signer.withdraw('urn:uuid:3', on)).rejects.toThrow(/no urn:uuid:3/)
  const missing = await agree(3)
  expect(await signer.next(await signer.connect(missing.invitationUrl))).toMatchObject({ type: 'declined', reason: expect.stringMatching(/no usable/) })
})

test('a wallet that would show anything still agrees to nothing', async () => {
  const eager = await wallet('eager')
  await eager.next(await eager.connect((await service.agent.offerCredential({ kind: 'card', credential: terms(4) })).invitationUrl))
  const request = await agree(4)
  expect((await eager.next(await eager.connect(request.invitationUrl))).type).toBe('declined')
  expect(await resultFor(request.id)).toMatchObject({ declined: true })
})

test('an answer of the other kind is refused: shown for agreed, or agreed for shown', async () => {
  let id = ''
  const change = (to: object) => service.db.collection<any>('didcomm_exchanges').updateOne({ _id: id }, to).then(() => true)
  // The wallet gets one kind of request, and the service checks the answer against the other
  const mixed = await wallet('mixed', {
    onRequest: () => change({ $set: { 'payload.query.0.accept': true } }),
    onAccept: () => change({ $unset: { 'payload.query.0.accept': '' } }),
  })
  await mixed.next(await mixed.connect((await service.agent.offerCredential({ kind: 'card', credential: terms(5) })).invitationUrl))
  for (const [request, error] of [[await ask(), /accepts nothing/], [await agree(5), /more than was asked/]] as const) {
    id = request.id
    expect((await mixed.next(await mixed.connect(request.invitationUrl))).type).toBe('failed')
    expect(await resultFor(id)).toMatchObject({ declined: true, error: expect.stringMatching(error) })
  }
  // Nor is agreeing to other terms
  const other = await wallet('other-terms', { onAccept: () => change({ $set: { 'payload.query.0.id': 'urn:uuid:7' } }) })
  await other.next(await other.connect((await service.agent.offerCredential({ kind: 'card', credential: terms(6) })).invitationUrl))
  const request = await agree(6)
  id = request.id
  await other.next(await other.connect(request.invitationUrl))
  expect(await resultFor(id)).toMatchObject({ declined: true, error: expect.stringMatching(/has no urn:uuid:7/) })
})

test('a request to agree is for one whole credential', async () => {
  for (const asked of [
    [{ type: TYPE_ID, accept: true, reveal: [], reason: 'x' }],
    [{ type: TYPE_ID, id: 'urn:uuid:1', accept: true, reveal: ['/credentialSubject/citizen_number'], reason: 'x' }],
    [{ type: TYPE_ID, id: 'urn:uuid:1', accept: 'yes', reveal: [], reason: 'x' }],
    [{ type: TYPE_ID, id: 'urn:uuid:1', accept: true, reveal: [], reason: 'x' }, ...query()],
  ]) await expect(ask({ query: asked })).rejects.toThrow()
})

test('what is sent is what was shown, whatever came in meanwhile', async () => {
  let busy: Wallet
  const second = { ...card(service.agent.did, { citizen_number: 'UT-NEWER' }) }
  busy = await wallet('busy', {
    onRequest: async () => {
      const [first] = await busy.credentials()
      await busy.credo.genericRecords.save({ content: { credential: { ...first!.credential, credentialSubject: { ...first!.credential.credentialSubject, ...second.credentialSubject } } as never, types: first!.types, receivedAt: '2999-01-01' }, tags: { kind: 'credential' } })
      return true
    },
  })
  await busy.next(await busy.connect((await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })).invitationUrl))
  const request = await ask()
  expect((await busy.next(await busy.connect(request.invitationUrl))).type).toBe('presented')
  expect((await resultFor(request.id)).presentation.verifiableCredential[0].credentialSubject.citizen_number).toBe('UT-12345678')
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
  const read = async (index: number) => {
    const credential = await list.credential()
    expect(await verifyCredential(credential, service.agent.documentLoader)).toEqual({ verified: true })
    return readStatus(credential, index)
  }
  expect(await read(a.index)).toBe(false)
  expect(await list.revoke(a.index)).toBe(true)
  expect(await list.revoke(a.index)).toBe(false)
  expect(await read(a.index)).toBe(true)
  expect(await read(b.index)).toBe(false)
  await expect(list.revoke((a.index + 1) % 131072)).rejects.toThrow(/never allocated/)
})

test('the dates of revocation: an entry for each revoked index, signed, and the same as the list', async () => {
  const url = 'https://citizens.utopia-world.dev/status/dates-test'
  let signings = 0
  const sign = (credential: Json) => (signings++, service.agent.sign(credential))
  const open = () => createStatusList({ db: service.db, issuer: service.agent.did, url, sign })
  const list = open()
  const ajv = new Ajv2020({ allowUnionTypes: true })
  ajv.addSchema(JSON.parse(readFileSync(new URL('./card-evidence.schema.json', import.meta.url), 'utf8')), 'cards')
  const fits = ajv.getSchema('cards#/$defs/revocationDates')!
  const indexes = [await list.allocate(), await list.allocate(), await list.allocate()].map((a) => a.index)
  const look = async (from = list) => {
    const [bits, dates] = await Promise.all([from.credential(), from.revocationDates()])
    expect(fits(dates), JSON.stringify(fits.errors)).toBe(true)
    expect(await verifyCredential(dates, service.agent.documentLoader)).toEqual({ verified: true })
    expect(dates).toMatchObject({ id: `${url}/dates`, credentialSubject: { id: url }, proof: { cryptosuite: 'ecdsa-rdfc-2019' } })
    expect([dates.issuer, dates.validFrom, dates.validUntil]).toEqual([bits.issuer, bits.validFrom, bits.validUntil])
    expect(Date.parse(dates.validUntil as string) - Date.parse(dates.validFrom as string)).toBe(24 * 60 * 60_000)
    const { revocations } = dates.credentialSubject as { revocations: { statusListIndex: string; revokedAt: string }[] }
    for (const index of indexes) expect(revocations.filter((r) => r.statusListIndex === String(index))).toHaveLength((await readStatus(bits, index)) ? 1 : 0)
    return { dates, revocations }
  }
  expect((await look()).revocations).toEqual([])

  const before = Date.now()
  await list.revoke(indexes[1]!)
  const after = Date.now()
  const { dates, revocations } = await look()
  // Nothing but these two
  expect(revocations).toEqual([{ statusListIndex: String(indexes[1]), revokedAt: expect.any(String) }])
  const at = Date.parse(revocations[0]!.revokedAt)
  expect(at).toBeGreaterThanOrEqual(before)
  expect(at).toBeLessThan(after + 1000)

  // A changed date doesn't verify
  const changed = structuredClone(dates) as any
  changed.credentialSubject.revocations[0].revokedAt = '2026-01-01T00:00:00Z'
  expect((await verifyCredential(changed, service.agent.documentLoader)).verified).toBe(false)

  // Signed again only on a change, and the first date stays. Revoked by another instance, it shows here too
  const count = signings
  expect((await look()).dates).toEqual(dates)
  expect(signings).toBe(count)
  await list.revoke(indexes[1]!)
  await open().revoke(indexes[0]!)
  const both = (await look()).revocations
  expect(both).toHaveLength(2)
  expect(both).toContainEqual(revocations[0])

  // And again when it gets old, as the list is
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 61 * 60_000 })
  try {
    expect(Date.parse((await look()).dates.validFrom as string)).toBeGreaterThan(Date.parse(dates.validFrom as string) + 60 * 60_000)
  } finally {
    vi.useRealTimers()
  }
})
