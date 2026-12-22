import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

import { LogLevel } from '@credo-ts/core'
import { afterAll, beforeAll, beforeEach, expect, test, vi } from 'vitest'

import type { PresentationResult, StateEvent } from '../src/index.js'
import { createLogger } from '../src/log.js'
import { createWallet, type Wallet } from '@cognitive-proof/didcomm-test-wallet'
import { card, contexts, issuerKeyPem, TYPE_ID } from './fixtures.js'
import { dump, startService, withDecoded } from './service.js'

const dir = mkdtempSync(path.join(tmpdir(), 'utopia-forget-'))
const dbName = `kit-forget-${process.pid}-${Date.now()}`
let service: Awaited<ReturnType<typeof startService>>
let ada: Wallet
let onResult: (r: PresentationResult) => unknown = () => undefined
let onState: (e: StateEvent) => unknown = () => undefined
const logged: string[] = []

const count = async () => {
  const [exchanges, records, keys] = await Promise.all(['didcomm_exchanges', 'didcomm_records', 'didcomm_keys'].map((n) => service.db.collection(n).countDocuments()))
  return { exchanges, records, keys }
}
// The storage version record is all a new agent has
const NOTHING = { exchanges: 0, records: 1, keys: 0 }
const ask = (extra: object = {}) =>
  service.agent.requestPresentation({ kind: 'check', domain: 'store.utopia-world.dev', query: [{ type: TYPE_ID, reveal: ['/credentialSubject/citizen_number'], reason: 'r' }], ...extra })

beforeAll(async () => {
  for (const level of ['info', 'warn', 'error', 'log', 'debug'] as const) vi.spyOn(console, level).mockImplementation((...args) => void logged.push(args.map(String).join(' ')))
  service = await startService({ dbName, issuer: { privateKeyPem: issuerKeyPem() }, onState: { card: (e) => onState(e) }, onResult: { check: (r) => onResult(r) } })
  ada = await createWallet({ dir, contexts, onOffer: () => true, onRequest: () => true })
  const offer = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  expect((await ada.next(await ada.connect(offer.invitationUrl))).type).toBe('received')
  await service.agent.whenIdle()
  await service.agent.forget(offer.id)
})
beforeEach(async () => {
  onResult = onState = () => undefined
  expect(await count()).toEqual(NOTHING)
})
afterAll(async () => {
  await ada?.shutdown()
  await service?.stop(true)
  rmSync(dir, { recursive: true, force: true })
  vi.restoreAllMocks()
  // Through all of the above, at the default log level
  expect(withDecoded(logged.join('\n'))).not.toMatch(/UT-12345678|Starling/)
})

test.each([['waiting for it', true], ['not waiting for it', false]])('in onResult, %s: the wallet gets its answer, and nothing is left', async (_name, wait) => {
  let seen: PresentationResult | undefined
  onResult = async (r) => {
    seen = r
    const gone = service.agent.forget(r.id)
    if (wait) await gone
  }
  const { invitationUrl } = await ask()
  expect((await ada.next(await ada.connect(invitationUrl))).type).toBe('presented')
  await service.agent.whenIdle()
  expect(seen).toMatchObject({ presentation: expect.anything() })
  expect(await count()).toEqual(NOTHING)
  expect(await dump(service.db)).not.toContain(ada.did)
})

test('in onState, once issued: the wallet still gets the credential', async () => {
  onState = (e) => (e.state === 'issued' ? service.agent.forget(e.id) : undefined)
  const { invitationUrl } = await service.agent.offerCredential({ kind: 'card', credential: card(service.agent.did) })
  expect((await ada.next(await ada.connect(invitationUrl))).type).toBe('received')
  await vi.waitFor(async () => expect(await count()).toEqual(NOTHING))
})

test('a connection stays while another exchange uses it', async () => {
  let connectionId = ''
  onResult = (r) => void (connectionId = r.connectionId!)
  const first = await ask()
  const walletSide = await ada.connect(first.invitationUrl)
  await ada.next(walletSide)
  await service.agent.whenIdle()
  const second = await ask({ connectionId })
  await service.agent.forget(first.id)
  expect(await service.agent.getExchange(first.id)).toBeNull()
  expect((await ada.next(walletSide)).type).toBe('presented')
  await service.agent.whenIdle()
  expect(await service.agent.getExchange(second.id)).toMatchObject({ state: 'presented' })
  await service.agent.forget(second.id)
})

test('forgetOlderThan: invitations nobody answered go, newer ones still work', async () => {
  const old = await Promise.all([ask(), ask()])
  await new Promise((resolve) => setTimeout(resolve, 20))
  const date = new Date()
  const fresh = await ask()
  expect(await service.agent.forgetOlderThan(date)).toBe(2)
  for (const { id } of old) expect(await service.agent.getExchange(id)).toBeNull()
  expect(await count()).toEqual({ exchanges: 1, records: 3, keys: 2 })
  expect((await ada.next(await ada.connect(fresh.invitationUrl))).type).toBe('presented')
  await service.agent.whenIdle()
  expect(await service.agent.forgetOlderThan(new Date(Date.now() + 1000))).toBe(1)
  await expect(service.agent.forgetOlderThan(new Date('soon'))).rejects.toThrow(/date/)
})

test('unknown and forgotten ids are fine; a deletion cut short is finished later', async () => {
  await service.agent.forget('no-such-exchange')
  const { id } = await ask()
  await service.db.collection('didcomm_exchanges').updateOne({ _id: id as never }, { $set: { forgetting: true, updatedAt: new Date(0) } })
  expect(await service.agent.getExchange(id)).toBeNull()
  await service.agent.resume()
  await service.agent.whenIdle()
  expect(await count()).toEqual(NOTHING)
  await service.agent.forget(id)
})

test('the log has ids and stacks, not contents', () => {
  const before = logged.length
  const error = Object.assign(new Error('did not validate', { cause: new Error('why') }), { target: { secret: 'glucose 5.4' } })
  createLogger(LogLevel.Warn).error('Aborting', { message: { secret: 'glucose 5.4' }, errors: [{ target: 'glucose 5.4' }], connectionId: 'c-1', error })
  createLogger(LogLevel.Warn).info('not at this level')
  const [line, ...rest] = logged.slice(before)
  expect(rest).toEqual([])
  expect(line).toMatch(/ERROR: Aborting[\s\S]*c-1[\s\S]*did not validate[\s\S]*why/)
  expect(line).not.toContain('glucose')
})
