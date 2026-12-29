// Which names the attachments go by: the ones an exchange was started with, whichever they are.
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DidCommMessageRepository } from '@credo-ts/didcomm'
import { createWallet, type Wallet } from '@cognitive-proof/didcomm-test-wallet'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'

import { type FormatNames, FORMATS, LEGACY_FORMATS, type PresentationResult, verifyPresentation } from '../src/index.js'
import { card, contexts, issuerKeyPem, TYPE_ID } from './fixtures.js'
import { startService } from './service.js'

describe.each<[string, FormatNames | undefined, Record<string, string>]>([
  ['by default', undefined, FORMATS],
  ["with formatNames 'utopia'", 'utopia', LEGACY_FORMATS],
])('%s', (_name, formatNames, names) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'kit-formats-'))
  const results: PresentationResult[] = []
  let service: Awaited<ReturnType<typeof startService>>
  let wallet: Wallet
  beforeAll(async () => {
    service = await startService({
      dbName: `kit-formats-${process.pid}-${formatNames ?? 'default'}`,
      issuer: { privateKeyPem: issuerKeyPem() },
      formatNames,
      onState: { default: () => undefined },
      onResult: { default: (r) => void results.push(r) },
    })
    wallet = await createWallet({ dir, contexts, onOffer: () => true, onRequest: () => true, onAccept: () => true })
  })
  afterAll(async () => {
    await wallet?.shutdown()
    await service?.stop(true)
    rmSync(dir, { recursive: true, force: true })
  })

  test('every message of an exchange uses the same names', async () => {
    const offer = await service.agent.offerCredential({ credential: card(service.agent.did) })
    expect(await wallet.next(await wallet.connect(offer.invitationUrl))).toMatchObject({ type: 'received' })
    const request = await service.agent.requestPresentation({
      domain: 'id.example',
      query: [{ type: TYPE_ID, reveal: ['/credentialSubject/citizen_number'], reason: 'A test' }],
    })
    expect(await wallet.next(await wallet.connect(request.invitationUrl))).toMatchObject({ type: 'presented' })
    await service.agent.whenIdle()
    expect(results).toMatchObject([{ holder: wallet.did }])

    const records = await wallet.credo.dependencyManager.resolve(DidCommMessageRepository).getAll(wallet.credo.context)
    const used = records.flatMap((r) => ((r.message as { formats?: { format: string }[] }).formats ?? []).map((f) => f.format))
    expect([...new Set(used)].sort()).toEqual(Object.values(names).sort())
  })

  test('terms are agreed to under the same names', async () => {
    const id = 'urn:uuid:terms'
    const offer = await service.agent.offerCredential({ credential: { ...card(service.agent.did), id } })
    expect(await wallet.next(await wallet.connect(offer.invitationUrl))).toMatchObject({ type: 'received' })
    const request = await service.agent.requestPresentation({
      domain: 'id.example',
      query: [{ type: TYPE_ID, id, accept: true, reveal: [], reason: 'Do you agree?' }],
    })
    expect(await wallet.next(await wallet.connect(request.invitationUrl))).toMatchObject({ type: 'accepted' })
    await service.agent.whenIdle()
    const result = results.find((r) => r.id === request.id) as Extract<PresentationResult, { presentation: unknown }>
    const { presentation, challenge, domain } = result
    expect(await verifyPresentation(presentation, { challenge, domain, documentLoader: service.agent.documentLoader })).toEqual({ verified: true, holder: wallet.did, statement: 'accept' })

    const records = await wallet.credo.dependencyManager.resolve(DidCommMessageRepository).getAll(wallet.credo.context)
    const used = records.flatMap((r) => ((r.message as { formats?: { format: string }[] }).formats ?? []).map((f) => f.format))
    // Another request and presentation, and still no other names
    expect(used.filter((f) => f === names.presentation)).toHaveLength(2)
    expect([...new Set(used)].sort()).toEqual(Object.values(names).sort())
  })
})
