// A Bitstring Status List (W3C), purpose revocation, with its state in MongoDB: which indexes are taken, and which of
// those are revoked. Indexes are random, so an index says nothing about when a credential was issued. Beside it, the
// dates of those revocations, which the status list has no place for: "Revocation dates" in the CAWG ZCAP Delegation
// Profile.
import { randomInt } from 'node:crypto'

import { createCredential, createList, decodeList } from '@digitalbazaar/vc-bitstring-status-list'

import type { Credential } from './credentials.js'
import type { Db } from './db.js'
import { type Json, REVOCATION_DATES, VC_V2 } from './documents.js'

// The specification's minimum, for the holders' privacy: 16 KiB of bits
const LENGTH = 131_072
const FRESH_MS = 60 * 60_000
const VALID_MS = 24 * 60 * 60_000

/** In whole seconds, as the dates' schema has them. */
const seconds = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`

export type StatusListOptions = {
  db: Db
  /** The issuer's DID. */
  issuer: string
  /** The list's URL, e.g. https://citizens.utopia-world.dev/status/1 */
  url: string
  /** Signs the list and the dates: `agent.sign`. */
  sign: (credential: Json) => Promise<Json>
}
export type StatusEntry = {
  id: string
  type: 'BitstringStatusListEntry'
  statusPurpose: 'revocation'
  statusListIndex: string
  statusListCredential: string
}
export type StatusList = {
  /** Take a random free index: `entry` is the credential's credentialStatus, `index` is what revoke() takes. */
  allocate(): Promise<{ index: number; entry: StatusEntry }>
  /** One-way. True if it wasn't revoked before. */
  revoke(index: number | string): Promise<boolean>
  isRevoked(index: number | string): Promise<boolean>
  /** The signed BitstringStatusListCredential, to publish at `url`. */
  credential(): Promise<Credential>
  /** The signed RevocationDatesCredential, to publish at `url` followed by `/dates`: when each index was revoked. */
  revocationDates(): Promise<Credential>
}

export function createStatusList({ db, issuer, url, sign }: StatusListOptions): StatusList {
  const indexes = db.collection('status_indexes')
  const id = (index: number | string) => {
    if (!/^\d+$/.test(String(index)) || Number(index) >= LENGTH) throw new Error(`not a status list index: ${index}`)
    return `${url}#${Number(index)}`
  }

  type Revoked = { index: number; revokedAt: Date }
  type Document = 'list' | 'dates'
  /** What the database said, and what has been signed of it. Both documents are made from the same one. */
  type Snapshot = { key: string; at: number; revoked: Revoked[]; signed: Partial<Record<Document, Promise<Json>>> }
  let latest: Snapshot | undefined

  // Asked of the database each time, so a revocation on any instance shows at once; signed again only on a change
  async function snapshot(): Promise<Snapshot> {
    // Before reading: a revocation during it may be missing, and the documents mustn't say they are from after it
    const now = Date.now()
    const docs: Revoked[] = await indexes.find({ list: url, revoked: true }).toArray()
    const revoked = docs.sort((a, b) => a.index - b.index)
    const key = revoked.map((d) => d.index).join()
    if (!latest || latest.key !== key || now - latest.at > FRESH_MS) latest = { key, at: now, revoked, signed: {} }
    return latest
  }

  const make: Record<Document, (from: Snapshot) => Promise<Json>> = {
    async list({ at, revoked }) {
      const list = await createList({ length: LENGTH })
      for (const { index } of revoked) list.setStatus(index, true)
      return {
        ...(await createCredential({ id: url, list, statusPurpose: 'revocation' })),
        issuer,
        validFrom: seconds(at),
        validUntil: seconds(at + VALID_MS),
      }
    },
    async dates({ at, revoked }) {
      return {
        '@context': [VC_V2, REVOCATION_DATES],
        id: `${url}/dates`,
        type: ['VerifiableCredential', 'RevocationDatesCredential'],
        issuer,
        validFrom: seconds(at),
        validUntil: seconds(at + VALID_MS),
        credentialSubject: {
          id: url,
          type: 'RevocationDates',
          // Rounded up: never a time before the revocation was published
          revocations: revoked.map(({ index, revokedAt }) => ({ statusListIndex: String(index), revokedAt: seconds(Math.ceil(revokedAt.getTime() / 1000) * 1000) })),
        },
      }
    },
  }

  async function publish(document: Document): Promise<Credential> {
    const from = await snapshot()
    const { signed } = from
    const made = (signed[document] ??= make[document](from).then(sign))
    // Tried again next time
    made.catch(() => signed[document] === made && delete signed[document])
    return (await made) as Credential
  }

  return {
    async allocate() {
      for (let attempt = 0; attempt < 50; attempt++) {
        const index = randomInt(LENGTH)
        try {
          await indexes.insertOne({ _id: id(index), list: url, index, revoked: false, allocatedAt: new Date() })
        } catch (error) {
          if ((error as { code?: number }).code === 11000) continue
          throw error
        }
        return {
          index,
          entry: { id: id(index), type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(index), statusListCredential: url },
        }
      }
      throw new Error(`the status list ${url} is full: start another`)
    },
    async revoke(index) {
      const result = await indexes.updateOne({ _id: id(index), revoked: false }, { $set: { revoked: true, revokedAt: new Date() } })
      if (result.modifiedCount === 0 && !(await indexes.findOne({ _id: id(index) }))) throw new Error(`index ${index} was never allocated`)
      return result.modifiedCount > 0
    },
    async isRevoked(index) {
      return Boolean((await indexes.findOne({ _id: id(index) }))?.revoked)
    },
    credential: () => publish('list'),
    revocationDates: () => publish('dates'),
  }
}

/** What a published list says about an index. Check the list's proof first (verifyCredential). */
export async function readStatus(list: Json, index: number | string): Promise<boolean> {
  const { encodedList } = list.credentialSubject as { encodedList: string }
  return (await decodeList({ encodedList })).getStatus(Number(index)) as boolean
}
