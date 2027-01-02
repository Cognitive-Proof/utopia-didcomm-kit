// A Bitstring Status List (W3C), purpose revocation, with its state in MongoDB: which indexes are taken, and which of
// those are revoked. Indexes are random, so an index says nothing about when a credential was issued. The list can't say
// since when an index is revoked, so each revocation also gets a signed date: "Revocation date" in the CAWG ZCAP
// Delegation Profile.
import { randomInt } from 'node:crypto'

import { createCredential, createList, decodeList } from '@digitalbazaar/vc-bitstring-status-list'

import type { Credential } from './credentials.js'
import type { Db } from './db.js'
import { type Json, REVOCATION_DATE, VC_V2 } from './documents.js'

// The specification's minimum, for the holders' privacy: 16 KiB of bits
const LENGTH = 131_072
const FRESH_MS = 60 * 60_000
const VALID_MS = 24 * 60 * 60_000
const seconds = (date: Date) => `${date.toISOString().slice(0, 19)}Z`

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
  /** When this index was revoked: a RevocationDateCredential, to publish at `url`/dates/`index`. Undefined if it isn't revoked. */
  revocationDate(index: number | string): Promise<Credential | undefined>
}

export function createStatusList({ db, issuer, url, sign }: StatusListOptions): StatusList {
  const indexes = db.collection('status_indexes')
  const id = (index: number | string) => {
    if (!/^\d+$/.test(String(index)) || Number(index) >= LENGTH) throw new Error(`not a status list index: ${index}`)
    return `${url}#${Number(index)}`
  }
  let signed: { revoked: string; at: number; credential: Promise<Json> } | undefined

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
      const found = await indexes.findOne({ _id: id(index) })
      if (!found) throw new Error(`index ${index} was never allocated`)
      if (found.revoked) return false
      const now = Date.now()
      // The next whole second but one: signing takes a moment, and it may not be before the revocation shows
      const revokedAt = new Date((Math.ceil(now / 1000) + 1) * 1000)
      const revocationDate = await sign({
        '@context': [VC_V2, REVOCATION_DATE],
        id: `${url}/dates/${Number(index)}`,
        type: ['VerifiableCredential', 'RevocationDateCredential'],
        issuer,
        validFrom: seconds(new Date(now)),
        credentialSubject: { id: url, type: 'RevocationDate', statusListIndex: String(Number(index)), revokedAt: seconds(revokedAt) },
      })
      // In one write, so nothing is revoked without its date
      const result = await indexes.updateOne({ _id: id(index), revoked: false }, { $set: { revoked: true, revokedAt, revocationDate } })
      return result.modifiedCount > 0
    },
    async isRevoked(index) {
      return Boolean((await indexes.findOne({ _id: id(index) }))?.revoked)
    },
    async revocationDate(index) {
      return (await indexes.findOne({ _id: `${url}#${index}` }))?.revocationDate as Credential | undefined
    },
    async credential() {
      // Asked of the database each time, so a revocation on any instance shows at once; signed again only on a change
      const docs: { index: number }[] = await indexes.find({ list: url, revoked: true }).toArray()
      const taken = docs.map((d) => d.index).sort((a, b) => a - b)
      const revoked = taken.join()
      const now = Date.now()
      if (!signed || signed.revoked !== revoked || now - signed.at > FRESH_MS) {
        const make = async () => {
          const list = await createList({ length: LENGTH })
          for (const index of taken) list.setStatus(index, true)
          return sign({
            ...(await createCredential({ id: url, list, statusPurpose: 'revocation' })),
            issuer,
            validFrom: new Date(now).toISOString(),
            validUntil: new Date(now + VALID_MS).toISOString(),
          })
        }
        const entry = { revoked, at: now, credential: make() }
        signed = entry
        entry.credential.catch(() => signed === entry && (signed = undefined))
      }
      return (await signed.credential) as Credential
    },
  }
}

/** What a published list says about an index. Check the list's proof first (verifyCredential). */
export async function readStatus(list: Json, index: number | string): Promise<boolean> {
  const { encodedList } = list.credentialSubject as { encodedList: string }
  return (await decodeList({ encodedList })).getStatus(Number(index)) as boolean
}
