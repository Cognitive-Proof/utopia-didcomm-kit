// Deleting what an exchange left in the database: Credo's records of it, and, once no other exchange uses its
// connection, the connection, the invitation, and the DIDs and keys made for them.
import { type Agent, type BaseRecord, DidDocumentRole, DidRecord, RecordNotFoundError } from '@credo-ts/core'
import { DidCommConnectionRecord, DidCommCredentialExchangeRecord, DidCommMessageRecord, DidCommOutOfBandRecord, DidCommProofExchangeRecord } from '@credo-ts/didcomm'

import type { MongoStorageService } from './storage.js'

type Left = { type: 'offer' | 'request'; credoId?: string; connectionId?: string; outOfBandId?: string }

/** Every step is a delete that may find nothing, so a purge that stopped halfway can be run again. */
export async function purge(credo: Agent, storage: MongoStorageService<BaseRecord>, exchange: Left, connectionInUse: (id: string) => Promise<boolean>) {
  const context = credo.context
  const store = storage as MongoStorageService<any>
  if (exchange.credoId) {
    const id = exchange.credoId
    await store.deleteByQuery(context, DidCommMessageRecord, { associatedRecordId: id })
    await deleteIfThere(exchange.type === 'offer' ? DidCommCredentialExchangeRecord : DidCommProofExchangeRecord, id)
  }

  const connections: DidCommConnectionRecord[] = exchange.outOfBandId ? await store.findByQuery(context, DidCommConnectionRecord, { outOfBandId: exchange.outOfBandId }) : []
  if (exchange.connectionId && !connections.some((c) => c.id === exchange.connectionId)) {
    const connection = await store.getById(context, DidCommConnectionRecord, exchange.connectionId).catch(ifMissing(undefined))
    if (connection) connections.push(connection)
  }
  for (const { id } of connections) if (await connectionInUse(id)) return

  const invitationIds = new Set([exchange.outOfBandId, ...connections.map((c) => c.outOfBandId)].filter((id) => id !== undefined))
  const ours = new Set<string>()
  const theirs = new Set<string>()
  for (const connection of connections) {
    for (const did of [connection.did, ...connection.previousDids]) if (did) ours.add(did)
    for (const did of [connection.theirDid, ...connection.previousTheirDids]) if (did) theirs.add(did)
  }
  for (const id of invitationIds) {
    const invitation: DidCommOutOfBandRecord | undefined = await store.getById(context, DidCommOutOfBandRecord, id).catch(ifMissing(undefined))
    const did = (invitation?.getTags() as { recipientDid?: string } | undefined)?.recipientDid
    if (did) ours.add(did)
  }

  // The DIDs first: they are found through the records deleted after them
  for (const did of ours) {
    for (const record of await didRecords(did, DidDocumentRole.Created)) {
      for (const { kmsKeyId } of record.keys ?? []) await credo.kms.deleteKey({ keyId: kmsKeyId })
      await deleteIfThere(DidRecord, record.id)
    }
  }
  for (const did of theirs) {
    // A wallet may use one DID for several connections
    const others: DidCommConnectionRecord[] = await store.findByQuery(context, DidCommConnectionRecord, { theirDid: did })
    if (others.some((c) => !connections.some((mine) => mine.id === c.id))) continue
    for (const record of await didRecords(did, DidDocumentRole.Received)) await deleteIfThere(DidRecord, record.id)
  }
  for (const id of invitationIds) await deleteIfThere(DidCommOutOfBandRecord, id)
  for (const { id } of connections) await deleteIfThere(DidCommConnectionRecord, id)

  function didRecords(did: string, role: DidDocumentRole): Promise<DidRecord[]> {
    return store.findByQuery(context, DidRecord, { role, $or: [{ did }, { alternativeDids: [did] }] })
  }
  async function deleteIfThere(recordClass: any, id: string) {
    await store.deleteById(context, recordClass, id).catch(ifMissing(undefined))
  }
}

const ifMissing =
  <T>(value: T) =>
  (error: Error) => {
    if (!(error instanceof RecordNotFoundError)) throw error
    return value
  }
