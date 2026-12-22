// Credo's records and keys in MongoDB (in production, Firestore with MongoDB compatibility) or, for the headless
// wallet, in a file; in place of Askar. With them in a database, a DIDComm exchange survives the instance stopping, so
// a service can scale to zero. From AUTRA-guild's lib/credo-mongo.ts.
//
// - MongoStorageService: Credo's StorageService. One document per record: its JSON, plus its tags as a list of
//   "name=value" strings, encoded as Askar encodes them (booleans as "1"/"0", array tags as one "name:item" tag each),
//   so Credo's tag queries ($and, $or, $not, equality) mean what they mean on Askar.
// - MongoKeyStorage: storage for Credo's NodeKeyManagementService. Private keys are encrypted with AES-256-GCM under a
//   key derived from the wallet key before they're written.
// - FileCollection: just enough of a MongoDB collection, over one JSON file, for the two classes above.
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto'

import {
  type AgentContext,
  type BaseRecord,
  type BaseRecordConstructor,
  type DependencyManager,
  InjectionSymbols,
  JsonTransformer,
  type Kms,
  type Module,
  type Query,
  type QueryOptions,
  RecordDecodingError,
  RecordDuplicateError,
  RecordNotFoundError,
  type StorageService,
  StorageVersionRecord,
} from '@credo-ts/core'
import type { NodeKeyManagementStorage } from '@credo-ts/node'

import type { Db } from './db.js'

// Filters are built here and read by MongoDB or by matches(), so a plain type will do
type Filter<_T> = Record<string, any>
type Collection<_T> = ReturnType<Db['collection']>

type RecordDoc = {
  _id: string
  context: string
  type: string
  rid: string
  value: string
  tags: string[]
  createdAt: Date
}

type KeyDoc = { _id: string; context: string; keyId: string; iv: string; data: string; tag: string }

// Tags as Askar encodes them: strings stay, booleans become "1"/"0", a string "1"/"0" becomes "n__1"/"n__0", and an
// array becomes one "name:item" = "1" tag per item. Undefined and null tags are left out.
function encodeTags(tags: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(tags)) {
    if (value === undefined || value === null) continue
    if (typeof value === 'boolean') out[key] = value ? '1' : '0'
    else if (value === '1' || value === '0') out[key] = `n__${value}`
    else if (Array.isArray(value)) for (const item of value) out[`${key}:${item}`] = '1'
    else out[key] = String(value)
  }
  return out
}

function decodeTags(tags: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(tags)) {
    if (value === '1' && key.includes(':')) {
      const [name, ...rest] = key.split(':')
      const list = out[name!]
      out[name!] = Array.isArray(list) ? [...list, rest.join(':')] : [rest.join(':')]
    } else if (value === '1' || value === '0') out[key] = value === '1'
    else if (value === 'n__1' || value === 'n__0') out[key] = value === 'n__1' ? '1' : '0'
    else out[key] = value
  }
  return out
}

// One string per tag. The separator can't appear in a tag name Credo makes.
const SEP = '\u001f'
const tagEntry = (key: string, value: string) => `${key}${SEP}${value}`
const tagList = (tags: Record<string, unknown>) => Object.entries(encodeTags(tags)).map(([k, v]) => tagEntry(k, v))
function tagsFromList(list: string[]): Record<string, string> {
  return Object.fromEntries(list.map((entry) => [entry.slice(0, entry.indexOf(SEP)), entry.slice(entry.indexOf(SEP) + 1)]))
}

const NEVER: Filter<RecordDoc> = { rid: { $in: [] } }

/** A Credo query as a MongoDB filter on the tag list (WQL semantics, as on Askar). */
export function queryToFilter(query: Query<BaseRecord>): Filter<RecordDoc> {
  const { $and, $or, $not, ...tags } = query as Record<string, unknown> & {
    $and?: Query<BaseRecord>[]
    $or?: Query<BaseRecord>[]
    $not?: Query<BaseRecord>
  }
  const parts: Filter<RecordDoc>[] = tagList(tags).map((entry) => ({ tags: entry }))
  if ($and) parts.push(...$and.map(queryToFilter))
  if ($or) parts.push($or.length ? { $or: $or.map(queryToFilter) } : NEVER)
  if ($not) parts.push({ $nor: [queryToFilter($not)] })
  return parts.length === 0 ? {} : parts.length === 1 ? parts[0]! : { $and: parts }
}

export class MongoStorageService<T extends BaseRecord> implements StorageService<T> {
  readonly supportsCursorPagination = false
  readonly #records: Collection<RecordDoc>

  constructor(db: Db, collection = 'didcomm_records') {
    this.#records = db.collection(collection)
  }

  /** Whether this context has no records at all (a new store). */
  async isEmpty(agentContext: AgentContext) {
    return (await this.#records.countDocuments({ context: agentContext.contextCorrelationId }, { limit: 1 })) === 0
  }

  async createIndexes() {
    await this.#records.createIndex({ context: 1, type: 1, rid: 1 })
    await this.#records.createIndex({ tags: 1 })
  }

  #id(agentContext: AgentContext, type: string, id: string) {
    return `${agentContext.contextCorrelationId}:${type}:${id}`
  }

  #doc(agentContext: AgentContext, record: T): RecordDoc {
    record.updatedAt = new Date()
    return {
      _id: this.#id(agentContext, record.type, record.id),
      context: agentContext.contextCorrelationId,
      type: record.type,
      rid: record.id,
      value: JsonTransformer.serialize(record),
      tags: tagList(record.getTags()),
      createdAt: record.createdAt,
    }
  }

  #instance(doc: RecordDoc, recordClass: BaseRecordConstructor<T>): T {
    let instance: T
    try {
      instance = JsonTransformer.deserialize(doc.value, recordClass)
    } catch (error) {
      throw new RecordDecodingError('Error decoding record', { recordType: recordClass.type, recordId: doc.rid, cause: error as Error })
    }
    instance.id = doc.rid
    instance.replaceTags(decodeTags(tagsFromList(doc.tags)) as never)
    return instance
  }

  async save(agentContext: AgentContext, record: T) {
    try {
      await this.#records.insertOne(this.#doc(agentContext, record))
    } catch (error) {
      if ((error as { code?: number }).code === 11000) {
        throw new RecordDuplicateError(`Record with id ${record.id} already exists`, { recordType: record.type })
      }
      throw error
    }
  }

  async update(agentContext: AgentContext, record: T) {
    const doc = this.#doc(agentContext, record)
    const result = await this.#records.replaceOne({ _id: doc._id }, doc)
    if (result.matchedCount === 0) throw new RecordNotFoundError(`record with id ${record.id} not found.`, { recordType: record.type })
  }

  async delete(agentContext: AgentContext, record: T) {
    await this.deleteById(agentContext, { type: record.type } as BaseRecordConstructor<T>, record.id)
  }

  async deleteById(agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string) {
    const result = await this.#records.deleteOne({ _id: this.#id(agentContext, recordClass.type, id) })
    if (result.deletedCount === 0) throw new RecordNotFoundError(`record with id ${id} not found.`, { recordType: recordClass.type })
  }

  async deleteByQuery(agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, query: Query<T>) {
    const filter = { context: agentContext.contextCorrelationId, type: recordClass.type, ...queryToFilter(query as Query<BaseRecord>) }
    return (await this.#records.deleteMany(filter as Filter<RecordDoc>)).deletedCount
  }

  async getById(agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string) {
    const doc = await this.#records.findOne({ _id: this.#id(agentContext, recordClass.type, id) })
    if (!doc) throw new RecordNotFoundError(`record with id ${id} not found.`, { recordType: recordClass.type })
    return this.#instance(doc, recordClass)
  }

  async getAll(agentContext: AgentContext, recordClass: BaseRecordConstructor<T>) {
    const docs = await this.#records.find({ context: agentContext.contextCorrelationId, type: recordClass.type }).toArray()
    return docs.map((doc: RecordDoc) => this.#instance(doc, recordClass))
  }

  async findByQuery(agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, query: Query<T>, options?: QueryOptions) {
    const filter = { context: agentContext.contextCorrelationId, type: recordClass.type, ...queryToFilter(query as Query<BaseRecord>) }
    let cursor = this.#records.find(filter as Filter<RecordDoc>)
    if (options?.offset !== undefined || options?.limit !== undefined) {
      cursor = cursor.sort({ rid: 1 })
      if (options.offset) cursor = cursor.skip(options.offset)
      if (options.limit) cursor = cursor.limit(options.limit)
    }
    return (await cursor.toArray()).map((doc: RecordDoc) => this.#instance(doc, recordClass))
  }
}

/** Registers a MongoStorageService as the agent's storage. */
export class MongoStorageModule implements Module {
  constructor(private readonly storage: MongoStorageService<BaseRecord>) {}
  register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(InjectionSymbols.StorageService, this.storage)
  }

  // As Askar does when it creates a store: a new store starts at the current storage version, so Credo doesn't take
  // it for an old store that needs migrating.
  async onInitializeContext(agentContext: AgentContext) {
    if (await this.storage.isEmpty(agentContext)) {
      await this.storage.save(agentContext, new StorageVersionRecord({ storageVersion: StorageVersionRecord.frameworkStorageVersion }))
    }
  }
}

export class MongoKeyStorage implements NodeKeyManagementStorage {
  readonly #keys: Collection<KeyDoc>
  readonly #secret: Buffer

  constructor(db: Db, walletKey: string, collection = 'didcomm_keys') {
    if (walletKey.length < 16) throw new Error('the wallet key must be at least 16 characters')
    this.#keys = db.collection(collection)
    // The salt keeps the package's first name: with another, keys already in a database couldn't be read
    this.#secret = scryptSync(walletKey, 'utopia-didcomm-kit-kms-v1', 32)
  }

  #id(agentContext: AgentContext, keyId: string) {
    return `${agentContext.contextCorrelationId}:${keyId}`
  }

  async get(agentContext: AgentContext, keyId: string): Promise<Kms.KmsJwkPrivate | null> {
    const doc = await this.#keys.findOne({ _id: this.#id(agentContext, keyId) })
    if (!doc) return null
    const decipher = createDecipheriv('aes-256-gcm', this.#secret, Buffer.from(doc.iv, 'base64'))
    decipher.setAAD(Buffer.from(doc._id))
    decipher.setAuthTag(Buffer.from(doc.tag, 'base64'))
    const json = Buffer.concat([decipher.update(Buffer.from(doc.data, 'base64')), decipher.final()]).toString('utf8')
    return JSON.parse(json) as Kms.KmsJwkPrivate
  }

  async has(agentContext: AgentContext, keyId: string) {
    return (await this.#keys.countDocuments({ _id: this.#id(agentContext, keyId) }, { limit: 1 })) > 0
  }

  async set(agentContext: AgentContext, keyId: string, jwk: Kms.KmsJwkPrivate) {
    const _id = this.#id(agentContext, keyId)
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.#secret, iv)
    cipher.setAAD(Buffer.from(_id))
    const data = Buffer.concat([cipher.update(JSON.stringify(jwk), 'utf8'), cipher.final()])
    const doc: KeyDoc = {
      _id,
      context: agentContext.contextCorrelationId,
      keyId,
      iv: iv.toString('base64'),
      data: data.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
    }
    await this.#keys.replaceOne({ _id }, doc, { upsert: true })
  }

  async delete(agentContext: AgentContext, keyId: string) {
    return (await this.#keys.deleteOne({ _id: this.#id(agentContext, keyId) })).deletedCount > 0
  }
}
