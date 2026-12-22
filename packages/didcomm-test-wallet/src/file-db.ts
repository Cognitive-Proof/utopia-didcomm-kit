// A small Db over one JSON file, for the headless wallet: the few MongoDB operations storage.ts uses, held in memory
// and written out (atomically) after each change. One process at a time: a lock file says who has it.
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import path from 'node:path'

import type { Db } from '@cognitive-proof/didcomm-kit/internal'

type Doc = { _id: string; [key: string]: any }
type Filter = Record<string, any>

const equal = (value: unknown, wanted: unknown) => (Array.isArray(value) ? value.includes(wanted) : value === wanted)

export function matches(doc: Doc, filter: Filter): boolean {
  return Object.entries(filter).every(([key, wanted]) => {
    if (key === '$and') return wanted.every((f: Filter) => matches(doc, f))
    if (key === '$or') return wanted.some((f: Filter) => matches(doc, f))
    if (key === '$nor') return !wanted.some((f: Filter) => matches(doc, f))
    if (key.startsWith('$')) throw new Error(`file database: ${key} is not supported`)
    if (wanted !== null && typeof wanted === 'object') {
      if (Object.keys(wanted).join() !== '$in') throw new Error(`file database: ${JSON.stringify(wanted)} is not supported`)
      return wanted.$in.some((w: unknown) => equal(doc[key], w))
    }
    return equal(doc[key], wanted)
  })
}

export class FileDb implements Db {
  readonly #file: string
  readonly #lock: string
  readonly #data: Record<string, Record<string, Doc>>

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    this.#file = path.join(dir, 'wallet.json')
    this.#lock = path.join(dir, 'wallet.lock')
    this.#acquire()
    this.#data = existsSync(this.#file) ? JSON.parse(readFileSync(this.#file, 'utf8')) : {}
  }

  #acquire(retry = true) {
    try {
      const fd = openSync(this.#lock, 'wx', 0o600)
      writeSync(fd, String(process.pid))
      closeSync(fd)
    } catch (error) {
      if ((error as { code?: string }).code !== 'EEXIST') throw error
      const pid = Number(readFileSync(this.#lock, 'utf8'))
      let alive = true
      try {
        process.kill(pid, 0)
      } catch (e) {
        alive = (e as { code?: string }).code === 'EPERM'
      }
      if (alive || !retry) throw new Error(`this wallet is in use by process ${pid} (${this.#lock})`)
      rmSync(this.#lock, { force: true })
      this.#acquire(false)
    }
  }

  close() {
    rmSync(this.#lock, { force: true })
  }

  #write() {
    const next = `${this.#file}.next`
    writeFileSync(next, JSON.stringify(this.#data), { mode: 0o600 })
    renameSync(next, this.#file)
  }

  collection(name: string) {
    const docs = (this.#data[name] ??= {})
    const all = (filter: Filter) => Object.values(docs).filter((doc) => matches(doc, filter))
    const cursor = (list: Doc[]) => ({
      sort: (by: Record<string, number>) => cursor([...list].sort((a, b) => {
        for (const [key, dir] of Object.entries(by)) if (a[key] !== b[key]) return (a[key] < b[key] ? -1 : 1) * dir
        return 0
      })),
      skip: (n: number) => cursor(list.slice(n)),
      limit: (n: number) => cursor(list.slice(0, n)),
      toArray: async () => list.map((doc) => structuredClone(doc)),
    })
    return {
      createIndex: async () => name,
      countDocuments: async (filter: Filter) => all(filter).length,
      find: (filter: Filter) => cursor(all(filter)),
      findOne: async (filter: Filter) => structuredClone(all(filter)[0] ?? null),
      insertOne: async (doc: Doc) => {
        if (Object.hasOwn(docs, doc._id)) throw Object.assign(new Error('duplicate key'), { code: 11000 })
        docs[doc._id] = structuredClone(doc)
        this.#write()
      },
      replaceOne: async (filter: Filter, doc: Doc, options?: { upsert?: boolean }) => {
        const found = all(filter)[0]
        if (!found && !options?.upsert) return { matchedCount: 0 }
        docs[found?._id ?? doc._id] = structuredClone(doc)
        this.#write()
        return { matchedCount: found ? 1 : 0 }
      },
      deleteOne: async (filter: Filter) => {
        const found = all(filter)[0]
        if (found) delete docs[found._id]
        this.#write()
        return { deletedCount: found ? 1 : 0 }
      },
      deleteMany: async (filter: Filter) => {
        const found = all(filter)
        for (const doc of found) delete docs[doc._id]
        this.#write()
        return { deletedCount: found.length }
      },
    }
  }
}
