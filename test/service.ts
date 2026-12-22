// A little service for the tests: runs in a process of its own when the test needs to stop and restart it.
import express from 'express'
import { MongoClient } from 'mongodb'
import type { AddressInfo } from 'node:net'

import { type AgentOptions, createAgent } from '../src/index.js'
import { contexts } from './fixtures.js'

export const MONGODB_URI = process.env.MONGODB_URI ?? 'mongodb://127.0.0.1:27101'

export async function startService(options: Partial<AgentOptions> & { dbName: string; port?: number }) {
  const { dbName, port = 0, ...rest } = options
  const mongo = await new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 3000 }).connect()
  const app = express()
  const server = app.listen(port, '127.0.0.1')
  await new Promise((resolve) => server.once('listening', resolve))
  const publicUrl = `http://localhost:${(server.address() as AddressInfo).port}`
  const agent = await createAgent({ app, publicUrl, db: mongo.db(dbName), walletKey: 'test-wallet-key-0123456789', label: 'Test Office', contexts, ...rest })
  return {
    agent,
    publicUrl,
    app,
    db: mongo.db(dbName),
    async stop(drop = false) {
      await agent.shutdown()
      server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      if (drop) await mongo.db(dbName).dropDatabase()
      await mongo.close()
    },
  }
}

/** Everything in the kit's collections as text, with base64 (as attachments are) decoded too. */
export async function dump(db: { collection(name: string): any }) {
  const docs = await Promise.all(['didcomm_exchanges', 'didcomm_records', 'didcomm_keys'].map((name) => db.collection(name).find().toArray()))
  return withDecoded(JSON.stringify(docs))
}
export const withDecoded = (text: string) => [text, ...(text.match(/[A-Za-z0-9+/_-]{40,}/g) ?? []).map((part) => Buffer.from(part, 'base64').toString('latin1'))].join('\n')
