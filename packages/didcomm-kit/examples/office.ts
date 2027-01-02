// The smallest service: issues a card and asks for its number back. With MongoDB on MONGODB_URI:
//
//   npx tsx packages/didcomm-kit/examples/office.ts
//   export WALLET_HOSTS=example.org=http://localhost:4199   # where the wallet gets the context
//   npx didcomm-test-wallet accept  "$(curl -s -XPOST localhost:4199/offer)"
//   npx didcomm-test-wallet present "$(curl -s -XPOST localhost:4199/login)"
import { generateKeyPairSync } from 'node:crypto'

import express from 'express'
import { MongoClient } from 'mongodb'

import { createAgent, createStatusList, type StatusList, verifyPresentation } from '../src/index.js'

const port = 4199
const publicUrl = `http://localhost:${port}`
const CONTEXT = `https://example.org/contexts/Card/v1.jsonld`
const TYPE = `https://example.org/credentials/Card/v1`
const context = { '@context': { '@protected': true, CardCredential: 'https://example.org/vocab/CardCredential', number: 'https://example.org/vocab/number', colour: 'https://example.org/vocab/colour' } }

const mongo = await new MongoClient(process.env.MONGODB_URI ?? 'mongodb://127.0.0.1:27017').connect()
const db = mongo.db('kit-example')
const app = express()
app.get('/contexts/Card/v1.jsonld', (_req, res) => void res.json(context))

const agent = await createAgent({
  app,
  publicUrl,
  db,
  walletKey: 'example-wallet-key',
  label: 'Example Office',
  contexts: { [CONTEXT]: context },
  // A real issuer reads its key and certificates from mounted files
  issuer: { privateKeyPem: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string },
  // Handlers are registered here, by kind, so they are there after a restart
  onState: { card: ({ id, state, error }) => console.log('card', id, state, error ?? '') },
  onResult: {
    async login(result) {
      if (result.declined) return console.log('login declined', result.error ?? '')
      const { presentation, challenge, domain } = result
      // A real service posts these to the verifier, which also checks authorization, revocation and shape
      const { verified, error } = await verifyPresentation(presentation, { challenge, domain, documentLoader: agent.documentLoader })
      console.log('login', verified, error ?? '', presentation.verifiableCredential?.[0]?.credentialSubject)
    },
  },
})
const list: StatusList = createStatusList({ db, issuer: agent.did, url: `${publicUrl}/status/1`, sign: agent.sign })

app.get('/status/1', async (_req, res) => void res.json(await list.credential()))
app.get('/status/1/dates/:index', async (req, res) => {
  const date = await list.revocationDate(req.params.index)
  if (date) res.json(date)
  else res.sendStatus(404)
})
app.post('/offer', async (_req, res) => {
  const { entry } = await list.allocate()
  const { invitationUrl } = await agent.offerCredential({
    kind: 'card',
    credential: {
      '@context': ['https://www.w3.org/ns/credentials/v2', CONTEXT],
      type: ['VerifiableCredential', 'CardCredential'],
      issuer: agent.did,
      validFrom: new Date().toISOString(),
      validUntil: new Date(Date.now() + 86_400_000).toISOString(),
      credentialStatus: entry,
      credentialSubject: { number: '42', colour: 'green' }, // no id: the wallet's DID goes there
    },
  })
  res.type('text/plain').send(invitationUrl)
})
app.post('/login', async (_req, res) => {
  const { invitationUrl } = await agent.requestPresentation({
    kind: 'login',
    domain: new URL(publicUrl).host,
    query: [{ type: TYPE, reveal: ['/credentialSubject/number'], reason: 'To know which card this is' }],
  })
  res.type('text/plain').send(invitationUrl)
})
app.listen(port, () => console.log(`example office on ${publicUrl}, issuer ${agent.did}`))
