# @cognitiveproof/didcomm-kit

Issue and ask for selective-disclosure W3C credentials over **DIDComm v2** with [Credo](https://credo.js.org), from a
service's own Express app: exchange state in MongoDB, so a service can restart or scale to zero in the middle, and
revocation status lists. The cryptography is Digital Bazaar's Data Integrity libraries (`ecdsa-sd-2023`,
`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`) and Credo's; none of it is written here.

> Credo's DIDComm v2 support is an alpha. Each release of the kit works with one exact Credo version, its peer
> dependency. Made for [Utopia World](https://utopia-world.dev), a fictional country.

## Use it in a service

```bash
npm install @cognitiveproof/didcomm-kit      # npm adds the right version of Credo
```

```ts
import { createAgent, createStatusList } from '@cognitiveproof/didcomm-kit'

const agent = await createAgent({
  app,                    // Express. Mount the agent before any body parser
  publicUrl,              // https://citizens.utopia-world.dev
  db,                     // a Db from the mongodb driver (any version)
  walletKey,              // encrypts the DIDComm keys in the database, 16+ characters
  label: 'Utopia Citizenship Office',
  contexts: { [CONTEXT_URL]: context },
  issuer: { privateKeyPem, certificatesPem },          // issuers only: P-256 key, chain leaf first
  onState:  { card:  async ({ id, state }) => { … } }, // handlers by exchange kind: they survive restarts
  onResult: { login: async (result) => { … } },
  checkCredential,        // optional: throw to refuse to sign (see ./shacl)
})

// Issue: shows a QR code of invitationUrl
const { id, invitationUrl } = await agent.offerCredential({ kind: 'card', credential })
// Ask for a presentation
const { id, invitationUrl, challenge, expiresAt } = await agent.requestPresentation({ kind: 'login', query, domain: 'id.utopia-world.dev' })
// Either one on an open connection: no invitation. `holder` refuses to issue to anyone else
await agent.offerCredential({ kind: 'result', credential, connectionId, holder })
// Delete everything kept for an exchange, or for all those with no news since a date
await agent.forget(id)
await agent.forgetOlderThan(new Date(Date.now() - 24 * 3600_000))
```

**A new key for the issuer.** `issuer.publishedKeys` is the `keys` of a JWKS with every key it has signed with, and the next
one. Each has a `kid`, its fragment in the DID document, and an old one keeps its `x5c`, where verifiers find its
certificate. The DID document lists them all, so credentials signed with an old key still verify. `privateKeyPem` must be
one of them. Publish a new key before signing with it: resolvers keep DID documents for a while.

[`examples/office.ts`](https://github.com/Cognitive-Proof/utopia-didcomm-kit/blob/release/packages/packages/didcomm-kit/examples/office.ts) is a complete small service.

| | |
|---|---|
| `credential` | VC 2.0, unsigned, `issuer` = `agent.did`, **without `credentialSubject.id`**: the wallet's DID goes there |
| `query` | `[{ type: '<type id>', reveal: ['/credentialSubject/citizen_number'], reason: 'To log you in' }]` |
| `onState` | `{ id, kind, state, connectionId?, holder?, error? }`; `state` is `connected`, `offered`, then `issued`, `declined` or `failed` |
| `onResult` | `{ id, kind, presentation, holder, challenge, domain, connectionId }` or `{ id, kind, declined: true, error?, connectionId? }` |

- **Handlers.** Register them in `createAgent` (or with `agent.onState(kind, fn)` / `agent.onResult(kind, fn)` at
  startup). `kind` defaults to `'default'`. A function passed as `onState`/`onResult` to one call is used for that
  exchange, but is lost on a restart, when the registered one takes over. Delivery is **at least once**: a handler that
  throws is called again (after a restart, or as later messages arrive), so make handlers idempotent by `id`.
- **What the kit checks** of a presentation before `onResult`: the holder's signature, challenge and domain; that the
  request is open and under 10 minutes old; that every credential is bound to the holder and every type asked for is
  there. **It does not check the credentials.** Post `presentation`, `challenge` and `domain` to the verifier
  (`POST /verify-presentation`) and treat anything but `verified: true` as a refusal.
- **Agreeing to terms.** Showing a credential agrees to nothing. To have terms countersigned, issue them as a credential
  with an `id`, then ask with `query: [{ type, id, accept: true, reveal: [], reason }]`. The wallet answers with an
  `AcceptancePresentation` of the whole credential, if its holder agrees. `verifyHolder` and `verifyPresentation` return
  `statement: 'accept'` for it: check for that. A `WithdrawalPresentation` takes the agreement back in the same way
  (`statement: 'withdraw'`). A service gets that however it likes: the kit doesn't send it. Their context,
  `https://utopia-world.dev/contexts/HolderStatement/v1.jsonld`, is pinned here and not published yet.
- **Which credential.** `id` in a query asks for one credential, not the newest of its type.
- **What it keeps.** `didcomm_exchanges` (no claims once an exchange ends), Credo's `didcomm_records` and
  `didcomm_keys` (encrypted), `status_indexes`. Presentations are deleted once `onResult` returns, and issued credentials
  once the wallet acknowledges them. The rest (state, connection, invitation, DIDs and keys) stays until you forget it.
  No transactions, change streams or `$lookup`.
- **Forgetting.** `agent.forget(id)` deletes the exchange, Credo's records and messages of it and, once no other
  exchange uses its connection, the connection, invitation, DIDs and keys. In a handler, make it the last thing you do:
  a handler that throws after it isn't called again. The wallet still gets its answer. `connectionId` is unusable
  afterwards. Nothing expires by itself: call `agent.forgetOlderThan(date)` now and then for invitations nobody answered.
- **Logs.** From the default level (`Warn`) no message contents are logged: ids, texts and stacks only. `logLevel: Debug`
  and below do log them.
- **/didcomm holds each answer** until the work the message started is done (your handlers included, up to 30 s), so it
  runs inside a request, as Cloud Run needs.

### Status lists

```ts
const list = createStatusList({ db, issuer: agent.did, url: 'https://citizens.utopia-world.dev/status/1', sign: agent.sign })
const { index, entry } = await list.allocate()   // entry is the credential's credentialStatus
await list.revoke(index)                         // one-way
app.get('/status/1', async (_req, res) => res.json(await list.credential()))
app.get('/status/1/dates/:index', async (req, res) => {
  const date = await list.revocationDate(req.params.index)
  if (date) res.json(date)
  else res.sendStatus(404)
})
```

A status list doesn't say since when a credential is revoked. Verifiers of files signed earlier need to know, so `revoke()`
also signs a date for that index, once, and keeps it with the revocation ("Revocation date" in the CAWG ZCAP Delegation
Profile). Publish it at the list's URL followed by `/dates/` and the index. Let browsers on other sites read both, and the
404 (`Access-Control-Allow-Origin: *`). The date is signed for good, so keep old public keys in the DID document
(`publishedKeys`). Its context, `REVOCATION_DATE`, is pinned here.

### Shapes

```ts
import { createShapeCheck } from '@cognitiveproof/didcomm-kit/shacl'
const checkCredential = createShapeCheck({ shape: readFileSync('vocab/CitizenCard-v1-full.ttl', 'utf8'), contexts })
```

### Also exported

`verifyPresentation`, `verifyHolder`, `verifyCredential`, `signCredential`, `deriveCredential`, `signPresentation`,
`statementOf`, `STATEMENTS` (their context's address), `REVOCATION_DATE`, `createDocumentLoader`, `credentialsOf`, `readStatus`, `FORMATS`, `credentialTypeIds` (the type ids, from the context URL: `…/contexts/X/v1.jsonld` is `…/credentials/X/v1`).

`@cognitiveproof/didcomm-kit/internal` is for the test wallet of the same version. It can change in any release.

## Attachment formats

Five, for Issue Credential 2.0 and Present Proof 2.0: see [FORMATS.md](FORMATS.md).

## From 0.3.0 (`@cognitive-proof/didcomm-kit`)

Only the name and the registry changed. Rename both packages to `@cognitiveproof/…` in `package.json` and in imports, and
remove the `npm.pkg.github.com` lines from `.npmrc`: no token is needed.

## From 0.1 (`@utopia/didcomm-kit`)

- **Name.** `@cognitiveproof/didcomm-kit`. The wallet is a package of its own, `@cognitiveproof/didcomm-test-wallet`,
  in place of `@utopia/didcomm-kit/wallet`; its command is `didcomm-test-wallet`.
- **Format names.** Offers and requests go out as `cognitive-proof/…`, which wallets made for 0.1 don't know. Until
  they are updated, pass `formatNames: 'utopia'` to `createAgent`. Both names are always read.
- **Types and exports.** `UtopiaAgent` is `KitAgent`. Helpers that were only meant for the kit are no longer exported.
- **Data.** The collections and key encryption are the same: a service keeps its database.
