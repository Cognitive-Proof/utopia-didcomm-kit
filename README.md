# @utopia/didcomm-kit

What [Utopia World](https://utopia-world.dev)'s services share for wallet exchanges: selective-disclosure W3C
credentials issued and presented over **DIDComm v2** with [Credo](https://credo.js.org), exchange state in MongoDB so a
service can restart or scale to zero in the middle, revocation status lists, and `utopia-wallet`, a headless holder.

It implements the contract in utopia-world's `docs/phase-4-contracts.md`. The cryptography is Digital Bazaar's Data
Integrity libraries (`ecdsa-sd-2023`, `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`) and Credo's; none of it is written here.

> Utopia is fictional. Credo's DIDComm v2 support is an alpha, pinned to an exact version.

## Use it in a service

```bash
(cd ../utopia-didcomm-kit && npm install)      # once: installs and builds it
npm install file:../utopia-didcomm-kit
```

```ts
import { createAgent, createStatusList } from '@utopia/didcomm-kit'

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

`examples/office.ts` is a complete small service.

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
  with an `id`, then ask with `query: [{ type, id, accept: true, reveal: [], reason }]`. The wallet asks its holder through
  `onAccept`, never `onRequest`, and answers with an `AcceptancePresentation` of the whole credential. `verifyHolder` and
  `verifyPresentation` return `statement: 'accept'` for it: check for that. `wallet.withdraw(id, { challenge, domain })`
  signs a `WithdrawalPresentation` in the same way (`statement: 'withdraw'`). A service gets that however it likes: the kit
  doesn't send it. Their context, `https://utopia-world.dev/contexts/HolderStatement/v1.jsonld`, is pinned here and not
  published yet.
- **Which credential.** `id` in a query asks for one credential, not the newest of its type. Either way a wallet sends the
  one that it showed its holder.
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
```

### Shapes

```ts
import { createShapeCheck } from '@utopia/didcomm-kit/shacl'
const checkCredential = createShapeCheck({ shape: readFileSync('vocab/CitizenCard-v1-full.ttl', 'utf8'), contexts })
```

### Also exported

`verifyPresentation`, `verifyHolder`, `verifyCredential`, `signCredential`, `deriveCredential`, `signPresentation`,
`statementOf`, `readStatus`, `credentialTypeIds` (the type ids, from the context URL: `…/contexts/X/v1.jsonld` is `…/credentials/X/v1`).

### Docker

The kit is outside the service's folder, so give it to the build as a second context:

```bash
docker build --build-context kit=../utopia-didcomm-kit -t my-service .
```

```dockerfile
FROM node:22-bookworm-slim AS build
COPY --from=kit package.json package-lock.json tsconfig.json tsconfig.build.json /utopia-didcomm-kit/
COPY --from=kit src /utopia-didcomm-kit/src
RUN cd /utopia-didcomm-kit && npm ci && npm prune --omit=dev --ignore-scripts
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
# … build the service; then copy /utopia-didcomm-kit to the final stage as well
```

## utopia-wallet

```
utopia-wallet accept <invitation>              take the credential offered
utopia-wallet present <invitation>             show what is asked for (after printing it)
utopia-wallet present <invitation> --decline   refuse
utopia-wallet list | listen | did
```

It prints the reason and the exact values before it answers, and sends nothing that wasn't asked for. When a service
does both on one connection (asks, then issues), use `present <invitation> --also-accept --count 2`.
`--json` prints an object per line. Exit status: 0 done, 1 failed or refused, 2 usage, 3 declined by this wallet.

| Variable | |
|---|---|
| `WALLET_DIR` | The wallet's folder (default `~/.utopia-wallet`); `--wallet` overrides it |
| `WALLET_KEY` | Encrypts its keys. Default: a random key kept in the folder. A test wallet, not a safe |
| `MEDIATOR_INVITATION` | A single-use invitation from a Cognitive-Proof mediator, to enroll once. The folder then stays behind it |
| `WALLET_HOST`, `WALLET_PORT` | Without a mediator: how services reach the wallet (default `127.0.0.1`, a free port kept for later runs; `host.docker.internal` when the service is in Docker) |
| `UTOPIA_HOSTS` | Published hosts served elsewhere: `citizens.utopia-world.dev=http://localhost:4101,…`, so contexts resolve before they are live |

For tests, the same wallet is a library: `import { createWallet } from '@utopia/didcomm-kit/wallet'`.

## Attachment formats

Issue Credential 2.0 and Present Proof 2.0, each attachment `application/json`, base64: `utopia/sd-vc-offer@v1`,
`utopia/sd-vc-request@v1`, `utopia/sd-vc@v1`, `utopia/sd-vp-request@v1`, `utopia/sd-vp@v1`
([src/formats.ts](src/formats.ts)). JSON attachments are read as well.

## Develop

```bash
docker run -d --name kit-mongo -p 127.0.0.1:27101:27017 mongo:8
npm test          # MONGODB_URI, default mongodb://127.0.0.1:27101; makes and drops its own databases
```
