# @cognitive-proof/didcomm-test-wallet

A headless holder for testing services built on
[`@cognitive-proof/didcomm-kit`](https://github.com/Cognitive-Proof/utopia-didcomm-kit/tree/main/packages/didcomm-kit): it
takes selective-disclosure credentials and answers presentation requests over DIDComm v2, as a command and as a library.
**A test wallet, not a safe.**

```bash
npm install --save-dev @cognitive-proof/didcomm-test-wallet     # .npmrc as in the kit's README
```

```
didcomm-test-wallet accept <invitation>              take the credential offered
didcomm-test-wallet present <invitation>             show what is asked for (after printing it)
didcomm-test-wallet present <invitation> --decline   refuse
didcomm-test-wallet list | listen | did
```

It prints the reason and the exact values before it answers, and sends nothing that wasn't asked for. When a service
does both on one connection (asks, then issues), use `present <invitation> --also-accept --count 2`.
`--json` prints an object per line. Exit status: 0 done, 1 failed or refused, 2 usage, 3 declined by this wallet.

| Variable | |
|---|---|
| `WALLET_DIR` | The wallet's folder (default `~/.didcomm-test-wallet`); `--wallet` overrides it |
| `WALLET_KEY` | Encrypts its keys. Default: a random key kept in the folder. A test wallet, not a safe |
| `MEDIATOR_INVITATION` | A single-use invitation from a Cognitive-Proof mediator, to enroll once. The folder then stays behind it |
| `WALLET_HOST`, `WALLET_PORT` | Without a mediator: how services reach the wallet (default `127.0.0.1`, a free port kept for later runs; `host.docker.internal` when the service is in Docker) |
| `WALLET_HOSTS` | Published hosts served elsewhere: `citizens.utopia-world.dev=http://localhost:4101,…`, so contexts resolve before they are live |

The command agrees to no terms: it declines a request with `accept`.

For tests, the same wallet is a library: `import { createWallet } from '@cognitive-proof/didcomm-test-wallet'`.

- **Agreeing to terms.** `createWallet({ onAccept })` is asked about a request with `accept`, never `onRequest`, and gets
  the whole credential. The default is no. The outcome is `accepted`.
- **Taking it back.** `wallet.withdraw(id, { challenge, domain })` returns a signed `WithdrawalPresentation` of the
  credential with that `id`. Getting it to the service is up to you.
- **What is sent** is the credential that the holder was shown, even if a newer one came in since.
