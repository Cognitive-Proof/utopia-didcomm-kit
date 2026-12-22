# DIDComm kit

| Package | |
|---|---|
| [`@cognitive-proof/didcomm-kit`](packages/didcomm-kit) | For services: issue and ask for selective-disclosure credentials over DIDComm v2 |
| [`@cognitive-proof/didcomm-test-wallet`](packages/didcomm-test-wallet) | A headless wallet to test them with |

Both are private packages on GitHub Packages, released together with the same version.

## Develop

```bash
npm install && npm run build
docker run -d --name kit-mongo -p 127.0.0.1:27101:27017 mongo:8
npm test          # MONGODB_URI, default mongodb://127.0.0.1:27101; makes and drops its own databases
```

## Release

Set the new `version` in both `packages/*/package.json`, and the wallet's dependency on the kit to it; run
`npm install`; commit. Then tag it, and [the workflow](.github/workflows/release.yml) tests, publishes and installs it:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

A published version can't be replaced. A version with a hyphen (`0.3.0-rc.1`) is published as `next`, not `latest`.

Apache-2.0
