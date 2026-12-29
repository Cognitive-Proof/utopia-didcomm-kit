# DIDComm kit

| Package | |
|---|---|
| [`@cognitiveproof/didcomm-kit`](packages/didcomm-kit) | For services: issue and ask for selective-disclosure credentials over DIDComm v2 |
| [`@cognitiveproof/didcomm-test-wallet`](packages/didcomm-test-wallet) | A headless wallet to test them with |

Both are on [npm](https://www.npmjs.com/org/cognitiveproof), released together with the same version. Up to 0.3.0 they were
`@cognitive-proof/…`, private on GitHub Packages.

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
git tag v0.3.1 && git push origin v0.3.1
```

The workflow has no npm token: each package names it (`release.yml` of this repository) as its trusted publisher in its
settings on npmjs.com. It skips a version that is already there.

A published version can't be replaced. A version with a hyphen (`0.3.1-rc.1`) is published as `next`, not `latest`.

Apache-2.0
