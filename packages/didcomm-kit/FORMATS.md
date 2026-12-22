# Attachment formats

Selective-disclosure credentials (W3C VC 2.0 with `ecdsa-sd-2023`) in Issue Credential 2.0 and Present Proof 2.0 over
DIDComm v2. Each attachment is `application/json`, sent as `base64`; `json` is read as well.

| Message | Format | Content |
|---|---|---|
| `offer-credential` | `cognitive-proof/sd-vc-offer@v1` | `{ credential, challenge, domain }`. `credential` is unsigned and has no `credentialSubject.id` |
| `request-credential` | `cognitive-proof/sd-vc-request@v1` | A presentation with no credentials: proves control of the DID the credential will be bound to |
| `issue-credential` | `cognitive-proof/sd-vc@v1` | The offered credential with that DID as `credentialSubject.id`, and an `ecdsa-sd-2023` base proof |
| `request-presentation` | `cognitive-proof/sd-vp-request@v1` | `{ query, challenge, domain }` |
| `presentation` | `cognitive-proof/sd-vp@v1` | A presentation with one derived credential for each entry of the query |

- **query**: `[{ "type": "<type id>", "reveal": ["/credentialSubject/<claim>", …], "reason": "<shown to the holder>" }]`.
  `reveal` holds JSON pointers into the credential's subject, and nothing else can be asked for. A type id is the
  address of the type's context, with `contexts` as `credentials` and without `.jsonld`:
  `https://example.org/contexts/Card/v1.jsonld` is `https://example.org/credentials/Card/v1`.
- **presentation**: a VC 2.0 `VerifiablePresentation` whose `holder` is an Ed25519 `did:key`, with an `eddsa-rdfc-2022`
  proof for `authentication` over `challenge` and `domain`. Every credential's subject is the holder.
- **challenge**: random, for one use. The kit takes an answer to a presentation request for 10 minutes.
- **domain**: the asking service's host name, one string.
- **Always disclosed**: `/issuer`, `/validFrom`, `/validUntil`, `/credentialStatus` and `/credentialSubject/id`. A
  credential must have them all.

## The earlier names

Before 0.2 the prefix was `utopia/` (`utopia/sd-vc-offer@v1`, …). The attachments are the same. An implementation
should read both, and answer with the prefix the exchange was started with.
