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
  - `"id"` (optional) asks for the credential with that `id`, and no other of its type.
  - `"accept": true` asks the holder to agree to the terms in a credential, not to show it. It needs `id` and an empty
    `reveal`, and is the only entry of its query. A wallet must ask its holder about this as such, with all the terms.
- **presentation**: a VC 2.0 `VerifiablePresentation` whose `holder` is an Ed25519 `did:key`, with an `eddsa-rdfc-2022`
  proof for `authentication` over `challenge` and `domain`. Every credential's subject is the holder.
- **Statements**: the answer to `"accept": true` is a presentation of that one credential with everything in it
  disclosed, whose `type` is exactly `["VerifiablePresentation", "AcceptancePresentation"]` and `@context` exactly
  `["https://www.w3.org/ns/credentials/v2", "https://utopia-world.dev/contexts/HolderStatement/v1.jsonld"]`. The proof
  covers both. A service refuses a presentation without the statement when it asked for one, and one with a statement
  when it didn't. `WithdrawalPresentation`, made the same way, takes the agreement back; no message here carries it.
  The context is the same whichever prefix the attachments have. It is not published yet: `didcomm-kit` has it built in.
- **challenge**: random, for one use. The kit takes an answer to a presentation request for 10 minutes.
- **domain**: the asking service's host name, one string.
- **Always disclosed**: `/issuer`, `/validFrom`, `/validUntil`, `/credentialStatus` and `/credentialSubject/id`. A
  credential must have them all.

## The earlier names

Before 0.2 the prefix was `utopia/` (`utopia/sd-vc-offer@v1`, …). The attachments are the same. An implementation
should read both, and answer with the prefix the exchange was started with.
