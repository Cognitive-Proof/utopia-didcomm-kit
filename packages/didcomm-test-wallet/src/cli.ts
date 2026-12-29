// didcomm-test-wallet: the headless holder, on the command line. See the README.
import { homedir } from 'node:os'
import path from 'node:path'
import { parseArgs } from 'node:util'

import type { HostMap } from '@cognitive-proof/didcomm-kit/internal'

import { createWallet, type OfferView, type Outcome, type RequestView } from './index.js'

const USAGE = `didcomm-test-wallet: a headless wallet for selective-disclosure credentials over DIDComm v2

  didcomm-test-wallet accept <invitation>              take the credential offered
  didcomm-test-wallet present <invitation>             show what is asked for (after printing it)
  didcomm-test-wallet present <invitation> --decline   refuse
  didcomm-test-wallet list                             the credentials held
  didcomm-test-wallet listen                           stay online for connections already made
  didcomm-test-wallet did                              the holder's DID

Options
  --wallet <dir>     the wallet's folder            WALLET_DIR, default ~/.didcomm-test-wallet
  --timeout <s>      how long to wait               default 60
  --also-present     accept, listen: also answer presentation requests
  --also-accept      present, listen: also take credentials offered afterwards
  --count <n>        finish after n exchanges       default 1 (listen: until the timeout)
  --json             print JSON, one object per line

Environment
  WALLET_KEY            encrypts the wallet's keys (default: a random key kept in the folder)
  MEDIATOR_INVITATION   enroll with this mediator (once; single use). Without one, the wallet listens on a local port
  WALLET_HOST, WALLET_PORT   direct only: how services reach this wallet (default 127.0.0.1 and a free port)
  WALLET_HOSTS          published hosts served elsewhere: office.example=http://localhost:4101,…

Exit status: 0 done, 1 failed or refused by the other side, 2 usage, 3 declined by this wallet`

function usage(message: string): never {
  console.error(`${message}\n\n${USAGE}`)
  process.exit(2)
}

const { values: flags, positionals } = (() => {
  try {
    return parseArgs({
      allowPositionals: true,
      options: {
        wallet: { type: 'string' },
        timeout: { type: 'string', default: '60' },
        decline: { type: 'boolean', default: false },
        'also-present': { type: 'boolean', default: false },
        'also-accept': { type: 'boolean', default: false },
        count: { type: 'string' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    })
  } catch (error) {
    usage((error as Error).message)
  }
})()
const [command, invitation] = positionals
if (flags.help) {
  console.log(USAGE)
  process.exit(0)
}
if (!command || !['accept', 'present', 'list', 'listen', 'did'].includes(command)) usage(command ? `no such command: ${command}` : 'which command?')
if ((command === 'accept' || command === 'present') && !invitation) usage(`${command} needs an invitation`)

const hosts: HostMap = Object.fromEntries(
  (process.env.WALLET_HOSTS ?? '')
    .split(',')
    .filter(Boolean)
    .map((pair) => {
      const at = pair.indexOf('=')
      if (at < 1) usage(`WALLET_HOSTS: ${pair} is not host=origin`)
      return [pair.slice(0, at).trim(), pair.slice(at + 1).trim()]
    }),
)

const short = (value: unknown) => {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  return text.startsWith('data:') ? `${text.slice(0, text.indexOf(',') + 1)}… (${text.length} characters)` : text
}
const field = (pointer: string) => pointer.replace('/credentialSubject/', '')
const say = (text: string) => flags.json || console.log(text)
const print = (event: string, data: object) => flags.json && console.log(JSON.stringify({ event, ...data }))

const takes = command === 'accept' || flags['also-accept']
const shows = (command === 'present' && !flags.decline) || flags['also-present']

function onOffer(offer: OfferView) {
  print('offer', { ...offer, accepted: takes })
  say(`Offer${offer.goal ? ` (${offer.goal})` : ''}: ${(offer.credential.type as string[]).at(-1)} from ${JSON.stringify(offer.credential.issuer)}`)
  for (const [key, value] of Object.entries(offer.credential.credentialSubject as object)) say(`  ${key}: ${short(value)}`)
  return takes
}
function onRequest(request: RequestView) {
  print('request', { ...request, accepted: shows })
  say(`Request${request.goal ? ` (${request.goal})` : ''} from ${request.domain}:`)
  for (const d of request.disclosures) {
    say(`  ${d.type}`)
    say(`  Why: ${d.reason}`)
    if (!d.credentialId) say('  You have none')
    for (const [pointer, value] of Object.entries(d.reveals)) say(`  ${shows ? 'Shows' : 'Would show'} ${field(pointer)}: ${short(value)}`)
    for (const pointer of d.missing) if (d.credentialId) say(`  Not in your credential: ${field(pointer)}`)
  }
  say('  Always shown with it: issuer, validity dates, revocation status and your holder DID')
  return shows
}
function report(outcome: Outcome): number {
  const { connectionId: _, ...rest } = outcome
  print(outcome.type, rest)
  switch (outcome.type) {
    case 'received':
      say(`✓ Received ${outcome.credential.types.join(', ') || 'a credential'} (${outcome.credential.id})`)
      return 0
    case 'presented':
      say('✓ Presented')
      return 0
    // Not from here: this command has no onAccept, so it agrees to no terms
    case 'accepted':
      say('✓ Agreed')
      return 0
    case 'declined':
      say(`✗ Declined the ${outcome.what}: ${outcome.reason}`)
      return command === 'present' && flags.decline ? 0 : 3
    case 'failed':
      say(`✗ ${outcome.error}`)
      return 1
  }
}

async function main(): Promise<number> {
  const wallet = await createWallet({
    dir: path.resolve(flags.wallet ?? process.env.WALLET_DIR ?? path.join(homedir(), '.didcomm-test-wallet')),
    walletKey: process.env.WALLET_KEY,
    mediatorInvitation: process.env.MEDIATOR_INVITATION,
    host: process.env.WALLET_HOST,
    port: process.env.WALLET_PORT ? Number(process.env.WALLET_PORT) : undefined,
    hosts,
    onOffer,
    onRequest,
  })
  try {
    if (command === 'did') {
      console.log(wallet.did)
      return 0
    }
    if (command === 'list') {
      const all = await wallet.credentials()
      if (flags.json) for (const c of all) console.log(JSON.stringify(c))
      else if (!all.length) console.log('No credentials')
      for (const c of all) {
        say(`${c.types.join(', ') || c.credential.type.at(-1)} (${c.id})`)
        say(`  issuer: ${JSON.stringify(c.credential.issuer)}, valid until ${c.credential.validUntil}, received ${c.receivedAt}`)
        for (const [key, value] of Object.entries(c.credential.credentialSubject)) say(`  ${key}: ${short(value)}`)
      }
      return 0
    }
    const timeoutMs = Number(flags.timeout) * 1000
    const until = Date.now() + timeoutMs
    const connectionId = invitation ? (await wallet.connect(invitation)).connectionId : undefined
    const count = flags.count ? Number(flags.count) : command === 'listen' ? Infinity : 1
    let status = 0
    for (let n = 0; n < count; n++) {
      try {
        status = Math.max(status, report(await wallet.next({ connectionId, timeoutMs: Math.max(1, until - Date.now()) })))
      } catch (error) {
        if (count === Infinity) break
        throw error
      }
    }
    return status
  } finally {
    await wallet.shutdown()
  }
}

main()
  .catch((error: Error) => {
    if (flags.json) console.log(JSON.stringify({ event: 'error', error: error.message }))
    else console.error(`✗ ${error.message}`)
    return 1
  })
  .then((status) => process.exit(status))
