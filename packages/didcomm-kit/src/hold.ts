// Holding /didcomm answers until the work a message started is done, so it all runs inside a request: Cloud Run
// throttles the CPU between requests, and stops instances that have none. From AUTRA-guild's lib/issuer.ts.
import { stackOf } from './log.js'
import type { Express, NextFunction, Request, RequestHandler, Response } from 'express'

const HOLD_MAX_MS = 30_000

export class Hold {
  readonly #inFlight = new Set<Promise<unknown>>()
  readonly #handling = new Set<Promise<void>>()
  readonly #handled = new WeakMap<Response, () => void>()

  /** Run work that nothing else waits for, but /didcomm answers do. */
  track(work: () => Promise<unknown>) {
    const promise = work()
      .catch((error) => console.error(`didcomm: ${stackOf(error)}`))
      .finally(() => this.#inFlight.delete(promise))
    this.#inFlight.add(promise)
  }

  /** As track, for a caller that waits too, and gets the error. */
  run<T>(work: () => Promise<T>): Promise<T> {
    const promise = work()
    const settled: Promise<unknown> = promise.catch(() => undefined).finally(() => this.#inFlight.delete(settled))
    this.#inFlight.add(settled)
    return promise
  }

  /** Resolves once Credo is done with the messages it is handling now, and so has answered them. Later ones don't count. */
  async whenHandled() {
    await Promise.all([...this.#handling])
  }

  /** Resolves once no tracked work is running (or after `timeoutMs`). */
  async whenIdle(timeoutMs = 20_000) {
    const deadline = Date.now() + timeoutMs
    while (this.#inFlight.size && Date.now() < deadline) {
      let timer: NodeJS.Timeout | undefined
      await Promise.race([Promise.allSettled([...this.#inFlight]), new Promise((r) => (timer = setTimeout(r, deadline - Date.now())))])
      clearTimeout(timer)
    }
  }

  /**
   * Express middleware: hold the response until Credo has finished with the message (its route handler has returned)
   * and the work the message started is done. Credo may answer earlier: it closes the HTTP session as soon as a
   * message arrives from a wallet with an endpoint of its own (such as a mediator), before handling it.
   */
  readonly middleware = (req: Request, res: Response, next: NextFunction) => {
    if (req.method !== 'POST') return next()
    const done = new Promise<void>((resolve) => this.#handled.set(res, resolve))
    const end = res.end.bind(res) as (...args: unknown[]) => Response
    let ended = false
    // Once the answer is held, it counts as sent: Credo checks headersSent before answering again (a 202 after a
    // reply it sent on this request), and a second end is ignored
    let proto: object | null = res
    while (proto && !Object.getOwnPropertyDescriptor(proto, 'headersSent')) proto = Object.getPrototypeOf(proto)
    const sent = proto ? Object.getOwnPropertyDescriptor(proto, 'headersSent')?.get : undefined
    Object.defineProperty(res, 'headersSent', { configurable: true, get: () => ended || Boolean(sent?.call(res)) })
    res.end = ((...args: unknown[]) => {
      if (ended) return res
      ended = true
      const started = Date.now()
      let timer: NodeJS.Timeout | undefined
      void Promise.race([done, new Promise((r) => (timer = setTimeout(r, HOLD_MAX_MS)))])
        .then(() => clearTimeout(timer))
        .then(() => this.whenIdle(Math.max(0, HOLD_MAX_MS - (Date.now() - started))))
        .then(() => end(...args))
      return res
    }) as typeof res.end
    next()
  }

  /** The app as Credo's inbound transport sees it: its route handler marks the request handled when it returns. */
  markingHandled(app: Express): Express {
    const post = (route: string, ...handlers: RequestHandler[]) => {
      const last = handlers.pop()!
      const wrapped: RequestHandler = async (req, res, next) => {
        let settle!: () => void
        const handling = new Promise<void>((resolve) => (settle = resolve))
        this.#handling.add(handling)
        try {
          await last(req, res, next)
        } finally {
          this.#handling.delete(handling)
          settle()
          this.#handled.get(res)?.()
        }
      }
      return app.post(route, ...handlers, wrapped)
    }
    return { post } as unknown as Express
  }
}
