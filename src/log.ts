import { BaseLogger, ConsoleLogger, LogLevel } from '@credo-ts/core'

/** An error's stack, and its causes': not its other properties, which can hold the message that caused it. */
export function stackOf(error: unknown): string {
  if (!(error instanceof Error)) return typeof error === 'string' ? error : 'unknown error'
  return `${error.stack ?? error}${error.cause ? `\ncaused by ${stackOf(error.cause)}` : ''}`
}

/**
 * Credo's log without message contents. Credo's warnings carry data for debugging, such as the message that didn't
 * validate; only ids, texts and errors' stacks are let through. Debug and below have contents, and are opt-in.
 */
class QuietLogger extends BaseLogger {
  #log(level: LogLevel, write: (...args: unknown[]) => void, message: string, data?: Record<string, unknown>) {
    if (!this.isEnabled(level)) return
    const kept = Object.entries(data ?? {}).flatMap(([key, value]) =>
      value instanceof Error ? [`${key}: ${stackOf(value)}`] : /Id$|^id$/.test(key) && typeof value === 'string' ? [`${key}: ${value}`] : [],
    )
    write([`${LogLevel[level]!.toUpperCase()}: ${message}`, ...kept].join('\n  '))
  }
  test() {}
  trace() {}
  debug() {}
  info(message: string, data?: Record<string, unknown>) { this.#log(LogLevel.Info, console.info, message, data) }
  warn(message: string, data?: Record<string, unknown>) { this.#log(LogLevel.Warn, console.warn, message, data) }
  error(message: string, data?: Record<string, unknown>) { this.#log(LogLevel.Error, console.error, message, data) }
  fatal(message: string, data?: Record<string, unknown>) { this.#log(LogLevel.Fatal, console.error, message, data) }
}

export const createLogger = (level: LogLevel) => (level >= LogLevel.Info ? new QuietLogger(level) : new ConsoleLogger(level))
