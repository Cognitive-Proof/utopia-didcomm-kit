/**
 * The part of a MongoDB `Db` the kit uses. Structural, so any version of the mongodb driver fits, whichever copy of
 * it the service has installed. Nothing here needs transactions, change streams or $lookup.
 */
export type Db = { collection(name: string): any }
