// Checking a credential against its SHACL shape before signing it (the `full` shape). Pass the result as
// createAgent's `checkCredential`.
import rdf from '@zazuko/env'
import jsonld from 'jsonld'
import { DataFactory, Parser, Store } from 'n3'
import SHACLValidator from 'rdf-validate-shacl'

import { createDocumentLoader, type Json } from './documents.js'

const SH = 'http://www.w3.org/ns/shacl#'
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'
const { namedNode } = DataFactory
const localName = (iri: string) => iri.replace(/^.*[/#]/, '')

/**
 * A check that a credential conforms to a shape: throws, naming what's wrong, if it doesn't, or if the shape doesn't
 * apply to it at all (a shape that matches nothing would otherwise pass anything).
 */
export function createShapeCheck(options: { shape: string; contexts: Record<string, unknown> }): (credential: Json) => Promise<void> {
  const shapes = new Store(new Parser().parse(options.shape))
  const targets = shapes.getObjects(null, namedNode(`${SH}targetClass`), null)
  if (!targets.length) throw new Error('the shape has no sh:targetClass')
  const validator = new SHACLValidator(shapes, { factory: rdf })
  const documentLoader = createDocumentLoader({ contexts: options.contexts, resolveDidWeb: false })
  return async (credential) => {
    const quads = (await jsonld.toRDF(credential, { documentLoader, safe: true, format: 'application/n-quads' })) as string
    const data = new Store(new Parser({ format: 'application/n-quads' }).parse(quads))
    if (!targets.some((type) => data.countQuads(null, namedNode(RDF_TYPE), type, null))) throw new Error(`not a ${targets.map((t) => localName(t.value)).join(' or ')}`)
    const report = await validator.validate(data)
    if (report.conforms) return
    const problems = report.results.map((r: any) => {
      const name = r.path?.value ? localName(r.path.value) : 'credential'
      return `${name}: ${r.message?.[0]?.value ?? localName(r.sourceConstraintComponent?.value ?? 'does not conform')}`
    })
    throw new Error(`the credential does not conform to its shape: ${problems.join('; ')}`)
  }
}
