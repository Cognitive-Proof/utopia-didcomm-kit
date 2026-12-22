import { expect, test } from 'vitest'

import { createShapeCheck } from '../src/shacl.js'
import { card, contexts } from './fixtures.js'

const shape = `
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix c: <https://citizens.utopia-world.dev/vocab/> .
@prefix vc: <https://www.w3.org/2018/credentials#> .
c:Shape a sh:NodeShape ; sh:targetClass c:CitizenCardCredential ;
  sh:property [ sh:path vc:credentialSubject ; sh:minCount 1 ; sh:node c:Subject ] .
c:Subject a sh:NodeShape ; sh:property [ sh:path c:citizen_number ; sh:minCount 1 ; sh:pattern "^UT-[0-9]{8}$" ] .`
const check = createShapeCheck({ shape, contexts })

test('a conforming credential passes; others say why', async () => {
  await check(card('did:web:x.example'))
  await expect(check(card('did:web:x.example', { citizen_number: 'UT-1' }))).rejects.toThrow(/does not conform/)
  await expect(check({ ...card('did:web:x.example'), type: ['VerifiableCredential'] })).rejects.toThrow(/not a CitizenCardCredential/)
})
