// shapeOf: a class word from a value's length and character classes, never a character of it.
// A failing assertion prints labels, shapes and counts, never a value.
import { expect, test } from 'claude-code/testing'

import { fake, index } from './samples'
import { shapeOf } from './shape'

// A length in one of five ranges: exact (4 to 64) and the four buckets above it.
const RANGES: Array<[number, number]> = [[4, 64], [65, 99], [100, 199], [200, 499], [500, 700]]
function lengthIn(r: number): number {
  const [lo, hi] = RANGES[r]!
  let n = lo + index(256) * 4
  while (n > hi) n = lo + index(256) * 4
  return Math.min(hi, n)
}

// n letters and digits that hold a lowercase letter, a capital and a digit for certain, and a
// letter past f in both cases, so no draw is all hex: three fixed class characters, then a random
// part made at run time of the same alphabet.
const mixed = (n: number): string => 'gZ7' + fake.alnum(Math.max(3, n)).slice(0, Math.max(0, n - 3))

// Each recipe holds the classes it names in every draw, so one length gives one shape. fake.hex
// always holds a letter a to f and a digit.
const RECIPES: Array<[string, (n: number) => string]> = [
  ['hex', (n) => fake.hex(n)],
  ['alnum', (n) => mixed(n)],
  ['b64', (n) => mixed(n - 1) + '+'],
  ['b64url', (n) => mixed(n - 1) + '-'],
  ['ascii', (n) => mixed(n - 1) + '.'],
  ['other', (n) => mixed(n - 1) + ' '],
]

const GRAMMAR = /^(hex|alnum|b64|b64url|ascii|other)([1-9]\d?|0|65-99|100-199|200-499|500\+)\[(a?A?9?#?)\]$/

test('shapeOf says the alphabet, the length and the classes, and no character of the value', { timeoutMs: 30_000 }, () => {
  const kinds = new Set<string>(), sizes = new Set<string>()
  const bad: string[] = []
  for (const [name, draw] of RECIPES) {
    for (let i = 0; i < 200; i++) {
      const n = lengthIn(i % RANGES.length), v = draw(n), w = draw(n)
      const shape = shapeOf(v), m = GRAMMAR.exec(shape)
      if (m === null) {
        bad.push(`${name}: shape off the grammar, length ${n}`)
        continue
      }
      kinds.add(m[1]!)
      sizes.add(/^\d+$/.test(m[2]!) ? 'exact' : m[2]!)
      if (m[1] !== name) bad.push(`${name}: alphabet ${m[1]}`)
      if (shapeOf(w) !== shape) bad.push(`${name}: two draws of length ${n} differ`)
      if (/^\d+$/.test(m[2]!) && Number(m[2]) !== n) bad.push(`${name}: length ${m[2]} for ${n}`)
      // The part before the bracket is only words of the grammar. A run of 4 characters of the
      // value in the rest of the shape is a leak.
      const vocabulary = shape.slice(0, shape.indexOf('['))
      for (let k = 0; k + 4 <= v.length; k++) {
        const run = v.slice(k, k + 4)
        if (shape.includes(run) && !vocabulary.includes(run)) {
          bad.push(`${name}: a run of the value at ${k}`)
          break
        }
      }
    }
  }
  expect(bad).toEqual([])
  expect([[...kinds].sort(), [...sizes].sort()]).toEqual([
    ['alnum', 'ascii', 'b64', 'b64url', 'hex', 'other'],
    ['100-199', '200-499', '500+', '65-99', 'exact'],
  ])
})

test('shapeOf names the classes it holds and keeps the exact length up to 64', () => {
  expect([
    shapeOf(fake.hex(32)),
    shapeOf(fake.alnum(64)),
    shapeOf(fake.alnum(65)),
    shapeOf(fake.alnum(40).toLowerCase() + '!'),
    shapeOf(''),
  ]).toEqual(['hex32[a9]', 'alnum64[aA9]', 'alnum65-99[aA9]', 'ascii41[a9#]', 'other0[]'])
})

test('shapeOf: a value with letters outside ASCII reads them as letters', () => {
  expect([
    shapeOf(fake.letters('hebrew', 6) + '123'),
    shapeOf(fake.letters('hebrew', 6) + '12!'),
    shapeOf(fake.letters('cyrillic', 6) + '7'),
  ]).toEqual(['other9[a9]', 'other9[a9#]', 'other7[aA9]'])
})
