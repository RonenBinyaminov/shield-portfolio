// The engine's self-test: does this build still mask? It makes up a Cloudflare-shaped token, a
// known value and a private key block at run time, from crypto.getRandomValues, so this file holds
// no token-shaped text, and checks six things through the engine's public entry points:
//
//   1. the token in a typed message is masked, and no part of it is left
//   2. the masked text restores to the original
//   3. the known value is found by exact match in plain text
//   4. the known value is found inside its base64
//   5. the key block is found in tool output (KEYS), its whole body in the finding
//   6. in tool output read by every rule (OUTPUT) a prefixed token is found and its answer is
//      mask, and a value after a password keyword is found and its answer is watch
//
// Pure and synchronous: no $ call, no clock. It answers undefined when all pass, else one fixed
// sentence of SELF_TEST_REASONS, which never holds a value or a part of one. Every value it made
// lives in a SessionValues of its own that is dropped when it returns.
import { placeholder, restore } from './mask'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import { applyMask, EXACT, findIn, KEYS, OUTPUT, SessionValues, TYPED } from './pipeline'

export const SELF_TEST_REASONS = Object.freeze({
  notMasked: 'The self-test token was not masked.',
  notRestored: 'The masked self-test text did not restore to the original.',
  knownMissed: 'The self-test known value was not found in plain text.',
  base64Missed: 'The self-test known value was not found inside base64.',
  keyMissed: 'The self-test key block was not found in tool output.',
  outputMissed: 'The self-test tool output was not read by every rule as it should be.',
  threw: 'The self-test failed with an error.',
})

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

// n characters of ALNUM by rejection over random bytes, with a lowercase letter, a capital and a
// digit, so no rule reads it as a word or a number.
function draw(n: number): string {
  const limit = 256 - (256 % ALNUM.length)
  for (;;) {
    let out = ''
    const buf = new Uint8Array(n * 2)
    while (out.length < n) {
      crypto.getRandomValues(buf)
      for (const b of buf) if (b < limit && out.length < n) out += ALNUM.charAt(b % ALNUM.length)
    }
    if (/[a-z]/.test(out) && /[A-Z]/.test(out) && /\d/.test(out)) return out
  }
}

function check(): string | undefined {
  const s = new SessionValues(1)
  // the prefix in pieces: the file holds no token-shaped text
  const token = ['c', 'f', 'u', 't', '_'].join('') + draw(48)
  const text = `self test ${token} end`
  const out = applyMask(findIn(text, 'typed', TYPED, s), s)
  const m = out.masked[0]
  if (out.masked.length !== 1 || m === undefined || out.text !== `self test ${placeholder(m.slug, m.n)} end`) return SELF_TEST_REASONS.notMasked
  if (restore(out.text, s.vault) !== text) return SELF_TEST_REASONS.notRestored

  const known = draw(28)
  s.setMine([{ name: 'SHIELD_SELF_TEST', value: known }])
  const plain = findIn(`known ${known} here`, 'tool-result', EXACT, s).findings
  if (!plain.some((f) => f.known === 'SHIELD_SELF_TEST')) return SELF_TEST_REASONS.knownMissed
  const wrapped = findIn(`encoded ${btoa(known)} here`, 'tool-result', EXACT, s).findings
  if (!wrapped.some((f) => f.known === 'SHIELD_SELF_TEST')) return SELF_TEST_REASONS.base64Missed

  // the armor lines in pieces: the file holds no key-shaped text
  const armor = (kind: string): string => '-'.repeat(5) + kind + ' ' + ['PRIVATE', 'KEY'].join(' ') + '-'.repeat(5)
  const body = [draw(64), draw(64), draw(64)].join('\n')
  const block = `${armor('BEGIN')}\n${body}\n${armor('END')}`
  const keys = findIn(`$ cat self-test.key\n${block}\n`, 'tool-result', KEYS, new SessionValues(1)).findings
  if (keys.length !== 1 || keys[0]!.rule !== 'private-key-block' || keys[0]!.value !== body) return SELF_TEST_REASONS.keyMissed

  // a machine row: the token is sure, the value after the keyword only suspected
  const outToken = ['c', 'f', 'u', 't', '_'].join('') + draw(48), word = draw(20)
  const rows = findIn(`$ run self-test\n${outToken}\npassword: ${word}\n`, 'tool-result', OUTPUT, new SessionValues(1)).findings
  const answerOf = (v: string): string | undefined => {
    const f = rows.find((x) => x.value === v)
    return f === undefined ? undefined : outputAnswer(f, DEFAULT_OUTPUT_RULES)
  }
  if (answerOf(outToken) !== 'mask' || answerOf(word) !== 'watch') return SELF_TEST_REASONS.outputMissed
  return undefined
}

export function selfTest(): string | undefined {
  try {
    return check()
  } catch {
    return SELF_TEST_REASONS.threw
  }
}
