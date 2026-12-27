// outputAnswer: which finding of a machine row is masked and which is only watched. It reads the
// rule id, the tier and whether the finding is a known value, never a value.
import { expect, test } from 'claude-code/testing'

import { DEFAULT_OUTPUT_RULES, outputAnswer, WATCHED_BY_DEFAULT, type OutputRules } from './output'
import type { Tier } from './types'

const rules = (mask: string[] = [], watch: string[] = []): OutputRules => ({ mask: new Set(mask), watch: new Set(watch) })

test('outputAnswer by tier, by default and by the owner\'s lists', () => {
  const rows: Array<[string, { rule: string; tier: Tier; known?: string }, OutputRules, 'mask' | 'watch']> = [
    ['a known value', { rule: 'known-value', tier: 'certain', known: 'MY_TOKEN' }, DEFAULT_OUTPUT_RULES, 'mask'],
    ['a known value of a suspected first finding', { rule: 'known-value', tier: 'suspected', known: '#3' }, DEFAULT_OUTPUT_RULES, 'mask'],
    ['a known value whose rule is watched', { rule: 'url-query-secret', tier: 'likely', known: '#4' }, rules([], ['url-query-secret']), 'mask'],
    ['a sure rule by default', { rule: 'github-token', tier: 'certain' }, DEFAULT_OUTPUT_RULES, 'mask'],
    ['a sure rule under watch', { rule: 'github-token', tier: 'certain' }, rules([], ['github-token']), 'mask'],
    ['a private key under watch', { rule: 'private-key-block', tier: 'certain' }, rules([], ['private-key-block']), 'mask'],
    ['a keyword rule by default', { rule: 'assign-password', tier: 'suspected' }, DEFAULT_OUTPUT_RULES, 'watch'],
    ['a keyword rule under mask', { rule: 'assign-password', tier: 'suspected' }, rules(['assign-password']), 'mask'],
    ['a keyword rule under watch', { rule: 'assign-password', tier: 'suspected' }, rules([], ['assign-password']), 'watch'],
    ['url-query-secret by default', { rule: 'url-query-secret', tier: 'likely' }, DEFAULT_OUTPUT_RULES, 'watch'],
    ['url-query-secret under mask', { rule: 'url-query-secret', tier: 'likely' }, rules(['url-query-secret']), 'mask'],
    ['auth-header by default', { rule: 'auth-header', tier: 'likely' }, DEFAULT_OUTPUT_RULES, 'mask'],
    ['auth-header under watch', { rule: 'auth-header', tier: 'likely' }, rules([], ['auth-header']), 'watch'],
    ['auth-header under mask', { rule: 'auth-header', tier: 'likely' }, rules(['auth-header']), 'mask'],
    ['an unknown id in both lists, auth-header', { rule: 'auth-header', tier: 'likely' }, rules(['no-such-rule'], ['no-such-rule']), 'mask'],
    ['an unknown id in both lists, url-query-secret', { rule: 'url-query-secret', tier: 'likely' }, rules(['no-such-rule'], ['no-such-rule']), 'watch'],
    ['an unknown id in both lists, a keyword rule', { rule: 'assign-secret', tier: 'suspected' }, rules(['no-such-rule'], ['no-such-rule']), 'watch'],
    ['an unknown id in both lists, a sure rule', { rule: 'cloudflare-token', tier: 'certain' }, rules(['no-such-rule'], ['no-such-rule']), 'mask'],
  ]
  for (const [label, f, r, want] of rows) expect([label, outputAnswer(f, r)]).toEqual([label, want])
})

test('the default lists: nothing listed by the owner, url-query-secret watched', () => {
  expect([DEFAULT_OUTPUT_RULES.mask.size, DEFAULT_OUTPUT_RULES.watch.size, [...WATCHED_BY_DEFAULT]]).toEqual([0, 0, ['url-query-secret']])
})
