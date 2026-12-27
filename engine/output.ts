// The answer for one finding of a row a machine wrote (OUTPUT of pipeline.ts): mask it, or only
// watch it (count it, leave the text as it came). The door asks, the engine finds.
//
// The answer reads the rule id, the tier and whether the finding is a known value. It never reads
// a value, so nothing a text holds can move it.

import type { Tier } from './types'

// The owner's lists, by rule id. mask: a rule masked although it would be watched. watch: a rule of
// tier likely only watched. A rule id no engine rule has changes nothing.
export type OutputRules = { readonly mask: ReadonlySet<string>; readonly watch: ReadonlySet<string> }

export const DEFAULT_OUTPUT_RULES: OutputRules = Object.freeze({ mask: new Set<string>(), watch: new Set<string>() })

// The likely rules watched until the owner lists them under mask: a URL parameter is too often a
// state, a page or a signed link a tool prints in passing.
export const WATCHED_BY_DEFAULT: ReadonlySet<string> = new Set(['url-query-secret'])

// In order: a known value is masked, a rule the owner listed under mask is masked, a sure rule is
// masked whatever the watch list says, a keyword rule is watched, and a likely rule is watched when
// it is watched by default or listed under watch, else masked.
export function outputAnswer(f: { rule: string; tier: Tier; known?: string }, rules: OutputRules): 'mask' | 'watch' {
  if (f.known !== undefined) return 'mask'
  if (rules.mask.has(f.rule)) return 'mask'
  if (f.tier === 'certain') return 'mask'
  if (f.tier === 'suspected') return 'watch'
  return WATCHED_BY_DEFAULT.has(f.rule) || rules.watch.has(f.rule) ? 'watch' : 'mask'
}
