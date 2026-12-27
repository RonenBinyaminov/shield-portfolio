export type Tier = 'certain' | 'likely' | 'suspected'
export type Door = 'typed' | 'command' | 'tool-result' | 'attachment' | 'other'
export type Finding = {
  rule: string      // rule id, 'cloudflare-token'
  slug: string      // placeholder slug, 'cloudflare-api-token'
  type: string      // shown to Ronen, 'Cloudflare API token'
  tier: Tier
  start: number     // offsets in the ORIGINAL text
  end: number
  value: string     // original.slice(start, end)
  reason: string    // plain words, never the value
  notify: boolean   // a long-lived credential
  n?: number        // the vault number this finding must take (mask writes it and hands out none)
  known?: string    // the KnownValues name of a known-value finding
  // What rules surer than a keyword rule found in this place, as the text holds it, when the labels are those
  // of a known value or the span is longer than what such a rule took.
  surer?: readonly string[]
  // What those rules make of this place by themselves. findIn gives it as the session would learn it (pipeline.ts):
  // there a value may be the plain form of what stands at the span.
  hidden?: readonly Finding[]
  // Here stands a value that only marks of the local model taught the session: this names it (known), or a rule
  // found this in its place, and it is no value that the rules know.
  isTaught?: true
  // A piece of a run that is masked for a known value beside it. It may hold no secret, so the session does not learn it.
  isBeside?: true
  // The value has the form of a hash, and what a keyword rule read in front of it stands before no ID (isNoIdName): a
  // secret that was drawn in hex. In what a tool prints it is masked for that alone (answerOf of hooks/row-scan.ts).
  isNoId?: true
}
export type PatternRule = {
  id: string; slug: string; type: string; tier: Tier; notify: boolean
  keywords: string[]                 // lowercase ASCII, any one must occur for the pattern to run. Empty means always
  re: RegExp                         // flags 'gd' at least
  group: number                      // capture group that is the secret
  reason: string
  accept?: (value: string, m: RegExpMatchArray, text: string) => boolean
}
// What a function source returns: a finding before its value is filled, with its span in
// the scan copy. cover, when given, is wider than the span: everything inside it belongs
// to this finding, and only the span is masked. cover never leaves scan.
export type Candidate = Omit<Finding, 'value'> & { cover?: [number, number] }
