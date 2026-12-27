import { expect, test } from 'claude-code/testing'
import { comboText, edgeText } from './gen/combos'
import { seeded } from './gen/megabytes'
import { KnownValues } from './known'
import { mask, restore, Vault } from './mask'
import { placeholdersIn } from './placeholder'
import { scan, type ScanContext } from './scan'

// Fragments joined by glue, some with noise, through the whole pipeline: scan, mask, restore and
// a second scan of the masked text. As in the final reviewer's unicode fuzz, 30% of draws also
// hold one of their secrets as a known value, and the vault starts at 1, 2 or 3, below the
// numbers of the pasted placeholders the noise may bring. A failure shows the seed and booleans,
// never a value.
for (const [label, draw] of [['combinations', comboText], ['combinations with edges and escapes', edgeText]] as const) test('1,000 seeded ' + label + ': no throw, findings sorted and apart, each value is its slice, restore gives the text back, a second scan finds nothing over a placeholder', { timeoutMs: 60_000 }, () => {
  for (let seed = 1; seed <= 1000; seed++) {
    const rand = seeded(seed), d = draw(rand)
    const known = new KnownValues()
    if (rand() < 0.3 && d.secrets.length > 0) known.add('MY_SECRET', d.secrets[Math.floor(rand() * d.secrets.length)]!)
    const ctx: ScanContext = { door: 'typed', known }
    const vault = new Vault(1 + Math.floor(rand() * 3))
    let threw = false, apart = false, slices = false, restored = false, overPlaceholder = true
    try {
      const f = scan(d.text, ctx)
      apart = f.every((x, k) => x.start < x.end && (k === 0 || f[k - 1]!.end <= x.start))
      slices = f.every((x) => x.value === d.text.slice(x.start, x.end))
      const out = mask(d.text, f, vault)
      restored = restore(out, vault) === d.text
      const ph = placeholdersIn(out)
      overPlaceholder = scan(out, ctx).some((x) => ph.some((p) => x.start < p.end && x.end > p.start))
    } catch {
      threw = true
    }
    expect([seed, threw, apart, slices, restored, overPlaceholder]).toEqual([seed, false, true, true, true, false])
  }
})
