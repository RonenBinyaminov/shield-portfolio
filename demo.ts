// The detection engine on a few made-up texts. Every secret here is drawn at random at run time,
// so this file and its output hold no real value.
//
//   npx -y tsx demo.ts
//
// It shows the rules only. The local model and the picture reader are not part of this repository.
import { restore } from './engine/mask'
import { applyMask, findIn, SessionValues, TYPED } from './engine/pipeline'
import { fake } from './engine/samples'

const cloudToken = ['c', 'f', 'u', 't', '_'].join('') + fake.alnum(48)
const password = fake.password()
const zoneId = fake.hex(32)

const texts: [string, string][] = [
  ['a token in a sentence', `Deploy it with ${cloudToken} and tell me when it is live`],
  ['a password in Hebrew', `הסיסמה לשרת הבדיקות היא ${password}, תעדכן אותי`],
  ['a password in a command', `curl -u admin:${password} https://example.com/api`],
  ['an ID that is not a secret', `Check the zone ${zoneId} for errors since yesterday`],
  ['an ordinary sentence', 'My password expired, how do I reset it?'],
]

for (const [name, text] of texts) {
  const session = new SessionValues(1)
  const out = applyMask(findIn(text, 'typed', TYPED, session), session)
  const isWhole = restore(out.text, session.vault) === text
  console.log(`${name}\n  sent:    ${out.text}\n  masked:  ${out.masked.length === 0 ? 'nothing' : out.masked.map((m) => m.type).join(', ')}\n  restores on this machine: ${isWhole ? 'yes' : 'NO'}\n`)
}
