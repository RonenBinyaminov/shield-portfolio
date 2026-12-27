// Whether a value that the local model alone found looks like a password by itself, and not like a name with a number
// in it: only such a one is learned, and masked in later texts too. Asked about the value alone, of no session and of
// no text around it.

// The fewest characters of a value on the known list (feeds of pipeline.ts asks the same of a rule's).
export const FED_MIN = 8

// The parts of a value: letters of any script and their marks, digits, and the signs that stand in the
// middle of a typed password. Every other sign parts two of them, - _ . and / above all, and so does a
// percent code as an encoder writes it: of a blank or a sign (My%20Drive), or the two to four that a
// letter of another script takes. No encoder writes a letter or a digit of ASCII so, and in Ab%41x9 the %
// is a sign of the password.
const PART = /[\p{L}\p{M}\p{Nd}!@#$%^&*+~?]+/gu
const PERCENT_CODE = /%(?:0[9AaDd]|2[0-9A-Fa-f]|3[A-Fa-f]|40|5[B-Eb-e]|60|7[B-Eb-e]|[C-Fc-f][0-9A-Fa-f](?:%[89ABab][0-9A-Fa-f]){1,3})/g
const partsOf = (value: string): string[] => value.replace(PERCENT_CODE, '/').match(PART) ?? []

// The four classes of characters. A sign counts in a part with a digit, or between two letters: letters
// with a sign at their end or their start are a word (Perfect!, $Results).
const SMALL = /(?!\p{Lu})\p{L}/u, CAPITAL = /\p{Lu}/u, DIGIT = /\p{Nd}/u
const SIGN = /[!@#$%^&*+~?]/, SIGN_INSIDE = /\p{L}\p{M}*[!@#$%^&*+~?]+\p{L}/u
const classesOf = (part: string): number => [SMALL, CAPITAL, DIGIT, DIGIT.test(part) ? SIGN : SIGN_INSIDE].filter((re) => re.test(part)).length

// Whether a value holds a letter and a digit in one part, as a password does and a word does not.
export const isMixed = (value: string): boolean => partsOf(value).some((p) => /\p{L}/u.test(p) && DIGIT.test(p))

// Whether a value ends as the name of a file or of a host does: a dot and a short extension of letters.
const EXTENSION = /[\p{L}\p{M}\p{N}_)\-]\.\p{L}{1,5}$/u
export const isFileName = (value: string): boolean => EXTENSION.test(value)

// A user at an IP address (dana@10.0.0.5).
const AT_ADDRESS = /@\d{1,3}(?:\.\d{1,3}){3}$/

// Words and numbers joined by - _ . / \ or :, each word with at most two digits at its end: a branch, a
// flag, a version, a path, the name of a variable (plan2-doors, --oauth2-bearer, CF_API_Token3).
const NAME_PART = String.raw`(?:\p{L}[\p{L}\p{M}]*\p{Nd}{0,2}|\p{Nd}+)`
const JOINED_NAME = new RegExp(String.raw`^[-./\\]*${NAME_PART}(?:[-_./\\:]+${NAME_PART})+[-/\\]*$`, 'u')

// The parts of a name with a number in it: the joints between them, the sign that stands in front of a variable, a mention
// or a ticket ($result2, @Dana2026, #Ticket6978), and a part that says nothing by itself (DC01, 2026, 48P).
const JOINTS = /[-_./\\:]+/, NAME_SIGN = /^[$@#]/, PLAIN_PART = new RegExp(String.raw`^(?:${NAME_PART}|\p{Nd}{1,4}\p{L}{1,2})$`, 'u')
// The pieces of any other part: words, numbers, and short pieces that are no word, an abbreviation (CU14, 24LTS) or a
// letter beside a number (R2, S24, k8s). What is none of these is in the last group. A word holds a vowel or a letter of
// another alphabet, and no five consonants in a row. One of up to five letters that does not is an abbreviation too (Srv, Http).
const PIECE = /(\p{Ll}?\p{Lu}{1,2}\p{Ll}{2,}|\p{Ll}{3,})|(\p{Nd}+)|\p{Lu}{2,5}(?!\p{Ll})|(?<=\p{Nd})\p{L}|\p{L}(?=\p{Nd})|([^])/gu
const isWord = (letters: string): boolean => /[^b-df-hj-np-tv-xz]/i.test(letters) && !/[b-df-hj-np-tv-xz]{5}/i.test(letters)

function isNamePart(part: string): boolean {
  let numbers = 0, short = 0
  for (const [piece, letters, number, other] of part.matchAll(PIECE)) {
    if (other !== undefined) return false
    if (number !== undefined) {
      if (piece.length > 4 || ++numbers > 2) return false
    } else if ((letters === undefined || !isWord(letters)) && (piece.length > 5 || ++short > 1)) return false
  }
  return /^\p{L}/u.test(part)
}

// Whether a value is a name with a number in it, as products, versions, machines, branches and variables have one
// (Windows11, iPhone15Pro, Srv02Haifa, sha256Digest, Exchange2019-CU14): in each of its joined parts words, at most two
// numbers of up to four digits and at most one short piece. The model marks such a name in about every second
// sentence about it, and Kobi2026 looks the same. So what a mark alone found is masked in its own text then, and taught to
// nobody (feeds of pipeline.ts). A drawn password has more pieces than that, and few of them hold a vowel: of a hundred with
// 12 letters and digits one or two are taken for a name.
export function isNumberedName(value: string): boolean {
  const parts = value.replace(NAME_SIGN, '').split(JOINTS).filter((p) => p !== '')
  return DIGIT.test(value) && parts.every((p) => (parts.length > 1 && PLAIN_PART.test(p)) || isNamePart(p))
}

// Whether a value the local model alone found may be masked in later texts too: only one that looks
// like a password by itself, of FED_MIN characters or more, with three of the four classes small letter,
// capital, digit and sign in one part (x9-Kd82mQ). A mark can be wrong, and a word on the known list is
// masked in every later text of the session, so the doubt goes against teaching. Never taught: letters
// only, in any script, digits only, two classes only (ab12cd34), the name of a file or of a host, and
// words and numbers joined.
export function teachable(value: string): boolean {
  if (value.length < FED_MIN || isFileName(value) || AT_ADDRESS.test(value) || JOINED_NAME.test(value)) return false
  return partsOf(value).some((p) => classesOf(p) >= 3)
}
