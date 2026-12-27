// The signs that JSON writes as an escape: \u0022 is ", \u0026 is &, \u0027 is ', and \u003c \u003d \u003e are
// < = >. PowerShell 5.1 prints four of them so, and .NET, Go and Gson some of them.
//
// Such an escape is an edge for what is exact: a token with a known prefix, the shapes of the structural
// rules and a value the session knows (edges.ts). The keyword rules and the slot rules know nothing of it. To
// them it is a backslash and five characters, and a value may run through it.
//
// A text that went through JSON twice has two backslashes before the u. The last one starts the escape.

// One escape as the source of a regex.
export const SIGN_ESCAPE = String.raw`\\u00(?:2[267]|3[C-Ec-e])`
export const ESCAPE_LENGTH = 6 // a backslash, u and four characters

const SIGN_AT = new RegExp(SIGN_ESCAPE, 'y')

// The sign that the escape at i stands for, or '' when none starts there.
export function signAt(text: string, i: number): string {
  if (text.charCodeAt(i) !== 0x5c) return ''
  SIGN_AT.lastIndex = i
  return SIGN_AT.test(text) ? String.fromCharCode(parseInt(text.slice(i + 2, i + ESCAPE_LENGTH), 16)) : ''
}
