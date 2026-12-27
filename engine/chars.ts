// Character classes by UTF-16 code, for the walkers that read a text by hand (the structural
// rules, the known values, the base64 views). One home, so the alphabets cannot drift apart.

export const code = (s: string, i: number): number => s.charCodeAt(i) // NaN past the end
export const isAlnum = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
// base64url: letters, digits, - and _ (also the characters of a token)
export const isUrlChar = (c: number): boolean => isAlnum(c) || c === 45 || c === 95
// standard base64 without padding: letters, digits, + and /
export const isStdChar = (c: number): boolean => isAlnum(c) || c === 43 || c === 47
export const isAnyB64 = (c: number): boolean => isUrlChar(c) || c === 43 || c === 47
