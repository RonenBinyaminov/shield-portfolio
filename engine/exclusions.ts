// What is public. IDs and hashes, text that sits right after a public-key or DNS
// verification lead, PEM labels that hold no secret, and vendor values that are
// public by design. Ported from spike/measure/rules.js, except isPublicByDesign.

// 16, 32, 40, 64, 96 or 128 hex in one letter case (zone and account IDs, hashes), a Ray ID
// with its colo (16 hex, a hyphen, three capitals), 7 to 12 hex with a letter and a digit
// (short commit hashes), or a UUID, bare or after a short prefix of letters. Also a hash with
// its algorithm in front (sha256:<64 hex>, MD5:<32 hex>, the prefix in any letter case) and an
// SSH fingerprint (SHA256: and 43 base64).
const ALGO_HEX: Record<string, number> = { sha1: 40, sha256: 64, sha384: 96, sha512: 128, md5: 32 }
const ALGO_PREFIX = /^(sha1|sha256|sha384|sha512|md5):/i
const SSH_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/
// A UUID, bare or after a short prefix of 2 to 12 letters and one _ or - (local_<UUID>,
// req-<UUID>): the prefix names the kind of ID, the value is still the UUID.
const UUID = /^(?:[A-Za-z]{2,12}[_-])?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/

export function isIdShape(v: string): boolean {
  const long = /^(?:[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$/
  if (long.test(v) || (v === v.toUpperCase() && long.test(v.toLowerCase()))) return true
  const algo = ALGO_PREFIX.exec(v)
  if (algo) {
    const hex = v.slice(algo[0].length)
    if (hex.length === ALGO_HEX[algo[1]!.toLowerCase()] && (/^[0-9a-f]+$/.test(hex) || /^[0-9A-F]+$/.test(hex))) return true
  }
  if (SSH_FINGERPRINT.test(v)) return true
  if (/^[0-9a-f]{16}-[A-Z]{3}$/.test(v)) return true
  if (/^(?:[0-9a-f]{7,12}|[0-9A-F]{7,12})$/.test(v) && /\d/.test(v) && /[a-fA-F]/.test(v)) return true
  return UUID.test(v)
}

// Leads after which a value is public. Every lead is structural: between the lead and the
// value only the fields of that format may sit, never free text, so a new slot such as
// "--api-token " or "Authorization: Bearer " after a public word always wins.
const DNS_FIELDS = String.raw`(?:(?:\d{1,10}|IN)[ \t]+){0,2}`
const DKIM_TAGS = String.raw`(?:[ \t]*;[ \t]*[a-z]{1,8}=[A-Za-z0-9:.+/=\-]*)*[ \t]*;[ \t]*p=[ \t]*`
const VENDORS =
  'google|facebook|apple|atlassian|adobe|stripe|zoho|docusign|openai|globalsign|miro|notion|onetrust|mongodb|webex|cisco|have-i-been-pwned|yandex|brave|pinterest|loaderio|dropbox|citrix|klaviyo|amazonses'
const PUBLIC_LEADS: RegExp[] = [
  // SSH public key type, then the key
  /(?<![A-Za-z0-9_\-])(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9\-]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-[a-z0-9@.\-]+)[ \t]+$/,
  // DKIM record: v=DKIM1 or k=rsa / k=ed25519, then only tag pairs, then p=
  new RegExp(String.raw`v=DKIM1${DKIM_TAGS}$`),
  new RegExp(String.raw`(?<![A-Za-z0-9_\-])k=(?:rsa|ed25519)${DKIM_TAGS}$`),
  // JWK fields of a public key
  /"(?:n|e|kid|x5c|x5t|x5t#S256|x|y|crv|jti|nonce)"[ \t]*:[ \t]*\[?[ \t]*"$/,
  // any vendor's site or domain verification, and a known vendor's bare -verification
  /(?<![A-Za-z0-9_\-])[A-Za-z0-9][A-Za-z0-9\-]*-(?:site|domain)-verification[=: \t"']*$/i,
  new RegExp(`(?<![A-Za-z0-9_\\-])(?:${VENDORS})-verification[=: \\t"']*$`, 'i'),
  /(?<![A-Za-z0-9_\-])MS=ms$/,
  // _acme-challenge, the rest of its DNS name, then only DNS record fields
  new RegExp(String.raw`_acme-challenge(?:\.[A-Za-z0-9_\-]+)*\.?[ \t]+${DNS_FIELDS}(?:TXT[ \t]+)?"?$`),
  // SRI and hash leads
  /(?<![A-Za-z0-9])sha(?:256|384|512)[-:=][ \t]*$/i,
  /integrity=["']?(?:sha\d{3}-)?$/i,
  // fingerprint as a whole word, then : or = at once, then an optional algorithm
  /(?<![A-Za-z0-9_\-])fingerprint"?[ \t]*[:=][ \t]*"?(?:(?:SHA256|MD5):)?$/i,
  // a DNS record of a key type: the type in capitals, then only its numeric fields
  new RegExp(
    String.raw`(?<![^\s"'])(?:TXT[ \t]+"?|(?:TLSA|SSHFP|DS|DNSKEY)(?:[ \t]+\d{1,5})*[ \t]+|CAA[ \t]+\d{1,3}[ \t]+(?:issue|issuewild|iodef)[ \t]+"?)$`,
  ),
  // a data: URI with base64 content
  /data:[a-z]+\/[a-z0-9.+\-]+;base64,$/i,
]

// Every lead above holds one of these words, so a slice with none of them ends in no lead.
// Two tests, each in the letter case of the leads it stands for.
const LEAD_WORDS = /ssh-|ecdsa-sha2-|DKIM1|k=rsa|k=ed25519|"(?:n|e|kid|x5c|x5t|x5t#S256|x|y|crv|jti|nonce)"|MS=ms|_acme-challenge|TXT|TLSA|SSHFP|DS|DNSKEY|CAA/
const LEAD_WORDS_ANY_CASE = /verification|sha(?:256|384|512)|integrity=|fingerprint|data:/i

// How far before a place its lead is looked for.
const LEAD_REACH = 120

// True when the 120 characters before start end in a public lead.
export function inPublicContext(text: string, start: number): boolean {
  const before = text.slice(Math.max(0, start - LEAD_REACH), start)
  if (!LEAD_WORDS.test(before) && !LEAD_WORDS_ANY_CASE.test(before)) return false
  return PUBLIC_LEADS.some((re) => re.test(before))
}

// Where inPublicContext can say yes: from the start of each word of a lead, as far as it looks. The
// spans are in order and apart, end not included. Most texts hold no such word, and a caller that
// asks about many places of one text looks here first.
export function leadReaches(text: string): { start: number; end: number }[] {
  const starts: number[] = []
  for (const re of [LEAD_WORDS, LEAD_WORDS_ANY_CASE]) {
    const every = new RegExp(re.source, `g${re.flags}`)
    for (let m = every.exec(text); m !== null; m = every.exec(text)) {
      starts.push(m.index)
      every.lastIndex = m.index + 1 // two words can overlap
    }
  }
  const out: { start: number; end: number }[] = []
  for (const start of starts.sort((a, b) => a - b)) {
    const last = out[out.length - 1], end = start + LEAD_REACH + 1
    if (last !== undefined && start <= last.end) last.end = end
    else out.push({ start, end })
  }
  return out
}

// PEM labels that hold no secret. Tested against the label alone, the text between
// "-----BEGIN " and "-----". An unknown label is not public, so its block is masked.
// PGP MESSAGE, PGP SIGNED MESSAGE and CMS are left out: such a message can carry content.
export const PUBLIC_PEM_LABELS: RegExp =
  /^(?:(?:TRUSTED |X509 )?CERTIFICATE|(?:NEW )?CERTIFICATE REQUEST|X509 CRL|(?:RSA |EC |DSA |SSH2 )?PUBLIC KEY|PGP PUBLIC KEY BLOCK|PGP SIGNATURE|(?:DH|EC|DSA) PARAMETERS|PKCS7|ATTRIBUTE CERTIFICATE|SSH SIGNATURE)$/

// A label that the list above does not name is public when it holds PUBLIC KEY or CERTIFICATE
// and not PRIVATE, in any letter case: OPENSSH PUBLIC KEY, TLS CERTIFICATE, certificate.
const PUBLIC_WORDS = /PUBLIC KEY|CERTIFICATE/i
const PRIVATE_WORD = /PRIVATE/i

export function isPublicPemLabel(label: string): boolean {
  return PUBLIC_PEM_LABELS.test(label) || (PUBLIC_WORDS.test(label) && !PRIVATE_WORD.test(label))
}

// Values their vendor publishes on purpose.
const PUBLIC_BY_DESIGN: RegExp[] = [
  // Stripe publishable key. A bare pk_ is not enough: a ClickUp personal token is pk_ digits _ 32 and secret.
  /^pk_(?:live|test)_[A-Za-z0-9]+$/,
  // Supabase publishable key
  /^sb_publishable_[A-Za-z0-9_\-]+$/,
  // AWS IAM unique IDs of a user, role, group, instance profile, policy, policy version or
  // certificate, 16 or 17 characters after the prefix. AKIA and ASIA are access key IDs and are not listed.
  /^(?:AIDA|AROA|AGPA|AIPA|ANPA|ANVA|ASCA)[A-Z2-7]{16,17}$/,
  // Cloudflare Turnstile site key, 24 characters. A secret key also starts with 0x4 and is longer.
  // The format of a real site key or secret key is not stated in the Cloudflare docs (checked
  // 2026-12-18), the 0x4 head and the lengths are kept from observed keys.
  /^0x4[A-Za-z0-9_\-]{21}$/,
  // Turnstile test keys, from https://developers.cloudflare.com/turnstile/troubleshooting/testing/
  // (read 2026-12-18). Test site keys: a digit 1 to 3, x, 20 zeros, two capitals (the listed
  // endings are AA, AB, BB and FF), 24 characters.
  /^[1-3]x0{20}[A-Z]{2}$/,
  // Test secret keys: a digit 1 to 3, x, 31 zeros, AA, 35 characters.
  /^[1-3]x0{31}AA$/,
]

export function isPublicByDesign(v: string): boolean {
  return PUBLIC_BY_DESIGN.some((re) => re.test(v))
}
