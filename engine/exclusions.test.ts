import { expect, test } from 'claude-code/testing'
import { seeded } from './gen/megabytes'
import { calibrate, within } from './gen/timing'
import { fake } from './samples'
import { PUBLIC_PEM_LABELS, inPublicContext, isIdShape, isPublicByDesign, isPublicPemLabel, leadReaches } from './exclusions'
import { applyMask, findIn, SessionValues, TYPED } from './pipeline'

// A row is [label, input, expected]. The label names the row so a failure shows
// which one broke without printing a generated value.
type Row = [string, string, boolean]

function check(fn: (v: string) => boolean, rows: Row[]): void {
  expect(rows.map(([label, v]) => [label, fn(v)])).toEqual(rows.map(([label, , want]) => [label, want]))
}

test('isIdShape', () => {
  check(isIdShape, [
    ['hex 16', fake.hex(16), true],
    ['hex 32', fake.hex(32), true],
    ['hex 40', fake.hex(40), true],
    ['hex 64', fake.hex(64), true],
    ['hex 96', fake.hex(96), true],
    ['hex 128', fake.hex(128), true],
    ['capital hex 32', fake.hex(32).toUpperCase(), true],
    ['capital hex 40', fake.hex(40).toUpperCase(), true],
    ['capital hex 64', fake.hex(64).toUpperCase(), true],
    ['Ray ID with its colo', fake.hex(16) + '-TLV', true],
    ['hex 7', fake.hex(7), true],
    ['hex 12', fake.hex(12), true],
    ['uuid', fake.uuid(), true],
    ['uppercase uuid', fake.uuid().toUpperCase(), true],
    ['hex 32 in mixed case', fake.mixedHex(32), false],
    ['hex 37', fake.hex(37), false],
    ['hex 13', fake.hex(13), false],
    ['hex 6', fake.hex(6), false],
    ['alnum 32', fake.alnum(32), false],
    ['digits only 8', fake.digits(8), false],
    ['sha256: and 64 hex', 'sha256:' + fake.hex(64), true],
    ['SHA256: and 64 capital hex', 'SHA256:' + fake.hex(64).toUpperCase(), true],
    ['sha1: and 40 hex', 'sha1:' + fake.hex(40), true],
    ['Sha384: and 96 hex', 'Sha384:' + fake.hex(96), true],
    ['sha512: and 128 hex', 'sha512:' + fake.hex(128), true],
    ['md5: and 32 hex', 'md5:' + fake.hex(32), true],
    ['SSH fingerprint: SHA256: and 43 base64', 'SHA256:' + fake.b64(43), true],
    ['sha256: and 63 hex is not a hash', 'sha256:' + fake.hex(63), false],
    ['md5: and 40 hex is not a hash', 'md5:' + fake.hex(40), false],
    ['sha256: and 64 mixed-case hex', 'sha256:' + fake.mixedHex(64), false],
    ['sha256: and 44 base64 is no fingerprint', 'SHA256:' + fake.b64(44), false],
    ['an unknown algorithm', 'sha999:' + fake.hex(64), false],
  ])
})

test('inPublicContext', () => {
  const v = fake.alnum(40)
  const at = (before: string): [string, string, number] => [before, before + v, before.length]
  const rows: [string, string, number, boolean][] = [
    ['ssh-ed25519 ' + 'v', 'ssh-ed25519 ' + v, 12, true],
    ['v=DKIM1; k=rsa; p=' + 'v', 'v=DKIM1; k=rsa; p=' + v, 18, true],
    ['token ' + 'v', 'token ' + v, 6, false],
    [...at('"n": "'), true],
    [...at('"x": "'), true],
    [...at('"y": "'), true],
    [...at('"e": "'), true],
    [...at('google-site-verification='), true],
    [...at('slack-domain-verification='), true],
    [...at('1password-site-verification='), true],
    [...at('postman-domain-verification='), true],
    [...at('canva-site-verification='), true],
    [...at('zoho-verification='), true],
    [...at('email-verification='), false],
    [...at('password-verification='), false],
    [...at('<script integrity="sha384-'), true],
    [...at('password='), false],
    [...at('mysql -u root -p='), false],
    [...at('ssh-rsa '), true],
    [...at('"kid": "'), true],
    [...at('"x5c": ["'), true],
    [...at('MS=ms'), true],
    [...at('v=DKIM1; p='), true],
    [...at('"v=DKIM1; k=rsa; t=s; h=sha256; p='), true],
    [...at('k=rsa; p='), true],
    [...at('_acme-challenge.example.com. 300 IN TXT "'), true],
    [...at('_acme-challenge.example.com '), true],
    [...at('example.com. IN TXT "'), true],
    [...at('example.com. 3600 IN DS 2371 13 2 '), true],
    [...at('host fingerprint: '), true],
    [...at('Fingerprint: SHA256:'), true],
    [...at('<img src="data:image/png;base64,'), true],
    [...at('my creds are '), false],
    [...at('the password field needs '), false],
    [...at('cards '), false],
    [...at('?p='), false],
    [...at('user=admin p='), false],
    [...at('ssh-ed25519 ' + 'x'.repeat(130) + ' then '), false],
    // A new slot between a public lead and the value: the slot wins.
    [...at('curl "https://api.cloudflare.com/client/v4/zones/ZONE/dns_records?type=TXT&name=_acme-challenge.example.com" -H "Authorization: Bearer '), false],
    [...at('curl "https://api.example.net/dns?name=_acme-challenge.example.com" -H "X-Auth-Email: ops@example.com" -H "X-Auth-Key: '), false],
    [...at('flarectl dns list --type CAA --api-token '), false],
    [...at('python sync.py --record-type DS --api-key '), false],
    [...at('AD DS admin password: '), false],
    [...at('the ds password is '), false],
    [...at('accepted the host fingerprint, password: '), false],
    [...at('{"fingerprint":"ab12","api_token":"'), false],
    [...at('FINGERPRINT_API_KEY='), false],
    [...at('v=DKIM1 selector ok, smtp password: '), false],
  ]
  expect(rows.map(([label, text, start]) => [label, inPublicContext(text, start)])).toEqual(
    rows.map(([label, , , want]) => [label, want]),
  )
})

test('leadReaches: every place in a public context lies in one, and a text without a word of a lead has none', () => {
  const isReached = (t: string, i: number): boolean => leadReaches(t).some((r) => r.start <= i && i < r.end)
  expect([leadReaches('the password is in the notes of the day').length, leadReaches('').length]).toEqual([0, 0])
  // as far from its lead as a value can stand, and one character further
  const far = `TXT${' '.repeat(118)}x`
  expect([120, 121].map((n) => [inPublicContext(`TXT${' '.repeat(n - 3)}x`, n), isReached(far, n)])).toEqual([[true, true], [false, false]])
  // the same behind a word that overlaps it
  const both = `TXTLSA${' '.repeat(117)}x`
  expect([122, 123].map((n) => [inPublicContext(both, n), isReached(both, n)])).toEqual([[true, true], [false, false]])
  // 300 texts of leads, of pieces that overlap and of other words, asked at every place
  const pieces = ['TXT ', 'TLSA 3 1 1 ', 'SSHFPDS ', 'TXTLSA ', 'DNSKEY ', 'v=DKIM1; k=rsa; p=', '"kid": "', 'MS=ms', 'fingerprint: ', 'sha256-', 'SHA512:', 'ssh-rsa ', 'zoho-verification=', 'data:image/png;base64,', 'Integrity="', 'the notes ', 'x'.repeat(90), ' ', '\n']
  let inContext = 0
  for (let seed = 1; seed <= 300; seed++) {
    const rand = seeded(seed), t = Array.from({ length: 8 }, () => pieces[Math.floor(rand() * pieces.length)]).join(''), reaches = leadReaches(t)
    const missed = Array.from({ length: t.length + 1 }, (_, i) => i).filter((i) => {
      if (!inPublicContext(t, i)) return false
      inContext++
      return !reaches.some((r) => r.start <= i && i < r.end)
    })
    expect([seed, missed, reaches.every((r, k) => r.start < r.end && (k === 0 || reaches[k - 1]!.end < r.start))]).toEqual([seed, [], true])
  }
  expect(inContext > 1000).toBe(true)
})

test('PUBLIC_PEM_LABELS', () => {
  const t = (label: string): boolean => PUBLIC_PEM_LABELS.test(label)
  check(t, [
    ['CERTIFICATE', 'CERTIFICATE', true],
    ['TRUSTED CERTIFICATE', 'TRUSTED CERTIFICATE', true],
    ['X509 CERTIFICATE', 'X509 CERTIFICATE', true],
    ['CERTIFICATE REQUEST', 'CERTIFICATE REQUEST', true],
    ['NEW CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST', true],
    ['X509 CRL', 'X509 CRL', true],
    ['PUBLIC KEY', 'PUBLIC KEY', true],
    ['RSA PUBLIC KEY', 'RSA PUBLIC KEY', true],
    ['EC PUBLIC KEY', 'EC PUBLIC KEY', true],
    ['PGP PUBLIC KEY BLOCK', 'PGP PUBLIC KEY BLOCK', true],
    ['PGP SIGNATURE', 'PGP SIGNATURE', true],
    ['DH PARAMETERS', 'DH PARAMETERS', true],
    ['EC PARAMETERS', 'EC PARAMETERS', true],
    ['DSA PARAMETERS', 'DSA PARAMETERS', true],
    ['PKCS7', 'PKCS7', true],
    ['ATTRIBUTE CERTIFICATE', 'ATTRIBUTE CERTIFICATE', true],
    ['SSH SIGNATURE', 'SSH SIGNATURE', true],
    ['PGP MESSAGE', 'PGP MESSAGE', false],
    ['PGP SIGNED MESSAGE', 'PGP SIGNED MESSAGE', false],
    ['CMS', 'CMS', false],
    ['ARGO TUNNEL TOKEN', 'ARGO TUNNEL TOKEN', false],
    ['PRIVATE KEY', 'PRIVATE KEY', false],
    ['RSA PRIVATE KEY', 'RSA PRIVATE KEY', false],
    ['EC PRIVATE KEY', 'EC PRIVATE KEY', false],
    ['OPENSSH PRIVATE KEY', 'OPENSSH PRIVATE KEY', false],
    ['ENCRYPTED PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', false],
    ['PGP PRIVATE KEY BLOCK', 'PGP PRIVATE KEY BLOCK', false],
    ['an unknown label', 'SOMETHING ELSE', false],
    ['anchored at the end', 'CERTIFICATE AND PRIVATE KEY', false],
    ['anchored at the start', 'NOT A CERTIFICATE', false],
    ['the same label twice gives the same answer', 'CERTIFICATE', true],
  ])
})

test('isPublicByDesign', () => {
  const zeros = (n: number): string => '0'.repeat(n)
  check(isPublicByDesign, [
    ['Stripe pk_live_', 'pk_live_' + fake.alnum(24), true],
    ['Stripe pk_test_', 'pk_test_' + fake.alnum(24), true],
    ['ClickUp pk_ digits _ 32', 'pk_' + fake.digits(8) + '_' + fake.upperAlnum(32), false],
    ['bare pk_', 'pk_' + fake.alnum(24), false],
    ['Stripe sk_live_', 'sk_live_' + fake.alnum(24), false],
    ['Supabase sb_publishable_', 'sb_publishable_' + fake.alnum(30), true],
    ['Supabase sb_secret_', 'sb_secret_' + fake.alnum(30), false],
    ['AWS AIDA 17', 'AIDA' + fake.base32(17), true],
    ['AWS AROA', 'AROA' + fake.base32(16), true],
    ['AWS AGPA', 'AGPA' + fake.base32(16), true],
    ['AWS AIPA', 'AIPA' + fake.base32(16), true],
    ['AWS ANPA', 'ANPA' + fake.base32(16), true],
    ['AWS ANVA', 'ANVA' + fake.base32(16), true],
    ['AWS ASCA', 'ASCA' + fake.base32(16), true],
    ['AWS AKIA', 'AKIA' + fake.base32(16), false],
    ['AWS ASIA', 'ASIA' + fake.base32(16), false],
    ['AWS AIDA too short', 'AIDA' + fake.base32(15), false],
    ['AWS AIDA too long', 'AIDA' + fake.base32(18), false],
    ['AWS AIDA with a longer run', 'AIDA' + fake.base32(40), false],
    ['Turnstile site key, 24 chars', '0x4' + fake.alnum(21), true],
    ['Turnstile secret key, 35 chars', '0x4' + fake.alnum(32), false],
    ['Turnstile dummy site key 1x AA', '1x' + zeros(20) + 'AA', true],
    ['Turnstile dummy site key 2x AB', '2x' + zeros(20) + 'AB', true],
    ['Turnstile dummy site key 3x FF', '3x' + zeros(20) + 'FF', true],
    ['Turnstile dummy secret key 1x', '1x' + zeros(31) + 'AA', true],
    ['Turnstile dummy secret key 3x', '3x' + zeros(31) + 'AA', true],
    ['dummy shape with 4x', '4x' + zeros(20) + 'AA', false],
    ['alnum 40', fake.alnum(40), false],
  ])
})

test('isPublicPemLabel: the list, and any label that holds PUBLIC KEY or CERTIFICATE and not PRIVATE', () => {
  check(isPublicPemLabel, [
    ['CERTIFICATE', 'CERTIFICATE', true],
    ['PGP SIGNATURE', 'PGP SIGNATURE', true],
    ['DH PARAMETERS', 'DH PARAMETERS', true],
    ['OPENSSH PUBLIC KEY', 'OPENSSH PUBLIC KEY', true],
    ['ECDSA PUBLIC KEY', 'ECDSA PUBLIC KEY', true],
    ['ED25519 PUBLIC KEY', 'ED25519 PUBLIC KEY', true],
    ['CERTIFICATE CHAIN', 'CERTIFICATE CHAIN', true],
    ['TLS CERTIFICATE', 'TLS CERTIFICATE', true],
    ['X509 CERTIFICATE REQUEST', 'X509 CERTIFICATE REQUEST', true],
    ['lowercase certificate', 'certificate', true],
    ['mixed case public key', 'Ssh2 Public Key', true],
    ['PRIVATE KEY', 'PRIVATE KEY', false],
    ['RSA PRIVATE KEY', 'RSA PRIVATE KEY', false],
    ['CERTIFICATE PRIVATE KEY', 'CERTIFICATE PRIVATE KEY', false],
    ['lowercase private public key', 'private public key', false],
    ['ARGO TUNNEL TOKEN', 'ARGO TUNNEL TOKEN', false],
    ['PGP MESSAGE', 'PGP MESSAGE', false],
  ])
})

test('no pattern runs long on a megabyte of one character', { timeoutMs: 30_000 }, () => {
  const fns: [string, (v: string) => boolean][] = [
    ['isIdShape', isIdShape],
    ['isPublicByDesign', isPublicByDesign],
    ['PUBLIC_PEM_LABELS', (v) => PUBLIC_PEM_LABELS.test(v)],
    ['isPublicPemLabel', isPublicPemLabel],
    ['inPublicContext', (v) => inPublicContext(v, v.length)],
  ]
  const slow: string[] = []
  for (const c of ['a', '(', '<', '$']) {
    const big = c.repeat(1024 * 1024)
    for (const [name, fn] of fns) {
      const cal = calibrate(), t0 = performance.now()
      fn(big)
      // order-of-magnitude bound (timing ruling of 2026-12-17), scaled by a calibration (gen/timing.ts)
      if (!within(performance.now() - t0, 1500, cal)) slow.push(`${name} on ${c}`)
    }
  }
  expect(slow).toEqual([])
})

// ---------- version 2, fix 1 ----------

test('a UUID after a short prefix of letters and one _ or - is an ID shape, as a bare UUID is', () => {
  check(isIdShape, [
    ['local_ and a uuid', 'local_' + fake.uuid(), true],
    ['req- and a uuid', 'req-' + fake.uuid(), true],
    ['two letters and a uuid', 'ab_' + fake.uuid(), true],
    ['twelve letters and a capital uuid', 'Abcdefghijkl-' + fake.uuid().toUpperCase(), true],
    ['one letter and a uuid', 'a_' + fake.uuid(), false],
    ['thirteen letters and a uuid', 'abcdefghijklm_' + fake.uuid(), false],
    ['a digit in the prefix', 'lo1_' + fake.uuid(), false],
    ['two separators', 'local__' + fake.uuid(), false],
    ['a dot as the separator', 'local.' + fake.uuid(), false],
    ['a uuid and then a suffix', fake.uuid() + '_local', false],
  ])
})

test('a prefixed UUID under a neutral or an ID name gives no finding, and under a secret name it is not fed, as a bare UUID', () => {
  const u = fake.uuid(), p = fake.password()
  const count = (text: string) => findIn(text, 'typed', TYPED, new SessionValues(1)).findings.length
  expect([count(`session = local_${u}`), count(`secret-id: req-${u}`), count(`secret: ${u}`), count(`password: ${p}`)]).toEqual([0, 0, 1, 1])
  // a suspected finding of an ID shape is masked but never goes on the known list
  const fedOf = (text: string) => {
    const s = new SessionValues(1)
    const out = applyMask(findIn(text, 'typed', TYPED, s), s)
    return [out.masked.length, s.known.size]
  }
  expect([fedOf(`secret: ${u}`), fedOf(`secret: local_${u}`), fedOf(`password: ${p}`)]).toEqual([[1, 0], [1, 0], [1, 1]])
})
