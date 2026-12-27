import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { fake } from './samples'
import {
  isCountName,
  isExpression,
  isIdName,
  isNameLike,
  isPathLike,
  isPlaceholder,
  isPublicKeyName,
  isStrong,
  isTemplatePlaceholder,
} from './values'

// A row is [label, input, expected]. The label names the row so a failure shows
// which one broke without printing a generated value.
type Row = [string, string, boolean]

function check(fn: (v: string) => boolean, rows: Row[]): void {
  expect(rows.map(([label, v]) => [label, fn(v)])).toEqual(rows.map(([label, , want]) => [label, want]))
}

// A row built on fake.password() runs on 40 draws. That loop covers only a symbol from
// !@#% in the middle of a value. The explicit rows below cover the other symbols and
// the first and last position.
function passwordRows(label: string, want: boolean): Row[] {
  return Array.from({ length: 40 }, (_, i): Row => [`${label} #${i}`, fake.password(), want])
}

// Real-looking passwords that hold a common symbol at the start or inside. Each must
// count as a real value: not a placeholder and not an expression.
const SYMBOL_PASSWORDS: Row[] = [
  ['MyPassword2024', 'MyPassword2024', false],
  ['Yourpassword1', 'Yourpassword1', false],
  ['$Summer2024!', '$Summer2024!', false],
  ['[Winter2024!x', '[Winter2024!x', false],
  ['<Hunter2pass!', '<Hunter2pass!', false],
  ['{Abc123!xyz', '{Abc123!xyz', false],
  ['aB3x(9Kq#Zz1', 'aB3x(9Kq#Zz1', false],
  ['kP9(vL2#xQ7m', 'kP9(vL2#xQ7m', false],
  ['@Dmin2024!x', '@Dmin2024!x', false],
]

// A truncated display: a token printed as its head, three dots or an ellipsis, and its
// tail. Not a usable credential, so isPlaceholder skips it. The known-secrets list still
// accepts such a value, so isTemplatePlaceholder does not.
function truncatedRows(want: boolean): Row[] {
  return [
    ['head ... tail', 'cfut_' + fake.alnum(6) + '...' + fake.alnum(4), want],
    ['head, ellipsis, tail', 'cfut_' + fake.alnum(6) + '\u2026' + fake.alnum(4), want],
    ['head and three dots', fake.alnum(12) + '...', want],
    ['ellipsis alone', '\u2026', want],
  ]
}

test('isTemplatePlaceholder', () => {
  check(isTemplatePlaceholder, [
    ['${TOKEN}', '${TOKEN}', true],
    ['${{ secrets.CF_TOKEN }}', '${{ secrets.CF_TOKEN }}', true],
    ['$env:CF_API_TOKEN', '$env:CF_API_TOKEN', true],
    ['%API_KEY%', '%API_KEY%', true],
    ['<your-password>', '<your-password>', true],
    ['{{ token }}', '{{ token }}', true],
    ['[token]', '[token]', true],
    ['$CF_API_TOKEN', '$CF_API_TOKEN', true],
    ['***', '***', true],
    ['xxxxxxxx', 'xxxxxxxx', true],
    ...truncatedRows(false),
    ['bullets', '\u2022\u2022\u2022\u2022', true],
    ['changeme', 'changeme', true],
    ['null', 'null', true],
    ['none', 'none', true],
    ['true', 'true', true],
    ['false', 'false', true],
    ['todo', 'todo', true],
    ['example', 'example', true],
    ['placeholder', 'placeholder', true],
    ['redacted', 'redacted', true],
    ...['enabled', 'disabled', 'allowed', 'denied', 'unchanged', 'changed', 'complete', 'default', 'medium', 'Enabled'].map(
      (w): Row => [`state word ${w}`, w, true],
    ),
    ['a state word with a digit is no filler', 'default1', false],
    ['mypassword', 'mypassword', true],
    ['your-api-key', 'your-api-key', true],
    ['YOUR_TOKEN_HERE', 'YOUR_TOKEN_HERE', true],
    ['<SECRET:x#1>', '<SECRET:x#1>', true],
    ['<SECRET:cloudflare-api-token#2>', '<SECRET:cloudflare-api-token#2>', true],
    ['Shield placeholder with text after it', '<SECRET:x#1>trailing', false],
    ['${TOKEN} with text after it', '${TOKEN}x', false],
    ['$token in lowercase is not a template', '$token', false],
    ['your word with a digit', 'your1password', false],
    ['alnum 40', fake.alnum(40), false],
    ...SYMBOL_PASSWORDS,
    ...passwordRows('password', false),
  ])
})

test('isPlaceholder', () => {
  check(isPlaceholder, [
    ['$CF_API_TOKEN', '$CF_API_TOKEN', true],
    ['<your-password>', '<your-password>', true],
    ['${TOKEN}', '${TOKEN}', true],
    ['<SECRET:x#1>', '<SECRET:x#1>', true],
    ['<SECRET:cloudflare-api-token#2>', '<SECRET:cloudflare-api-token#2>', true],
    ['$env:CF_API_TOKEN', '$env:CF_API_TOKEN', true],
    ['%API_KEY%', '%API_KEY%', true],
    ['{{ token }}', '{{ token }}', true],
    ['***', '***', true],
    ['xxxxxxxx', 'xxxxxxxx', true],
    ['changeme', 'changeme', true],
    ['null', 'null', true],
    ['true', 'true', true],
    ['your_api_key', 'your_api_key', true],
    ['$token', '$token', true],
    ['$cfToken', '$cfToken', true],
    ['a word between asterisks', '***REMOVED***', true],
    ['one asterisk each side', '*hidden*', true],
    ['asterisks around a value with a digit are no redaction', '***' + fake.alnum(12) + '***', false],
    // Accepted miss: a password that is $ plus identifier characters reads as a variable.
    ['$Summer2024 (accepted miss)', '$Summer2024', true],
    ...truncatedRows(true),
    ['a leading .. alone is a real value', '..' + fake.alnum(20), false],
    ['process.env.TOKEN', 'process.env.TOKEN', true],
    ['secrets.CF_TOKEN', 'secrets.CF_TOKEN', true],
    ['import.meta.env.VITE_KEY', 'import.meta.env.VITE_KEY', true],
    ['alnum 40', fake.alnum(40), false],
    ['hex 32', fake.hex(32), false],
    ...SYMBOL_PASSWORDS,
    ...passwordRows('password', false),
  ])
})

test('isNameLike', () => {
  check(isNameLike, [
    ['CF_API_Token3', 'CF_API_Token3', true],
    ['CF_API_TOKEN2', 'CF_API_TOKEN2', true],
    ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_API_TOKEN', true],
    ['alnum 40', fake.alnum(40), false],
    ['one word, no underscore', 'Cloudflare', false],
    ['a part with three digits', 'API_TOKEN_123', false],
    ...passwordRows('password', false),
  ])
})

test('isExpression', () => {
  check(isExpression, [
    ['[System.Environment]::GetEnvironmentVariable(', '[System.Environment]::GetEnvironmentVariable(', true],
    ['(Get-Content x)', '(Get-Content x)', true],
    ['$(cat f)', '$(cat f)', true],
    ['@{a=1}', '@{a=1}', true],
    ['@(1,2)', '@(1,2)', true],
    ['@"here"', '@"here"', true],
    ["@'here'", "@'here'", true],
    ['arrow', 'x => y', true],
    ['a call', 'getToken()', true],
    ['a call with a dotted name', 'os.getenv("CF_TOKEN")', true],
    // Accepted miss: a password that ends in a call shape reads as code.
    ['Passw0rd(1) (accepted miss)', 'Passw0rd(1)', true],
    ['a call with no closer', 'getToken(', false],
    ['alnum 40', fake.alnum(40), false],
    ...SYMBOL_PASSWORDS,
    ...passwordRows('password', false),
  ])
})

test('isPathLike', () => {
  check(isPathLike, [
    ['C:\\keys\\a.pem', 'C:\\keys\\a.pem', true],
    ['~/x', '~/x', true],
    ['./a', './a', true],
    ['/etc/ssl/', '/etc/ssl/', true],
    ['cert.pem', 'cert.pem', true],
    ['creds.json', 'creds.json', true],
    ['prod.env', 'prod.env', true],
    ['notes.txt', 'notes.txt', true],
    ['keys/origin.pem', 'keys/origin.pem', true],
    ['certs\\origin.key', 'certs\\origin.key', true],
    ['UNC path', '\\\\nas\\certs\\origin.key', true],
    // Accepted miss: base64 that starts with / and holds a second / reads as a path.
    ['leading slash base64 (accepted miss)', '/aB3d/Kq9x+Zz1AbCdEf', true],
    ['a word with a slash and no key extension', 'keys/origin', false],
    ['alnum 40', fake.alnum(40), false],
    ...passwordRows('password', false),
  ])
})

test('isStrong', () => {
  check(isStrong, [
    ['alnum 40', fake.alnum(40), true],
    ['lowercase with a digit', 'abcdefg1', true],
    ['mixed case letters only', 'abcdEfgh', true],
    ['lowercase letters only', 'abcdefgh', false],
    ['seven chars', 'abc123X', false],
    ['IPv4 with a prefix', '10.0.0.1/24', false],
    ['IPv4', '192.168.10.20', false],
    ...passwordRows('password', true),
  ])
})

test('isCountName', () => {
  check(isCountName, [
    ['max_tokens', 'max_tokens', true],
    ['input_tokens', 'input_tokens', true],
    ['tokens_used', 'tokens_used', true],
    ['tokenizer', 'tokenizer', true],
    ['maxTokens', 'maxTokens', true],
    ['max_completion_tokens', 'max_completion_tokens', true],
    ['maxtokens', 'maxtokens', true],
    ['tokens', 'tokens', true],
    ['max_new_tokens', 'max_new_tokens', true],
    ['token_usage', 'token_usage', true],
    ['token_count', 'token_count', true],
    ['anthropic-ratelimit-tokens-reset', 'anthropic-ratelimit-tokens-reset', true],
    ['cf_api_token', 'cf_api_token', false],
    ['access_token', 'access_token', false],
    ['auth_token_internal', 'auth_token_internal', false],
    ['token_info', 'token_info', false],
    ['INPUT_TOKEN', 'INPUT_TOKEN', false],
    ['cached_token', 'cached_token', false],
    ['context_token', 'context_token', false],
    ['total_token_secret', 'total_token_secret', false],
  ])
})

test('isIdName', () => {
  check(isIdName, [
    ['token_id', 'token_id', true],
    ['CF_API_ACCOUNT_ID', 'CF_API_ACCOUNT_ID', true],
    ['secretId', 'secretId', true],
    ['apiKeyID', 'apiKeyID', true],
    ['sha256Hash', 'sha256Hash', true],
    ['secretV2Id', 'secretV2Id', true],
    ['secret_arn', 'secret_arn', true],
    ['token_expires_at', 'token_expires_at', true],
    ['zone_tag', 'zone_tag', true],
    ['key_file_path', 'key_file_path', true],
    ['webhook.url', 'webhook.url', true],
    ['ray', 'ray', true],
    ['etag', 'etag', true],
    ['client_secret', 'client_secret', false],
    ['valid_secret', 'valid_secret', false],
    ['password_valid', 'password_valid', false],
    ['CF_API_TOKEN', 'CF_API_TOKEN', false],
    ['paid', 'paid', false],
    ['apikey', 'apikey', false],
  ])
})

test('isPublicKeyName', () => {
  check(isPublicKeyName, [
    ['public_key', 'public_key', true],
    ['site_key', 'site_key', true],
    ['sitekey', 'sitekey', true],
    ['pubkey', 'pubkey', true],
    ['publickey', 'publickey', true],
    ['publishable_key', 'publishable_key', true],
    ['TURNSTILE_SITE_KEY', 'TURNSTILE_SITE_KEY', true],
    ['VAPID_PUBLIC_KEY', 'VAPID_PUBLIC_KEY', true],
    ['publicKey', 'publicKey', true],
    ['private_key', 'private_key', false],
    ['api_key', 'api_key', false],
    ['secret_key', 'secret_key', false],
    ['client_key', 'client_key', false],
    ['republic_key_id', 'republic_key_id', false],
    ['SITE_KEY_SECRET', 'SITE_KEY_SECRET', false],
    ['public_key_password', 'public_key_password', false],
    ['PUBLIC_KEY_ID', 'PUBLIC_KEY_ID', false],
    ['site_key_secret_value', 'site_key_secret_value', false],
  ])
})

test('no pattern runs long on a megabyte of one character', { timeoutMs: 30_000 }, () => {
  const fns: [string, (v: string) => boolean][] = [
    ['isTemplatePlaceholder', isTemplatePlaceholder],
    ['isPlaceholder', isPlaceholder],
    ['isNameLike', isNameLike],
    ['isExpression', isExpression],
    ['isPathLike', isPathLike],
    ['isStrong', isStrong],
    ['isCountName', isCountName],
    ['isIdName', isIdName],
    ['isPublicKeyName', isPublicKeyName],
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
