// The final reviewer's nested generator (plan 1): a secret and an ID as two pairs in one of 10
// pair styles, wrapped under an outer name in one of 23 structures (JSON, a Python dict, a
// PowerShell hashtable, YAML, an env line that holds JSON, a curl body, a call, Hebrew prose).
// rand drives every structure choice, so a draw's structure reruns from its seed. The secret
// and the ID come from samples.ts and stay random.

import { fake } from '../samples'

const OUTERS = ['credentials', 'secrets', 'secret', 'token', 'tokens', 'api_keys', 'passwords', 'password', 'auth', 'config', 'data', 'env', 'vars', 'headers', 'cookies', 'key', 'keys', 'apiKey', 'SECRETS', 'CREDENTIALS', 'login', 'db', 'cloudflare', 'access_token', 'private_key', 'bearer'] as const
const INNERS = ['password', 'api_token', 'client_secret', 'key', 'apiKey', 'token', 'secret', 'Authorization', 'X-Auth-Key', 'access_key', 'pass', 'pwd', 'DB_PASSWORD', 'CF_API_TOKEN', 'api_key', 'value', 'secretKey', 'privateKey', 'auth_token'] as const
const ID_NAMES = ['zone_id', 'account_id', 'id', 'zoneId', 'tag', 'ray', 'uuid'] as const
const VALUES: ReadonlyArray<() => string> = [() => fake.password(), () => fake.alnum(32), () => fake.hex(37), () => fake.alnum(40)]

// The outer names the reviewer counted as secret-named.
const SECRET_OUTER = /secret|token|key|passw|credential|bearer/i

type Style = 'json' | 'jsonmin' | 'py' | 'js' | 'jsmin' | 'eq' | 'eqsp' | 'bare' | 'yaml' | 'arrow'
const STYLES: readonly Style[] = ['json', 'jsonmin', 'py', 'js', 'jsmin', 'eq', 'eqsp', 'bare', 'yaml', 'arrow']

function pair(n: string, v: string, st: Style): string {
  switch (st) {
    case 'json': return '"' + n + '": "' + v + '"'
    case 'jsonmin': return '"' + n + '":"' + v + '"'
    case 'py': return "'" + n + "': '" + v + "'"
    case 'js': return n + ': "' + v + '"'
    case 'jsmin': return n + ':"' + v + '"'
    case 'eq': return n + '="' + v + '"'
    case 'eqsp': return n + ' = "' + v + '"'
    case 'bare': return n + '=' + v
    case 'yaml': return n + ': ' + v
    case 'arrow': return n + ' => "' + v + '"'
  }
}

const WRAPS: ReadonlyArray<(o: string, body: string) => string> = [
  (o, body) => body,
  (o, body) => '{"' + o + '": {' + body + '}}',
  (o, body) => '{"' + o + '":{' + body + '}}',
  (o, body) => '{"' + o + '": [{' + body + '}]}',
  (o, body) => o + ' = {' + body + '}',
  (o, body) => o + ' = { ' + body + ' }',
  (o, body) => 'const ' + o + ' = {' + body + '};',
  (o, body) => '$' + o + ' = @{' + body + '}',
  (o, body) => '$' + o + ' = @{ ' + body + ' }',
  (o, body) => o + ': {' + body + '}',
  (o, body) => o + ':\n  ' + body,
  (o, body) => o.toUpperCase() + '={' + body + '}',
  (o, body) => o.toUpperCase() + "='{" + body + "}'",
  (o, body) => "curl -X POST https://example.com/api -d '{\"" + o + '":{' + body + "}}'",
  (o, body) => "curl -X POST https://example.com/api -d '{\"" + o + '": {' + body + "}}'",
  (o, body) => o + ': ' + body,
  (o, body) => o + ' = ' + body,
  (o, body) => o + '(' + body + ')',
  (o, body) => 'client.' + o + '.update({' + body + '})',
  (o, body) => o + ' { ' + body + ' }',
  (o, body) => '(' + o + ': ' + body + ')',
  (o, body) => 'the ' + o + ': `' + body + '`',
  (o, body) => 'ה-' + o + ' שלי: ' + body,
]

function pick<T>(rand: () => number, list: readonly T[]): T {
  return list[Math.floor(rand() * list.length)]!
}

// One nested text: the secret pair and an ID pair (a 32 hex ID under an ID name) joined by a
// separator, in either order, wrapped under an outer name. outerIsSecretName: the outer name
// marks a secret, as the reviewer grouped them.
export function nestedText(rand: () => number): { text: string; secret: string; outerIsSecretName: boolean; ids: string[] } {
  const wrap = pick(rand, WRAPS), outer = pick(rand, OUTERS), st = pick(rand, STYLES), inner = pick(rand, INNERS)
  const secret = pick(rand, VALUES)(), idName = pick(rand, ID_NAMES), id = fake.hex(32)
  const sep = st === 'bare' || st === 'yaml' ? pick(rand, [', ', ' ', '; ']) : pick(rand, [', ', ',', '; ', ';'])
  const secretFirst = rand() < 0.5
  const body = secretFirst ? pair(inner, secret, st) + sep + pair(idName, id, st) : pair(idName, id, st) + sep + pair(inner, secret, st)
  return { text: wrap(outer, body), secret, outerIsSecretName: SECRET_OUTER.test(outer), ids: [id] }
}
