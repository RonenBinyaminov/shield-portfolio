// One maker for each alternation branch of every rule of the token catalog (rules-prefix.ts), and
// one for each structural rule that finds a single token (rules-structural.ts). A sample is a token
// as it stands in a text and the part of it that is the secret: the whole token, but for a Slack
// webhook (its path) and a JWT (its signature). Every token is put together at run time from
// samples.ts, so no line here holds one.

import { fake } from '../samples'

export type TokenSample = { text: string; value: string }

const { digits, base32, upperAlnum: upper } = fake
const lower = (n: number): string => fake.alnum(n).toLowerCase()
const bech32 = (n: number): string => upper(n).replace(/[^QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]/g, 'Q')
const same = (v: string): TokenSample => ({ text: v, value: v })
const tokens = (prefixes: string[], n: number): Array<() => TokenSample> => prefixes.map((p) => () => same(fake.token(p, n)))

// Real vendor shapes the reviews named.
export const slackDigits = (p: string) => p + digits(12) + '-' + digits(12) + '-' + digits(13) + '-' + fake.hex(32)
export const xoxb = () => 'xoxb-' + digits(12) + '-' + digits(13) + '-' + fake.alnum(24)
export const glft = () => 'glft-' + fake.hex(64) + '-' + digits(5)
export const atlassianParts = () => 'ATATT3' + fake.alnum(30) + '_' + lower(20) + '-' + lower(20)

// The catalog, by rule id.
export const PREFIX_SAMPLES: Readonly<Record<string, ReadonlyArray<() => TokenSample>>> = {
  'cloudflare-token': tokens(['cfk_', 'cfut_', 'cfat_', 'cfast_'], 48),
  'cloudflare-oauth-token': [() => same(fake.token('cfoat_', 40)), () => same(fake.token('cfoat_', 12) + '.' + fake.alnum(12))],
  'cloudflare-origin-ca-key': [() => same('v1.0-' + fake.hex(24) + '-' + fake.hex(146))],
  'anthropic-key': tokens(['sk-ant-api03-', 'sk-ant-admin01-'], 95),
  'openai-key': [...tokens(['sk-proj-', 'sk-svcacct-', 'sk-admin-', 'sk-service-'], 48), () => same('sk-' + fake.alnum(20) + 'T3BlbkFJ' + fake.alnum(20))],
  'sk-generic': tokens(['sk-'], 40),
  'github-token': [...tokens(['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'], 36), () => same(fake.token('github_pat_', 70))],
  'gitlab-token': [
    ...tokens(['glpat-', 'gldt-', 'glrt-', 'glcbt-', 'glimt-', 'glagent-', 'gloas-', 'glsoat-', 'glffct-', 'glptt-'], 24),
    () => same(glft()),
  ],
  // Slack shapes: digit groups and a hex tail (user, legacy, workspace and refresh tokens),
  // the modern bot token, a numbered app token.
  'slack-token': [
    () => same(xoxb()),
    ...['xoxp-', 'xoxo-', 'xoxs-', 'xoxr-', 'xoxa-2-'].map((p) => () => same(slackDigits(p))),
    ...tokens(['xoxe-'], 40),
    () => same('xapp-1-' + upper(11) + '-' + digits(13) + '-' + fake.hex(64)),
  ],
  'slack-webhook': ['services', 'workflows', 'triggers'].map((kind) => () => {
    const path = fake.alnum(9) + '/' + fake.alnum(11) + '/' + fake.alnum(24)
    return { text: 'https://hooks.slack.com/' + kind + '/' + path, value: path }
  }),
  'stripe-key': [
    ...['sk', 'rk'].flatMap((a) => ['live', 'test', 'prod'].map((b) => () => same(fake.token(a + '_' + b + '_', 24)))),
    () => same(fake.token('whsec_', 32)),
  ],
  'aws-access-key-id': ['AKIA', 'ASIA', 'ABIA', 'ACCA'].map((p) => () => same(p + base32(16))),
  'google-api-key': tokens(['AIza'], 35),
  'google-oauth': [...tokens(['ya29.'], 40), ...tokens(['GOCSPX-'], 28), ...tokens(['1//0'], 40)],
  'azure-entra-secret': ['7Q~', '8Q~'].map((m) => () => same(fake.alnum(3) + m + fake.alnum(34))),
  'azure-cask-key': [() => same(fake.alnum(52) + 'JQQJ9' + fake.alnum(20))],
  'atlassian-token': [...tokens(['ATATT3', 'ATCTT3'], 60), () => same(atlassianParts())],
  'telegram-bot-token': [() => same(digits(9) + ':AA' + fake.alnum(33))],
  'zoho-token': [() => same('1000.' + fake.hex(32) + '.' + fake.hex(32))],
  'clickup-token': [() => same('pk_' + digits(8) + '_' + upper(32))],
  'airtable-pat': [() => same(fake.token('pat', 14) + '.' + fake.hex(64))],
  'notion-token': [...tokens(['ntn_'], 46), ...tokens(['secret_'], 43)],
  'huggingface-token': tokens(['hf_'], 34),
  'npm-token': tokens(['npm_'], 36),
  'pypi-token': tokens(['pypi-AgE'], 60),
  'dockerhub-token': tokens(['dckr_pat_', 'dckr_oat_'], 27),
  'vault-token': tokens(['hvs.', 'hvb.'], 95),
  'digitalocean-token': ['dop_v1_', 'doo_v1_', 'dor_v1_'].map((p) => () => same(p + fake.hex(64))),
  'sentry-token': tokens(['sntrys_', 'sntryu_'], 60),
  'grafana-token': [() => same(fake.token('glsa_', 32) + '_' + fake.hex(8)), ...tokens(['glc_'], 40)],
  'linear-key': tokens(['lin_api_'], 40),
  'postman-key': [() => same('PMAK-' + fake.hex(24) + '-' + fake.hex(34))],
  'sendgrid-key': [() => same(fake.token('SG.', 22) + '.' + fake.alnum(43))],
  'shopify-token': ['shpat_', 'shpca_', 'shppa_', 'shpss_'].map((p) => () => same(p + fake.hex(32))),
  'tailscale-key': [() => same('tskey-auth-' + fake.alnum(12) + '-' + fake.alnum(30))],
  'onepassword-token': tokens(['ops_eyJ'], 120),
  'databricks-token': [() => same('dapi' + fake.hex(32)), () => same('dapi' + fake.hex(32) + '-' + digits(1))],
  'supabase-key': [() => same('sbp_' + lower(40)), ...tokens(['sb_secret_'], 30)],
  'vercel-token': tokens(['vcp_', 'vci_', 'vca_', 'vcr_', 'vck_'], 24),
  'heroku-key': tokens(['HRKU-AA'], 58),
  'age-secret-key': [() => same('AGE-SECRET-KEY-1' + bech32(58))],
  'doppler-token': [
    ...['pt', 'st', 'sa', 'ct', 'scim', 'audit'].map((t) => () => same('dp.' + t + '.' + fake.alnum(43))),
    () => same('dp.st.' + 'dev' + '.' + fake.alnum(43)),
  ],
  'brevo-key': [() => same('xkeysib-' + fake.hex(64) + '-' + fake.alnum(16))],
  'turnstile-secret-shape': [() => same('0x4' + 'AAAAAAA' + fake.alnum(25))],
}

// The kinds whose own alphabet holds a hyphen, by rule id, with a body in base64url as a real one has.
// hyphen: the last character of the body is a hyphen, which one body in 64 ends in.
const body = (n: number, hyphen: boolean): string => (hyphen ? fake.b64url(n - 1) + '-' : fake.b64url(n))
const open = (prefix: string, n: number) => (hyphen: boolean): string => prefix + body(n, hyphen)
export const OPEN_TOKENS: ReadonlyArray<readonly [id: string, make: (hyphen: boolean) => string]> = [
  ['cloudflare-oauth-token', open('cfoat_', 43)], ['anthropic-key', open('sk-ant-api03-', 95)], ['openai-key', open('sk-proj-', 64)], ['gitlab-token', open('glpat-', 20)], ['gitlab-token', open('glpat-', 27)],
  ['google-api-key', open('AIza', 35)], ['google-oauth', open('ya29.', 120)], ['google-oauth', open('GOCSPX-', 28)], ['google-oauth', open('1//0', 60)], ['atlassian-token', open('ATATT3', 80)],
  ['azure-entra-secret', (hyphen) => fake.alnum(3) + '8Q~' + body(34, hyphen)], ['telegram-bot-token', (hyphen) => digits(9) + ':AA' + body(33, hyphen)], ['pypi-token', open('pypi-AgE', 90)], ['dockerhub-token', open('dckr_pat_', 27)],
  ['vault-token', open('hvs.', 95)], ['sendgrid-key', (hyphen) => 'SG.' + fake.b64url(22) + '.' + body(43, hyphen)], ['supabase-key', open('sb_secret_', 32)], ['vercel-token', open('vcp_', 40)], ['heroku-key', open('HRKU-AA', 58)],
  ['turnstile-secret-shape', open('0x4AAAAAAA', 25)],
]

function jwt(): TokenSample {
  const j = fake.jwt()
  return { text: j.token, value: j.signature }
}

// The structural rules, by rule id. The tunnel tokens end in one = of padding and in none, the
// wrapped private keys in one, two and none.
export const STRUCTURAL_SAMPLES: Readonly<Record<string, ReadonlyArray<() => TokenSample>>> = {
  jwt: [jwt],
  'cloudflare-tunnel-token': [
    () => same(fake.tunnelToken()),
    () => same(btoa(JSON.stringify({ a: fake.hex(32), t: fake.uuid(), s: btoa(fake.alnum(36)) }))),
  ],
  'private-key-wrapped': ['PRIVATE KEY', 'RSA PRIVATE KEY', 'OPENSSH PRIVATE KEY'].map((label) => () => same(btoa(fake.pem(label).block))),
}
