// Self-identifying tokens: a vendor prefix or marker proves what the value is, so a
// match is masked wherever it sits. Ported from PREFIX in spike/measure/rules.js,
// every entry except jwt and eyj-json-blob (the structural rules own those).
// Changed from the spike:
// - The edges come from edges.ts: a token may also start right after an escape, beside a hyphen that
//   stands alone, and beside a word outside English with a hyphen between.
// - cloudflare-oauth-token, gitlab-token and the ya29 branch of google-oauth take a dot only
//   between two other token characters, so a sentence's full stop or a "..." is not taken.
// - Open-ended rules whose body allows _ - or . reject a word-like body (an identifier).
//   Fix round 2: word-like is judged on the whole value after the literal prefix, by parts.
// - telegram-bot-token may start right after "bot" (the Bot API URL).
// - turnstile-secret-shape needs 0x4AAAAAAA, doppler-token takes a config segment,
//   databricks-token takes a -N suffix, sk-generic names no characters of the value.

import { TOKEN_END, TOKEN_START } from './edges'
import type { PatternRule } from './types'

// rejectIdentifiers: the rule's body is open-ended and allows _ - or . so an identifier can
// look like it. Such a rule rejects a word-like body (see isWordLikeBody).
type Meta = { type: string; keywords: string[]; slug?: string; reason?: string; rejectIdentifiers?: boolean; source?: string }

// An identifier, not a token: the whole value after the rule's literal prefix has no capital
// letter, splits on _ - . into two or more parts, and every part is lowercase letters with at
// most two digits after them, or one or two digits. cassette_library_dir and
// dashboard-production-01 are word-like. A part of 12 digits or of 32 hex is not, so a Slack
// token with digit groups and a hex tail stays a token.
const WORD_PART = /^(?:[a-z]+[0-9]{0,2}|[0-9]{1,2})$/
function isWordLikeBody(body: string): boolean {
  if (/[A-Z]/.test(body)) return false
  const parts = body.split(/[_.\-]/)
  return parts.length >= 2 && parts.every((p) => WORD_PART.test(p))
}

// The value without the longest keyword it starts with (keywords are the rule's lowercase prefixes).
function afterPrefix(value: string, keywords: string[]): string {
  const lower = value.toLowerCase()
  let cut = 0
  for (const k of keywords) if (k.length > cut && lower.startsWith(k)) cut = k.length
  return value.slice(cut)
}

// A run of token characters with a dot allowed only between two of them, at least n long.
const dotted = (n: number): string => String.raw`(?:[A-Za-z0-9_\-]|(?<=[A-Za-z0-9_\-])\.(?=[A-Za-z0-9_\-])){${n},}`

function tok(id: string, body: string, meta: Meta): PatternRule {
  return {
    id,
    slug: meta.slug ?? id,
    type: meta.type,
    tier: 'certain',
    notify: true,
    keywords: meta.keywords,
    re: new RegExp(meta.source ?? TOKEN_START + '(' + body + ')' + TOKEN_END, 'gd'),
    group: 1,
    reason: meta.reason ?? `starts with the prefix of ${article(meta.type)} ${meta.type}`,
    // A hyphen behind a name is a sign of the text, no part that makes the name less of one.
    ...(meta.rejectIdentifiers ? { accept: (v: string) => !isWordLikeBody(afterPrefix(v.replace(/-+$/, ''), meta.keywords)) } : {}),
  }
}

function article(type: string): string {
  return /^[aeiou]/i.test(type) || /^npm /.test(type) ? 'an' : 'a'
}

const shape = (type: string): string => `has the shape of ${article(type)} ${type}`

// The length of a whole token, for the kinds that have one, may end in a hyphen and have a pattern that
// leaves the length open. At that length a hyphen at the end is the token's own.
// - jwt is the signature that rules-structural.ts finds (RFC 7518): 48, 96 or 132 bytes, or the 384 of an RSA
//   key of 3072 bits. One of 32, 64, 256 or 512 bytes has bits to spare in its last character and never ends
//   in a hyphen.
// - An Azure client secret has up to 40 characters (Microsoft Purview, read 2026-12-22).
// - No vendor page was found that states the other two: GOCSPX- and 28 characters as in our samples, and
//   35 as in the documented Turnstile test keys. A wrong length costs little: a hyphen behind such a
//   token stays in its mask.
export const WHOLE_LENGTHS: Readonly<Record<string, readonly number[]>> = {
  'azure-entra-secret': [40],
  'google-oauth': [35],
  'turnstile-secret-shape': [35],
  jwt: [48, 96, 132, 384].map((bytes) => (bytes * 4) / 3),
}

export const PREFIX_RULES: PatternRule[] = [
  tok('cloudflare-token', 'cf(?:k|ut|at|ast)_[A-Za-z0-9]{40,64}', {
    slug: 'cloudflare-api-token', type: 'Cloudflare API token', keywords: ['cfk_', 'cfut_', 'cfat_', 'cfast_'],
  }),
  tok('cloudflare-oauth-token', 'cfoat_' + dotted(20), { type: 'Cloudflare OAuth token', keywords: ['cfoat_'], rejectIdentifiers: true }),
  tok('cloudflare-origin-ca-key', 'v1\\.0-[a-f0-9]{24}-[a-f0-9]{146}', { type: 'Cloudflare Origin CA key', keywords: ['v1.0-'] }),
  tok('anthropic-key', 'sk-ant-[a-z0-9]{2,12}-[A-Za-z0-9_\\-]{20,}', { type: 'Anthropic API key', keywords: ['sk-ant-'], rejectIdentifiers: true }),
  tok('openai-key', 'sk-(?:proj|svcacct|admin|service)-[A-Za-z0-9_\\-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}', {
    type: 'OpenAI API key', keywords: ['sk-proj-', 'sk-svcacct-', 'sk-admin-', 'sk-service-', 't3blbkfj'], rejectIdentifiers: true,
  }),
  tok('sk-generic', 'sk-[A-Za-z0-9]{32,}', { type: 'Generic API key', keywords: ['sk-'], reason: 'starts with a common API key prefix' }),
  tok('github-token', 'gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,}', {
    type: 'GitHub token', keywords: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'], rejectIdentifiers: true,
  }),
  tok('gitlab-token', 'gl(?:pat|dt|rt|cbt|ft|imt|agent|oas|soat|ffct|ptt)-' + dotted(20), {
    type: 'GitLab token', keywords: ['glpat-', 'gldt-', 'glrt-', 'glcbt-', 'glft-', 'glimt-', 'glagent-', 'gloas-', 'glsoat-', 'glffct-', 'glptt-'], rejectIdentifiers: true,
  }),
  tok('slack-token', 'xox[abeoprs]-[A-Za-z0-9\\-]{10,}|xapp-\\d-[A-Za-z0-9\\-]{10,}', {
    type: 'Slack token', keywords: ['xoxa-', 'xoxb-', 'xoxe-', 'xoxo-', 'xoxp-', 'xoxr-', 'xoxs-', 'xapp-'], rejectIdentifiers: true,
  }),
  {
    id: 'slack-webhook', slug: 'slack-webhook', type: 'Slack webhook URL', tier: 'certain', notify: true,
    keywords: ['hooks.slack.com/'],
    re: /hooks\.slack\.com\/(?:services|workflows|triggers)\/([A-Za-z0-9+/]{30,})/gd,
    group: 1,
    reason: 'is the secret path of a Slack webhook URL',
  },
  tok('stripe-key', '(?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{24,}', {
    type: 'Stripe secret key', keywords: ['k_live_', 'k_test_', 'k_prod_', 'whsec_'],
  }),
  tok('aws-access-key-id', '(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}', { type: 'AWS access key ID', keywords: ['akia', 'asia', 'abia', 'acca'] }),
  tok('google-api-key', 'AIza[A-Za-z0-9_\\-]{35}', { type: 'Google API key', keywords: ['aiza'] }),
  tok('google-oauth', 'ya29\\.' + dotted(20) + '|GOCSPX-[A-Za-z0-9_\\-]{20,}|1//0[A-Za-z0-9_\\-]{29,}', {
    type: 'Google OAuth token', keywords: ['ya29.', 'gocspx-', '1//0'], rejectIdentifiers: true,
  }),
  tok('azure-entra-secret', '[A-Za-z0-9_~.\\-]{3}[78]Q~[A-Za-z0-9_~.\\-]{31,34}', {
    type: 'Azure Entra client secret', keywords: ['7q~', '8q~'], reason: shape('Azure Entra client secret'),
  }),
  tok('azure-cask-key', '[A-Za-z0-9]{52}JQQJ9[A-Za-z0-9]{20,}', {
    type: 'Azure access key', keywords: ['jqqj9'], reason: 'carries the signature of an Azure access key',
  }),
  tok('atlassian-token', 'AT(?:ATT|CTT)3[A-Za-z0-9+/=_\\-]{50,}', { type: 'Atlassian API token', keywords: ['atatt3', 'atctt3'], rejectIdentifiers: true }),
  // Also right after "bot": the token sits glued to it in a Bot API URL, /bot<token>/getMe.
  tok('telegram-bot-token', '', {
    type: 'Telegram bot token', keywords: [':aa'], reason: shape('Telegram bot token'),
    source: '(?:' + TOKEN_START + '|(?<=bot))(' + String.raw`\d{8,10}:AA[A-Za-z0-9_\-]{33}` + ')' + TOKEN_END,
  }),
  tok('zoho-token', '1000\\.[a-f0-9]{32}\\.[a-f0-9]{32}', { type: 'Zoho OAuth token', keywords: ['1000.'] }),
  tok('clickup-token', 'pk_\\d{5,10}_[0-9A-Z]{32}', { type: 'ClickUp API token', keywords: ['pk_'] }),
  tok('airtable-pat', 'pat[A-Za-z0-9]{14}\\.[a-f0-9]{64}', { type: 'Airtable personal access token', keywords: ['pat'] }),
  tok('notion-token', 'ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43}', { type: 'Notion token', keywords: ['ntn_', 'secret_'] }),
  tok('huggingface-token', 'hf_[A-Za-z0-9]{34}', { type: 'Hugging Face token', keywords: ['hf_'] }),
  tok('npm-token', 'npm_[A-Za-z0-9]{36}', { type: 'npm token', keywords: ['npm_'] }),
  tok('pypi-token', 'pypi-AgE[A-Za-z0-9_\\-]{50,}', { type: 'PyPI token', keywords: ['pypi-age'], rejectIdentifiers: true }),
  tok('dockerhub-token', 'dckr_(?:pat|oat)_[A-Za-z0-9_\\-]{27,}', { type: 'Docker Hub token', keywords: ['dckr_pat_', 'dckr_oat_'], rejectIdentifiers: true }),
  tok('vault-token', 'hv[sb]\\.[A-Za-z0-9_\\-]{90,}', { type: 'HashiCorp Vault token', keywords: ['hvs.', 'hvb.'], rejectIdentifiers: true }),
  tok('digitalocean-token', 'do[por]_v1_[a-f0-9]{64}', { type: 'DigitalOcean token', keywords: ['dop_v1_', 'doo_v1_', 'dor_v1_'] }),
  tok('sentry-token', 'sntry[us]_[A-Za-z0-9+/=_]{40,}', { type: 'Sentry token', keywords: ['sntrys_', 'sntryu_'], rejectIdentifiers: true }),
  tok('grafana-token', 'glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/]{32,}', { type: 'Grafana token', keywords: ['glsa_', 'glc_'] }),
  tok('linear-key', 'lin_api_[A-Za-z0-9]{40}', { type: 'Linear API key', keywords: ['lin_api_'] }),
  tok('postman-key', 'PMAK-[a-f0-9]{24}-[a-f0-9]{34}', { type: 'Postman API key', keywords: ['pmak-'] }),
  tok('sendgrid-key', 'SG\\.[A-Za-z0-9_\\-]{20,24}\\.[A-Za-z0-9_\\-]{39,50}', { type: 'SendGrid API key', keywords: ['sg.'] }),
  tok('shopify-token', 'shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}', { type: 'Shopify token', keywords: ['shpat_', 'shpca_', 'shppa_', 'shpss_'] }),
  tok('tailscale-key', 'tskey-[a-z]+-[A-Za-z0-9_]+-[A-Za-z0-9_]+', { type: 'Tailscale key', keywords: ['tskey-'], rejectIdentifiers: true }),
  tok('onepassword-token', 'ops_eyJ[A-Za-z0-9+/=]{100,}', { type: '1Password service account token', keywords: ['ops_eyj'] }),
  tok('databricks-token', 'dapi[a-f0-9]{32}(?:-\\d)?', { type: 'Databricks token', keywords: ['dapi'] }),
  tok('supabase-key', 'sbp_[a-z0-9]{40}|sb_secret_[A-Za-z0-9_\\-]{20,}', { type: 'Supabase key', keywords: ['sbp_', 'sb_secret_'], rejectIdentifiers: true }),
  tok('vercel-token', 'vc[piark]_[A-Za-z0-9_\\-]{20,}', { type: 'Vercel token', keywords: ['vcp_', 'vci_', 'vca_', 'vcr_', 'vck_'], rejectIdentifiers: true }),
  tok('heroku-key', 'HRKU-AA[A-Za-z0-9_\\-]{58}', { type: 'Heroku API key', keywords: ['hrku-aa'] }),
  tok('age-secret-key', 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}', { type: 'age secret key', keywords: ['age-secret-key-1'] }),
  tok('doppler-token', 'dp\\.(?:pt|st|sa|ct|scim|audit)\\.(?:[a-z0-9_\\-]{2,35}\\.)?[A-Za-z0-9]{40,44}', {
    type: 'Doppler token', keywords: ['dp.pt.', 'dp.st.', 'dp.sa.', 'dp.ct.', 'dp.scim.', 'dp.audit.'],
  }),
  tok('brevo-key', 'xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}', { type: 'Brevo API key', keywords: ['xkeysib-'] }),
  // The 0x4AAAAAAA head of a real Turnstile secret key is not stated in the Cloudflare docs
  // (checked 2026-12-18), it is kept from observed keys. The documented test keys have another
  // shape (https://developers.cloudflare.com/turnstile/troubleshooting/testing/: a digit 1 to 3,
  // x, 31 zeros, AA) and isPublicByDesign of exclusions.ts keeps them. A bare 0x4 matched hex
  // addresses and GUIDs.
  tok('turnstile-secret-shape', '0x4AAAAAAA[A-Za-z0-9_\\-]{20,35}', { type: 'Cloudflare Turnstile secret key', keywords: ['0x4aaaaaaa'] }),
]

// Whether the hyphen at the end of v is a part of the token that the rule id found: with it the token has
// its whole length, or without it v is no token of the rule any more (a Google API key has 35 characters
// behind its prefix, a GitLab token 20 or more). Any other hyphen there is a sign of the text (edges.ts).
export function ownsHyphen(id: string, v: string): boolean {
  if (WHOLE_LENGTHS[id]?.includes(v.length)) return true
  const rule = PREFIX_RULES.find((r) => r.id === id)
  if (rule === undefined) return false
  let e = v.length
  while (v[e - 1] === '-') e--
  rule.re.lastIndex = 0
  const isToken = rule.re.test(v.slice(0, e))
  rule.re.lastIndex = 0
  return !isToken
}
