// Slot rules of the command line: the value of a flag that takes a secret, and the
// arguments of commands that take one by position (curl -u, cloudflared service install,
// sshpass, mysql -p, net use, a value piped into a secret command, ConvertTo-SecureString,
// setx, aws configure set, net user).

import { hasPasswordWord, SECRET_LAST_WORD, secretNameKind } from './names'
import {
  cls, endsCommandOrFlag, FLAG_START, inCurlCommand, isLowerWord, isQuoted, LEAD, lineBefore, MAX, plain, Q, QUOTES, QVAL, slot, VAL, valueSpan, type Accept,
} from './rules-slot-base'
import type { PatternRule } from './types'
import { isCountName, isIdName, isPathLike, isPublicKeyName, isStrong } from './values'

// ---------- value tests ----------

// Flag names whose last part says the value is a reference, a name or a setting.
const FLAG_TAIL = /(?:^|[-_.])(?:file|files|path|stdin|name|id|length|type|url|endpoint|prompt|env|var|from|command|cmd|helper|store|policy|ttl|expiry|expiration|rotation|version|mode)$/i
// A kebab-case name of lowercase letters (--secret my-api-key names a secret, it is not one).
const KEBAB = /^[a-z]+(?:-[a-z]+)+$/

// A bare lowercase word after a password flag is a value only when it ends the line or another
// flag follows: "use the --password option here" is prose.
function weakOk(v: string, m: RegExpMatchArray, text: string): boolean {
  return !isLowerWord(v) || isQuoted(m, text) || endsCommandOrFlag(text, valueSpan(m)[1])
}

function flagValue(v: string, m: RegExpMatchArray, text: string): boolean {
  if (!plain(v, 4) || isPathLike(v) || KEBAB.test(v)) return false
  const name = (m.groups?.flag ?? '').replace(/^-+/, '')
  if (FLAG_TAIL.test(name) || isIdName(name) || isCountName(name) || isPublicKeyName(name)) return false
  // A flag whose name holds a password word takes a weak value too. Other flags need a strong one.
  return hasPasswordWord(name) ? weakOk(v, m, text) : isStrong(v)
}

// A key, a bearer token or a connection string: 16 or more characters and strong.
const strongValue = (v: string): boolean => plain(v, 16) && isStrong(v) && !isPathLike(v) && !KEBAB.test(v)

// ---------- flags ----------

const CLI = { type: 'Command-line secret', reason: 'the value of a command-line flag that takes a secret' }
const flag = (keywords: string[], re: string, accept: Accept, flags?: string): PatternRule =>
  slot({ id: 'cli-flag', ...CLI, keywords, re, accept, ...(flags ? { flags } : {}) })

// A flag whose name holds a secret word as one of its parts: --password, --api-token,
// --client-secret, --cloudflare-api-token, -ApiToken. A flag that starts with --no- is never a lead.
const FLAG_PRE = '(?:api|access|auth|bearer|refresh|session|client|service|tunnel|admin|root|user|origin|proxy|http|ftp|docker|sas|oauth2?|private|secret|master|app|bot|db)?'
const FLAG_WORD = '(?:token|secret|password|passwd|passphrase|pass(?:in|out)?|pwd|psk|auth[-_]?key)'
const FLAG = String.raw`(?<flag>--?(?!no-)(?:[a-z0-9]{1,30}[-_.]){0,6}` + FLAG_PRE + FLAG_WORD + String.raw`(?:[-_.][a-z0-9]{1,30}){0,6})`
// A PowerShell parameter in CamelCase: any run of letters and digits, then a secret word that
// starts with a capital: -CloudflareApiToken, -NewPassword, -StorageAccountKey, -SecretValue.
const CAMEL_WORD = '(?:Token|Secret|Password|Passphrase|Pwd|Psk|ApiKey|AccessKey|AccountKey|SharedKey|SubscriptionKey|PrivateKey|SecretKey|' +
  'SigningKey|EncryptionKey|MasterKey|LicenseKey|PrimaryKey|PrincipalKey)(?:Value|Text|String)?'
// Flags that take a key or a bearer: the value must be 16 or more characters and strong.
const KEY_FLAG = String.raw`(?<flag>--(?:key|auth|bearer|oauth2-bearer|pat|connection-string|(?:[a-z0-9]{1,30}-){0,4}` +
  String.raw`(?:encryption|master|signing|license|storage|shared|origin-ca|private|api|access|secret|account)-?key))(?![A-Za-z0-9_\-])`

// Short flags that are a password only for their tool, on the same command.
const SHORT_TOOLS: Record<string, RegExp> = {
  '-p': /(?<![\w-])(?:docker[ \t]+login|az[ \t]+login|mongosh|psexec)(?![\w-])/i,
  '-a': /(?<![\w-])redis-cli(?![\w-])/i,
  '-P': /(?<![\w-])(?:sqlcmd|zip|ipmitool)(?![\w-])/i,
  '-pw': /(?<![\w-])(?:plink|pscp)(?![\w-])/i,
  '-w': /(?<![\w-])ldap(?:search|modify|add|delete)(?![\w-])/i,
  '-c': /(?<![\w-])snmp(?:walk|get|bulkwalk|bulkget)(?![\w-])/i,
}
// The command a flag belongs to: the text of its line before it, after the last | ; or &&.
function command(text: string, at: number): string {
  return lineBefore(text, at, 300).split(/&&|\|\||[;|]/).pop()!
}

export const FLAG_RULES: PatternRule[] = [
  flag(['token', 'secret', 'pass', 'pwd', 'psk', 'key'], FLAG_START + FLAG + String.raw`(?:[ \t]+|=)` + Q + '(?:pass:)?(?!-)(' + QVAL + ')', flagValue),
  flag(['token', 'secret', 'pass', 'pwd', 'psk', 'key'],
    FLAG_START + '(?<flag>-[A-Za-z0-9]{0,40}?' + CAMEL_WORD + String.raw`)(?![A-Za-z0-9_\-])(?:[ \t]+|:)` + Q + '(?!-)(' + QVAL + ')', flagValue, 'gd'),
  flag(['--'], FLAG_START + KEY_FLAG + String.raw`(?:[ \t]+|=)` + Q + '(?!-)(' + QVAL + ')', strongValue),
  // --value and --body on a line that holds the word secret: az keyvault secret set --value, gh secret set --body
  flag(['--value', '--body'], FLAG_START + String.raw`--(?:value|body)(?:[ \t]+|=)` + Q + '(?!-)(' + QVAL + ')',
    (v, m, text) => /(?<![A-Za-z])secrets?(?![A-Za-z])/i.test(lineBefore(text, m.index!, 300)) && strongValue(v)),
  flag(['docker', 'az', 'mongosh', 'psexec', 'redis-cli', 'sqlcmd', 'zip', 'ipmitool', 'plink', 'pscp', 'ldap', 'snmp'],
    FLAG_START + String.raw`(?<flag>-(?:pw|p|a|P|w|c))[ \t]+` + Q + '(?!-)(' + QVAL + ')',
    (v, m, text) => {
      const tool = SHORT_TOOLS[m.groups?.flag ?? '']
      if (!tool || !tool.test(command(text, m.index!))) return false
      if (m.groups?.flag === '-c' && /^(?:public|private)$/i.test(v)) return false
      return plain(v, 3) && !isPathLike(v) && weakOk(v, m, text)
    }, 'gd'),
  // 7z -pSECRET: glued to the flag.
  flag(['7z'], FLAG_START + String.raw`-p(?=[^\s-])` + Q + '(' + QVAL + ')',
    (v, m, text) => /(?<![\w-])7za?(?:\.exe)?(?![\w-])/i.test(command(text, m.index!)) && plain(v, 3) && weakOk(v, m, text), 'gd'),
]

// ---------- curl -u ----------

// The user flag of curl. The curl itself is checked behind it, in a bounded window (inCurlCommand).
const CURL_FLAG = FLAG_START + String.raw`(?:-[uU][ \t]*|(?:--user|--proxy-user)(?:[ \t]+|=))`
const CURL_USER = { id: 'cli-flag', ...CLI, reason: 'the password part of a curl user flag', keywords: ['curl'] }
const onCurl = (m: RegExpMatchArray, text: string): boolean => inCurlCommand(text, m.index!, 400)

// curl -u user:X, --user user:X: the part after the first colon. Only on a curl command: docker -u 1000:1000 is a user and a group.
export const CURL_RULES: PatternRule[] = [
  // quoted: "user:w1 w2" runs to the closing quote
  slot({
    ...CURL_USER, re: CURL_FLAG + String.raw`(?<q>["'])(?:(?!\k<q>)[^:\r\n]){0,80}:((?:(?!\k<q>)[^\r\n]){1,${MAX}})\k<q>`,
    accept: (v, m, text) => plain(v, 3) && onCurl(m, text), flags: 'gd',
  }),
  slot({ ...CURL_USER, re: CURL_FLAG + String.raw`(?:\\?["'])?` + cls(QUOTES + ':') + '{0,80}:(' + VAL + ')', accept: (v, m, text) => plain(v, 3) && onCurl(m, text), flags: 'gd' }),
  // -u KEY: with an empty password: the key is the finding.
  slot({
    ...CURL_USER, re: CURL_FLAG + Q + '(' + cls(QUOTES + ':') + String.raw`{16,200}):(?=["']?(?:\s|$))`,
    accept: (v, m, text) => plain(v, 16) && isStrong(v) && onCurl(m, text), flags: 'gd',
  }),
]

// ---------- positional ----------

const POS = { type: 'Command-line secret', reason: 'the argument of a command that takes a secret' }
const positional = (keywords: string[], re: string, accept: Accept, flags?: string): PatternRule =>
  slot({ id: 'cli-positional', ...POS, keywords, re, accept, ...(flags ? { flags } : {}) })

// A word in any letter case, for a regex that must stay case-sensitive elsewhere (mysql -p is a
// password, -P a port).
const ci = (w: string): string => w.replace(/[a-z]/g, (c) => `[${c}${c.toUpperCase()}]`)
const MYSQL = `(?:${ci('mysql')}(?:${ci('dump')}|${ci('admin')}|${ci('sh')})?|${ci('mariadb')}(?:-${ci('dump')})?)(?:\\.${ci('exe')})?`
// After the value piped into a command: a command of up to 80 characters that reads a secret.
const SECRET_CMD = String.raw`[ \t]*\|[ \t]*[^\r\n|]{0,80}?(?:secret[ \t]+put[ \t]+[A-Za-z_]|--password-stdin|--with-token)`
const ECHO = String.raw`(?:echo(?:[ \t]+-[neE]{1,3})?|Write-Output|printf(?:[ \t]+(?<fq>["'])%s(?:\\n)?\k<fq>)?)[ \t]+`
const quotedIn = (q: string): string => String.raw`(?<${q}>["'])((?:(?!\k<${q}>)[^\r\n]){1,${MAX}})\k<${q}>`

export const POSITIONAL_RULES: PatternRule[] = [
  positional(['cloudflared'],
    LEAD + String.raw`cloudflared(?:\.exe)?["']?[ \t]+(?:--?[a-z\-]{1,40}[ \t]+){0,6}service[ \t]+install(?:[ \t]+|[ \t]*[\\\x60]\r?\n[ \t]*)` + Q +
    String.raw`([A-Za-z0-9_\-+/=]{20,${MAX}})`, (v) => plain(v, 20)),
  // -p is a password only for these commands: ssh -p and mysql -P are ports.
  positional(['sshpass'], LEAD + String.raw`sshpass[ \t]+-p[ \t]*` + Q + '(' + QVAL + ')', (v) => plain(v, 3), 'gd'),
  positional(['mysql', 'mariadb'],
    LEAD + MYSQL + String.raw`(?=[ \t\\\x60])(?:[\\\x60]\r?\n|[^\r\n|;&]){0,200}?[ \t]-p` + Q + '(' + QVAL + ')', (v) => plain(v, 3), 'gd'),
  // net use [X:] \\host\share PASSWORD /user:U, and net use \\host\share /user:U PASSWORD
  positional(['net'],
    LEAD + String.raw`net[ \t]+use[ \t]+(?:[A-Za-z]:[ \t]+)?(?:"\\\\[^"\r\n]{1,200}"|\\\\\S{1,200})[ \t]+(?![/*])` + Q + '(' + QVAL + ')', (v) => plain(v, 3)),
  positional(['net'], LEAD + String.raw`net[ \t]+use[ \t][^\r\n]{0,200}?/user:\S{1,100}[ \t]+(?![/*])` + Q + '(' + QVAL + ')', (v) => plain(v, 3)),
  // net user U X /add
  positional(['net'], LEAD + String.raw`net[ \t]+user[ \t]+(?:"[^"\r\n]{1,64}"|[^\s/"]{1,64})[ \t]+(?![/*])` + Q + '(' + QVAL + ')',
    (v, m, text) => plain(v, 3) && (!isLowerWord(v) || /^["']?[ \t]+\/add/i.test(text.slice(valueSpan(m)[1], valueSpan(m)[1] + 12)))),
  // A value piped into a command that reads a secret: echo X | wrangler secret put N, "X" | gh auth login --with-token
  positional(['secret', 'password-stdin', 'with-token'],
    String.raw`(?:` + LEAD + ECHO + String.raw`|(?<![^\s=(;|&]))` + quotedIn('q') + SECRET_CMD, (v) => plain(v, 4)),
  positional(['secret', 'password-stdin', 'with-token'],
    LEAD + String.raw`(?:echo(?:[ \t]+-[neE]{1,3})?|Write-Output)[ \t]+(` + cls(QUOTES + '|') + `{1,${MAX}})` + SECRET_CMD, (v) => plain(v, 4)),
  // ConvertTo-SecureString with the string anywhere among its parameters, and a string piped into it.
  positional(['convertto-securestring'],
    LEAD + String.raw`ConvertTo-SecureString(?:[ \t]+-[A-Za-z]{1,20}){0,4}[ \t]+` + quotedIn('q').replace('{1,', '{3,'), (v) => plain(v, 3)),
  positional(['convertto-securestring'],
    String.raw`(?<![^\s=(;|&])` + quotedIn('q').replace('{1,', '{3,') + String.raw`[ \t]*\|[ \t]*ConvertTo-SecureString`, (v) => plain(v, 3)),
  // setx NAME X when NAME names a secret
  positional(['setx'], LEAD + String.raw`setx(?:\.exe)?[ \t]+(?<name>[A-Za-z_][A-Za-z0-9_]{0,60})[ \t]+` + Q + '(' + QVAL + ')',
    (v, m) => {
      const name = m.groups?.name ?? ''
      // A name of an environment variable that holds a secret: the one answer, or a name that
      // ends in a secret word (CACHE_KEY), as setx always took it.
      const secret = secretNameKind(name) !== null || (SECRET_LAST_WORD.test(name) && !isPublicKeyName(name))
      if (!secret || !plain(v, 4) || isPathLike(v)) return false
      return hasPasswordWord(name) || isStrong(v)
    }),
  positional(['aws_secret_access_key', 'aws_session_token'],
    LEAD + String.raw`aws[ \t]+configure[ \t]+set[ \t]+(?:[\w\-]{1,60}\.)?(?:aws_secret_access_key|aws_session_token)[ \t]+` + Q + '(' + QVAL + ')',
    (v) => plain(v, 8) && isStrong(v)),
]
