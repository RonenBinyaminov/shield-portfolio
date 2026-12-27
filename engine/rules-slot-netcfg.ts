// Slot rules of network device configuration (netconan's capturing patterns and the lines
// around them), a .netrc entry and a WARP MDM file.
//
// The plain-word test: a value made only of lowercase letters, with no type token before it,
// is a value only when its lead starts the line (after blanks or a device prompt that ends in
// # or >) and the value ends the line. "enable password cisco" alone on a line is a value,
// "enable secret scanning in the repository settings" is prose. The psk, key-string and
// FortiGate leads keep the stricter test of the first round: never a lowercase word.

import { endsLine, isLowerWord, isQuoted, LEAD, plain, Q, QVAL, slot, startsLine, valueSpan, type Accept } from './rules-slot-base'
import type { PatternRule } from './types'

// A device config type before the value: a digit (enable secret 5), sha512, ciphertext ...
const TYPE = String.raw`(?:(?<type>\d{1,2}|8a|sha512|ciphertext|plaintext|encrypted|clear)[ \t]+)?`

// The plain-word test of the header comment. strict: a lowercase word (hyphens too) is never a value.
function wordOk(v: string, m: RegExpMatchArray, text: string, strict: boolean, endsAt = endsLine): boolean {
  if (strict) return !/^[a-z\-]+$/.test(v)
  if (!isLowerWord(v) || m.groups?.type || isQuoted(m, text)) return true
  return startsLine(text, m.index!) && endsAt(text, valueSpan(m)[1])
}

const NET = 'Network device secret'
const netcfg = (id: string, reason: string, keywords: string[], lead: string, min: number, strict = false, flags?: string): PatternRule =>
  slot({
    id: 'netcfg-' + id, type: NET, reason, keywords, re: lead + Q + '(' + QVAL + ')', ...(flags ? { flags } : {}),
    accept: (v, m, text) => plain(v, min) && wordOk(v, m, text, strict),
  })

// An SNMP community ends the line, or is followed by the device's RO or RW and an optional ACL.
function communityEnds(text: string, at: number): boolean {
  return endsLine(text, at) || /^[ \t]+(?:RO|RW)(?:[ \t]+\S{1,64})?[ \t]*(?:$|[\r\n])/i.test(text.slice(at, at + 80))
}
const community: Accept = (v, m, text) =>
  plain(v, 3) && !/^(?:public|private)$/i.test(v) && wordOk(v, m, text, false, communityEnds)

// The start of a line inside a block: the line break, or an escaped \n inside a string.
const LINE = String.raw`(?<=^|[\r\n]|\\[nr])`

export const NETCFG_RULES: PatternRule[] = [
  // The username may not be a conjunction: "username and password fields" is prose.
  netcfg('username', 'the password of a username line in device configuration', ['username'],
    LEAD + String.raw`username[ \t]+(?!(?:and|or)[ \t])\S{1,64}[ \t]+(?:privilege[ \t]+\d{1,2}[ \t]+)?(?:role[ \t]+\S{1,64}[ \t]+)?(?:password|secret)[ \t]+` + TYPE, 3),
  // A password or secret line inside a line vty or line con block, with its type digit.
  netcfg('username', 'a password line in device configuration', ['password', 'secret'],
    LINE + String.raw`[ \t]+(?:password|secret)[ \t]+(?<type>\d{1,2})[ \t]+`, 3, false, 'gimd'),
  netcfg('username', 'a password line in device configuration', ['ftp', 'ppp'],
    LEAD + String.raw`(?:ip[ \t]+ftp|ppp[ \t]+(?:chap|pap)(?:[ \t]+sent-username[ \t]+\S{1,64})?)[ \t]+password[ \t]+` + TYPE, 3),
  netcfg('enable', 'the enable secret of a network device', ['enable'],
    LEAD + String.raw`enable[ \t]+(?:secret|password)[ \t]+(?:level[ \t]+\d{1,2}[ \t]+)?` + TYPE, 3),
  netcfg('bgp-neighbor', 'the password of a BGP neighbor', ['neighbor'], LEAD + String.raw`neighbor[ \t]+\S{1,64}[ \t]+password[ \t]+` + TYPE, 3),
  netcfg('psk', 'an IPsec pre-shared key', ['shared', 'ipsec-secret'],
    LEAD + String.raw`(?:pre-?shared-?(?:key|secret)|shared-secret|ipsec-secret)(?:[ \t]+(?:address(?:[ \t]+ipv6)?|hostname)[ \t]+\S{1,64}(?:[ \t]+[\d.]{1,15})?[ \t]+key)?` +
    String.raw`(?:[ \t]+(?:local|remote))?(?:[ \t]+(?<type>\d{1,2}|hex|hexadecimal|ascii-text|ENC))?(?:[ \t]*[:=][ \t]*|[ \t]+)`, 4, true),
  slot({
    id: 'netcfg-snmp-community', type: NET, reason: 'an SNMP community string', keywords: ['community'],
    re: LEAD + String.raw`(?:snmp(?:-server)?[ \t]+community(?:[ \t]+\d)?|r[ow]community6?)[ \t]+` + Q + '(' + QVAL + ')',
    // public and private are the universal defaults, not secrets.
    accept: community,
  }),
  // Junos says secret where IOS says key.
  netcfg('aaa-key', 'the key of a TACACS or RADIUS server', ['tacacs', 'tacplus', 'radius'],
    LEAD + String.raw`(?:tacacs|tacplus|radius)(?:-server)?[ \t][^\r\n]{0,120}?(?<![A-Za-z0-9_\-])(?:key|secret)[ \t]+` + TYPE, 3),
  // A key line inside a radius server or tacacs server block, with its type digit.
  netcfg('aaa-key', 'the key of a TACACS or RADIUS server', ['key'], LINE + String.raw`[ \t]+key[ \t]+(?<type>\d{1,2})[ \t]+`, 3, false, 'gimd'),
  netcfg('isakmp-key', 'an ISAKMP key', ['isakmp'], LEAD + String.raw`(?:crypto[ \t]+)?isakmp[ \t]+key[ \t]+` + TYPE, 3),
  // ntp authentication-key N md5 X: the value is X, not md5.
  netcfg('key-string', 'a key string in device configuration', ['key-string', 'authentication-key', 'message-digest-key', 'wpa-', 'encrypted-password', 'simple-password'],
    LEAD + String.raw`(?:key-string|authentication-key[ \t]+\d{1,10}[ \t]+md5|authentication-key|message-digest-key[ \t]+\d{1,3}[ \t]+md5|wpa-psk[ \t]+(?:ascii|hex)|wpa-passphrase|encrypted-password|simple-password)[ \t]+` + TYPE, 3, true),
  netcfg('forti-set', 'a secret set in FortiGate configuration', ['password', 'passwd', 'psksecret', 'secret', 'private-key', 'passphrase', 'auth-pwd', 'priv-pwd'],
    LEAD + String.raw`set[ \t]+(?:password|passwd|psksecret|secret|private-key|passphrase|sae-password|auth-pwd|priv-pwd)[ \t]+(?:(?<type>ENC)[ \t]+)?`, 3, true),
  // set NAME ENC X: any name, the ENC marks an encrypted secret.
  netcfg('forti-set', 'a secret set in FortiGate configuration', ['enc'], LEAD + String.raw`set[ \t]+[A-Za-z0-9_\-]{1,40}[ \t]+(?<type>ENC)[ \t]+`, 3, false, 'gd'),
  slot({
    id: 'config-netrc', type: '.netrc password', reason: 'the password of a .netrc machine entry', keywords: ['machine', 'default'],
    re: LEAD + String.raw`(?:machine[ \t\r\n]+(?<host>\S{1,253})|default)[ \t\r\n]+(?:login[ \t\r\n]+\S{1,253}[ \t\r\n]+)?password[ \t\r\n]+` + Q + '(' + QVAL + ')',
    // A lowercase word also needs a host with a dot: "machine learning login page password reset" is prose.
    accept: (v, m, text) => plain(v, 2) && (!isLowerWord(v) || (m.groups?.host ?? '.').includes('.')) && wordOk(v, m, text, false),
  }),
  slot({
    id: 'config-warp-mdm', type: 'WARP client secret', reason: 'the auth_client_secret of a WARP MDM file', keywords: ['auth_client_secret'],
    re: String.raw`<key>auth_client_secret</key>[ \t\r\n]*<string>([^<\s]{1,512})</string>`, accept: (v) => plain(v, 8),
  }),
]
