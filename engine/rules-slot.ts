// Slot rules: a secret found by the PLACE it sits in, not by its shape. The value of an
// Authorization header or of a secret-named header, a session cookie, the password of a
// URL, a secret-named URL parameter, a command-line flag or argument that takes a secret,
// a line of network device configuration, a .netrc line, a WARP MDM file. This is how a
// credential with no recognisable shape is caught (an old Global API key in X-Auth-Key).
// Ported from SLOT, QUERY, COOKIE_LINE and COOKIE_PAIR in spike/measure/rules.js, the
// netconan patterns and the CLI and Cloudflare slots of the slot-grammar collector notes.
// The generic runner already applies isPlaceholder, isPublicByDesign and the public
// context test to every pattern match. The accept functions add the slot tests.
//
// The rules live in three modules next to this one, the shared value classes and tests in
// rules-slot-base.ts:
// - rules-slot-http.ts: headers, Bearer, URL userinfo, cookies and URL parameters
// - rules-slot-cli.ts: command-line flags and positional arguments
// - rules-slot-netcfg.ts: network device configuration, .netrc, WARP MDM

import { CURL_RULES, FLAG_RULES, POSITIONAL_RULES } from './rules-slot-cli'
import { cookieAndQueryFindings, HTTP_RULES, URL_RULES } from './rules-slot-http'
import { NETCFG_RULES } from './rules-slot-netcfg'
import type { PatternRule } from './types'

export const SLOT_RULES: PatternRule[] = [...HTTP_RULES, ...URL_RULES, ...FLAG_RULES, ...CURL_RULES, ...POSITIONAL_RULES, ...NETCFG_RULES]

export { cookieAndQueryFindings }
