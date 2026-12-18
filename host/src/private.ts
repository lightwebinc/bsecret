/**
 * Private crypts (docs/host.md, "Private crypts"): the configuration's
 * parsing only. This host refuses to start with a private crypt.
 *
 * Who is a member is borg's, and in borg version 2 no host says it: a host
 * answers bytes, and membership is what a reader folds from them against
 * its own headers and spend source (borg docs/spec.md sections 9 and 10).
 * This TypeScript host has no borg version 2 reader, so it cannot place an
 * asker and fails closed: a private crypt is served by the Go host
 * (the Go module that overlay-engine mounts), which reads each governor through borg's reader.
 */
import { strictPublicKey } from '@lightwebinc/bcommon'
import { checkCrypt, isAnyone } from './secrec.js'
import { fromHex, isLowerHex } from './util.js'

/** How long a membership answer is kept, seconds, by default and at least. */
export const DefaultMemberTTL = 60
export const MinMemberTTL = 1

function keyHex(s: string): boolean {
  return isLowerHex(s, 66) && strictPublicKey(fromHex(s)) !== undefined && !isAnyone(fromHex(s))
}

/**
 * Parses BSECRET_PRIVATE: `<crypt>=<org>[,<org>...]` entries separated by
 * `;`, each crypt one this host carries, each organization an identity key.
 */
export function parsePrivate(raw: string | undefined, carried: readonly string[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  if (raw === undefined || raw.trim() === '') return out
  for (const entry of raw.split(';')) {
    if (entry.trim() === '') continue
    const at = entry.indexOf('=')
    const c = entry.slice(0, at < 0 ? entry.length : at).trim()
    try {
      checkCrypt(c)
    } catch {
      throw new Error(`BSECRET_PRIVATE: "${c}" is not a crypt identifier <name>_<suffix>`)
    }
    if (!carried.includes(c)) throw new Error(`BSECRET_PRIVATE names ${c}, which BSECRET_CRYPTS does not carry`)
    if (out.has(c)) throw new Error(`BSECRET_PRIVATE names ${c} twice`)
    const orgs = new Set<string>()
    for (const o of (at < 0 ? '' : entry.slice(at + 1)).split(',')) {
      const k = o.trim()
      if (!keyHex(k)) throw new Error(`BSECRET_PRIVATE: ${c}: "${k}" is not an identity key, 66 lowercase hex digits`)
      orgs.add(k)
    }
    out.set(c, orgs)
  }
  return out
}

/** Parses BSECRET_HALL_URL: a comma list of http or https base URLs. */
export function parseHallURLs(raw: string | undefined): string[] {
  const out: string[] = []
  for (const u of (raw ?? '').split(',')) {
    const s = u.trim().replace(/\/+$/, '')
    if (s === '') continue
    let ok = false
    try {
      const p = new URL(s)
      ok = (p.protocol === 'http:' || p.protocol === 'https:') && p.search === '' && p.hash === ''
    } catch {
      ok = false
    }
    if (!ok) throw new Error(`BSECRET_HALL_URL: "${s}" is not an http or https base URL`)
    out.push(s)
  }
  return out
}
