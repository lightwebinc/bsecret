/**
 * Private crypts on this TypeScript host: refused at start. Who is a member
 * is read from borg version 2 by a reader that checks the governor's chain
 * against its own headers and a spend source; this host has none, so it
 * fails closed and points to the Go module, which has one.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseConfig, secretModule } from './module.js'
import { parseHallURLs, parsePrivate } from './private.js'
import { config, crypt } from './testhost.js'
import { Party } from './testmint.js'
import { FakeHost } from './testutil.js'

test('BSECRET_PRIVATE and BSECRET_HALL_URL: every mistake refused', () => {
  const org = new Party('org').hex
  assert.deepEqual([...parsePrivate(`${crypt}=${org}`, [crypt]).get(crypt)!], [org])
  assert.equal(parsePrivate('', [crypt]).size, 0)
  assert.throws(() => parsePrivate(`other_crypt_abcdefghij=${org}`, [crypt]), /does not carry/)
  assert.throws(() => parsePrivate(`${crypt}=${org};${crypt}=${org}`, [crypt]), /twice/)
  assert.throws(() => parsePrivate(`${crypt}=`, [crypt]), /not an identity key/)
  assert.throws(() => parsePrivate(`${crypt}=${org.toUpperCase()}`, [crypt]), /not an identity key/)
  assert.throws(() => parsePrivate(`Bad=${org}`, [crypt]), /not a crypt identifier/)
  assert.deepEqual(parseHallURLs('http://127.0.0.1:8080/, https://hall.example'), ['http://127.0.0.1:8080', 'https://hall.example'])
  assert.throws(() => parseHallURLs('ftp://x'), /not an http or https base URL/)
})

test('a private crypt: this host refuses to start, and names the Go module', () => {
  const org = new Party('org').hex
  const env = {
    BSECRET_CRYPTS: crypt, BSECRET_STATE_DIR: '/tmp/x', BSECRET_HEADERS_URL: 'http://127.0.0.1:1', BSECRET_PRIVATE: `${crypt}=${org}`,
    BSECRET_LISTEN: '127.0.0.1:8443', BSECRET_PAYEE_KEY: '11'.repeat(32), BSECRET_HALL_URL: 'http://127.0.0.1:2,http://127.0.0.1:3',
  }
  assert.throws(() => parseConfig(env), /cannot serve a private crypt.*Go module/s)
  const { BSECRET_PRIVATE: _unused, ...open } = env
  assert.equal(parseConfig(open).private!.size, 0)
  assert.throws(() => secretModule(new FakeHost(), { ...config, private: new Map([[crypt, new Set([org])]]) }), /cannot serve a private crypt/)
})
