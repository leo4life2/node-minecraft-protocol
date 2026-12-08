'use strict'

const crypto = require('node:crypto')
const debug = require('debug')('minecraft-protocol')
const fetch = require('node-fetch')
const { trafficKeys, beginExchange, offerEncryption, confirmEncryption, endExchange } = require('./loginEncryption')

function publicBytes (key) {
  return key.export({ type: 'spki', format: 'der' })
}

function sharedSecret (privateKey, encoded) {
  const publicKey = crypto.createPublicKey({ key: encoded, type: 'spki', format: 'der' })
  if (publicKey.asymmetricKeyType !== 'x25519' || !publicBytes(publicKey).equals(encoded)) {
    throw new Error('Invalid X25519 public key')
  }
  return crypto.diffieHellman({ privateKey, publicKey })
}

function base32Hex (bytes) {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV'
  let result = ''
  let bits = 0
  let word = 0
  for (const byte of bytes) {
    word = (word << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      result += alphabet[(word >>> bits) & 31]
    }
  }
  if (bits) result += alphabet[(word << (5 - bits)) & 31]
  return result
}

const saltSuffix = Buffer.from('2c57d311d9daf28773382f892c0a48fc5e4ac355533c9a90', 'hex')
const separator = Buffer.from('+')

function transcript (facts) {
  const nonce = Buffer.alloc(8)
  nonce.writeBigInt64BE(BigInt(facts.salt))
  const protocol = Buffer.alloc(4)
  protocol.writeInt32BE(facts.protocol)
  const peers = `a=${facts.serverId};b=${facts.username}`
  const connection = `${peers};protocol=${facts.protocol}`
  return {
    ikm: facts.secret,
    salt: Buffer.concat([nonce, saltSuffix]),
    serverLabel: Buffer.from(`a_to_b;${connection}`),
    clientLabel: Buffer.from(`b_to_a;${connection}`),
    authenticationLabel: Buffer.from(`authenticate;${peers}`),
    integrityLabel: Buffer.from(`verify;${peers}`),
    integrityMessage: Buffer.concat([
      protocol, separator, nonce, separator, Buffer.from([facts.shouldAuthenticate ? 1 : 2]), separator,
      Buffer.from(facts.serverId), separator, facts.serverKey, separator,
      Buffer.from(facts.username), separator, facts.clientKey
    ]),
    authenticationMessage: Buffer.concat([facts.serverKey, separator, facts.clientKey])
  }
}

function hmac (key, data) {
  return crypto.createHmac('sha256', key).update(data).digest()
}

// HKDF-SHA256 as RFC 5869 defines it (2.2 extract, 2.3 expand), on createHmac alone: the runtime is
// asked for HMAC-SHA256 and not for hkdfSync.
function hkdfExtract (salt, ikm) {
  return hmac(salt.length ? salt : Buffer.alloc(32), ikm)
}

function hkdfExpand (key, info, size) {
  if (!Number.isInteger(size) || size < 0 || size > 255 * 32) throw new RangeError('Invalid HKDF length')
  const blocks = []
  for (let block = Buffer.alloc(0); blocks.length * 32 < size;) {
    block = hmac(key, Buffer.concat([block, info, Buffer.from([blocks.length + 1])]))
    blocks.push(block)
  }
  return Buffer.concat(blocks).subarray(0, size)
}

function derive (isServer, facts) {
  const input = transcript(facts)
  const key = hkdfExtract(input.salt, input.ikm)
  const expand = (info, size) => hkdfExpand(key, info, size)
  const digest = hmac(expand(input.integrityLabel, 32), input.integrityMessage)
  const session = hmac(expand(input.authenticationLabel, 32), input.authenticationMessage)
  const keys = trafficKeys(isServer, expand(input.serverLabel, 16), expand(input.clientLabel, 16), digest)
  return { keys, digest, sessionId: base32Hex(session.subarray(0, 25)) }
}

// A failure of the session service leaves this file as one of these fixed texts, one word per kind.
// The request's own error is dropped: it can name the host and hold the request body.
class SessionFailure extends Error {}
const joinFailure = {
  refused: 'Session join refused',
  unreachable: 'Session join unreachable',
  timeout: 'Session join timeout'
}
const verificationFailure = {
  refused: 'Session verification refused',
  unreachable: 'Session verification unreachable',
  timeout: 'Session verification timeout'
}

async function answered (requestUrl, url, details, failure) {
  try {
    return await requestUrl(url, details)
  } catch (err) {
    throw new SessionFailure(err?.type === 'request-timeout' ? failure.timeout : failure.unreachable)
  }
}

function service (options, requestUrl = fetch, signal) {
  const base = options.sessionServer || 'https://sessionserver.mojang.com'
  const request = { signal, agent: options.agent, redirect: 'error', timeout: 15000, size: 65536 }
  return {
    async join (profile, sessionId) {
      const body = { accessToken: options.accessToken, selectedProfile: profile.id.replace(/-/g, ''), serverId: sessionId }
      const response = await answered(requestUrl, new URL('/session/minecraft/join', base), {
        ...request, method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
      }, joinFailure)
      if (!response.ok) throw new SessionFailure(joinFailure.refused)
    },
    async hasJoined (username, sessionId) {
      const url = new URL('/session/minecraft/hasJoined', base)
      url.search = new URLSearchParams({ username, serverId: sessionId }).toString()
      const response = await answered(requestUrl, url, request, verificationFailure)
      if (response.status !== 200) throw new SessionFailure(verificationFailure.refused)
      return response.json()
    }
  }
}

async function answerOffer (client, options, offer) {
  let login
  try {
    login = beginExchange(client)
    const pair = crypto.generateKeyPairSync('x25519')
    const clientKey = publicBytes(pair.publicKey)
    const material = derive(false, {
      ...offer,
      protocol: options.protocolVersion,
      username: client.username,
      serverKey: offer.publicKey,
      clientKey,
      secret: sharedSecret(pair.privateKey, offer.publicKey)
    })
    if (offer.shouldAuthenticate && options.haveCredentials) {
      const profile = client.session?.selectedProfile
      if (!profile) return login.fail('Session profile required')
      if (!login.active()) return login.finish()
      await exchange.service(options, undefined, login.signal).join(profile, material.sessionId)
    } else if (offer.shouldAuthenticate) {
      // Without credentials there is nothing to join with: no call to the session service. The offer is answered
      // as the older road (src/client/encrypt.js) sends its key response without a join, and the server decides.
      debug('This server asks for the account check and you are providing no credentials, the authentication will probably fail')
    }
    if (!login.active()) return login.finish()
    confirmEncryption(client, material.keys, login)
    client.write('key', { publicKey: clientKey, digest: material.digest })
  } catch (err) {
    endExchange(client, err instanceof SessionFailure ? err.message : 'Session key exchange failed', login)
  }
}

function startOffer (client, options, ready) {
  try {
    offerKey(client, options, ready)
  } catch {
    endExchange(client, 'Session verification failed')
  }
}

function offerKey (client, options, ready) {
  const login = beginExchange(client)
  const pair = crypto.generateKeyPairSync('x25519')
  const serverKey = publicBytes(pair.publicKey)
  const salt = crypto.randomBytes(8).readBigInt64BE()
  const serverId = 'server'
  const username = client.username
  async function verify ({ publicKey, digest }) {
    try {
      const material = derive(true, {
        salt,
        serverId,
        username,
        shouldAuthenticate: true,
        protocol: client.protocolVersion,
        serverKey,
        clientKey: publicKey,
        secret: sharedSecret(pair.privateKey, publicKey)
      })
      if (!crypto.timingSafeEqual(material.digest, digest)) return login.fail('Session integrity check failed')
      const profile = await exchange.service(options, undefined, login.signal).hasJoined(username, material.sessionId)
      if (!login.active()) return
      if (typeof profile?.id !== 'string' || !/^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i.test(profile.id)) {
        return login.fail('Invalid session profile')
      }
      const properties = profile.properties ?? []
      if (!Array.isArray(properties) || !properties.every(p => typeof p?.name === 'string' &&
        typeof p.value === 'string' && (p.signature == null || typeof p.signature === 'string'))) {
        return login.fail('Invalid session profile')
      }
      const verified = { id: profile.id.replace(/-/g, ''), name: username, properties }
      offerEncryption(client, material.keys, () => ready(verified), login)
    } catch (err) {
      login.fail(err instanceof SessionFailure ? err.message : 'Session verification failed')
    }
  }
  login.expect('key', verify)
  client.write('key', { salt, serverId, publicKey: serverKey, shouldAuthenticate: true })
}

const exchange = module.exports = { transcript, service, sharedSecret, hkdfExtract, hkdfExpand, derive, answerOffer, startOffer }
