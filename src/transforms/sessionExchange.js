'use strict'

const crypto = require('node:crypto')
const fetch = require('node-fetch')
const { trafficKeys, offerEncryption, confirmEncryption } = require('./loginEncryption')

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

// The pre-release transcript includes Mojang-specific bytes in addition to
// X25519 and HKDF. Leave authentication disabled until the exact inputs are
// available from SessionKeyExchange and SessionKeys in the pinned jar.
function derive (isServer, facts) {
  const input = exchange.transcript(facts)
  function expand (info, size) {
    return Buffer.from(crypto.hkdfSync('sha256', input.ikm, input.salt, info, size))
  }
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest()
  const digest = hmac(expand(input.integrityLabel, 32), input.integrityMessage)
  const session = hmac(expand(input.authenticationLabel, 32), input.authenticationMessage)
  const keys = trafficKeys(isServer, expand(input.serverLabel, 16), expand(input.clientLabel, 16), digest)
  return { keys, digest, sessionId: base32Hex(session.subarray(0, 25)) }
}

function service (options, requestUrl = fetch) {
  const base = options.sessionServer || 'https://sessionserver.mojang.com'
  const request = { agent: options.agent, redirect: 'error', timeout: 15000, size: 65536 }
  return {
    async join (profile, sessionId) {
      const body = { accessToken: options.accessToken, selectedProfile: profile.id.replace(/-/g, ''), serverId: sessionId }
      const response = await requestUrl(new URL('/session/minecraft/join', base), {
        ...request, method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
      })
      if (!response.ok) throw new Error('Session join failed')
    },
    async hasJoined (username, sessionId) {
      const url = new URL('/session/minecraft/hasJoined', base)
      url.search = new URLSearchParams({ username, serverId: sessionId }).toString()
      const response = await requestUrl(url, request)
      if (response.status !== 200) throw new Error('Session verification failed')
      return response.json()
    }
  }
}

async function answerOffer (client, options, offer) {
  if (!exchange.transcript) return client.end('Pre-release session key derivation is unavailable')
  client.awaitingEncryption = 'key'
  const pair = crypto.generateKeyPairSync('x25519')
  const clientKey = publicBytes(pair.publicKey)
  const material = derive(false, {
    salt: BigInt(offer.salt),
    serverId: offer.serverId,
    username: client.username,
    profileId: (client.session?.selectedProfile?.id || client.uuid).replace(/-/g, '').toLowerCase(),
    protocol: options.protocolVersion,
    serverKey: offer.publicKey,
    clientKey,
    secret: sharedSecret(pair.privateKey, offer.publicKey)
  })
  if (offer.shouldAuthenticate) {
    if (!client.session?.selectedProfile) throw new Error('Session profile required')
    await exchange.service(options).join(client.session.selectedProfile, material.sessionId)
  }
  if (client.ended) return
  confirmEncryption(client, material.keys)
  client.write('key', { publicKey: clientKey, digest: material.digest })
}

const offers = new WeakMap()
function startOffer (client, server, options, profileId, ready) {
  if (!exchange.transcript) return client.end('Pre-release session key derivation is unavailable')
  let pair = offers.get(server)
  if (!pair || pair.expires <= Date.now()) {
    pair = { ...crypto.generateKeyPairSync('x25519'), expires: Date.now() + 60000 }
    offers.set(server, pair)
  }
  const serverKey = publicBytes(pair.publicKey)
  const salt = crypto.randomBytes(8).readBigInt64BE()
  const serverId = crypto.randomBytes(8).toString('hex')
  async function verify ({ publicKey, digest }) {
    const material = derive(true, {
      salt,
      serverId,
      username: client.username,
      profileId: profileId.replace(/-/g, '').toLowerCase(),
      protocol: client.protocolVersion,
      serverKey,
      clientKey: publicKey,
      secret: sharedSecret(pair.privateKey, publicKey)
    })
    if (!crypto.timingSafeEqual(material.digest, digest)) throw new Error('Session integrity check failed')
    const profile = await exchange.service(options).hasJoined(client.username, material.sessionId)
    if (!/^[0-9a-f]{32}$/i.test(profile?.id) || typeof profile.name !== 'string' ||
      profile.name.toLowerCase() !== client.username.toLowerCase()) throw new Error('Invalid session profile')
    if (client.ended) return
    offerEncryption(client, material.keys, () => ready(profile))
  }
  client.once('key', packet => verify(packet).catch(() => client.end('Session verification failed')))
  client.write('key', { salt, serverId, publicKey: serverKey, shouldAuthenticate: true })
}

const exchange = module.exports = { transcript: null, service, sharedSecret, derive, answerOffer, startOffer }
