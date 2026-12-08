'use strict'

// Arrays.hashCode(byte[]) followed by java.util.Random.nextBytes, in the order
// used by StreamCryptoUtils. Java treats each digest byte as a signed byte.
function trafficKeys (isServer, serverWriteKey, clientWriteKey, digest) {
  if (digest.length !== 32 || serverWriteKey.length !== 16 || clientWriteKey.length !== 16) {
    throw new RangeError('Invalid session traffic material')
  }
  let hash = 1
  for (const byte of digest) hash = (Math.imul(hash, 31) + ((byte << 24) >> 24)) | 0
  const multiplier = 0x5deece66dn
  let state = BigInt.asUintN(48, BigInt(hash) ^ multiplier)
  const ivs = Buffer.alloc(32)
  for (let offset = 0; offset < ivs.length; offset += 4) {
    state = BigInt.asUintN(48, state * multiplier + 11n)
    ivs.writeUInt32LE(Number(state >> 16n), offset)
  }
  const server = { key: serverWriteKey, iv: ivs.subarray(0, 16) }
  const client = { key: clientWriteKey, iv: ivs.subarray(16) }
  return isServer ? { inbound: client, outbound: server } : { inbound: server, outbound: client }
}

// The one way a fault of the exchange leaves: client.end with a fixed text. Nothing is thrown at the
// caller; when client.end itself fails, the socket is destroyed and closes the connection.
function endConnection (client, reason) {
  try {
    client.end(reason)
  } catch {
    client.socket?.destroy()
  }
}

function endExchange (client, reason, login = client.awaitingEncryption) {
  if (login) login.fail(reason)
  else endConnection(client, reason)
}

// One login owns its pending packet, request and deadline, including while HTTP is settling.
function beginExchange (client) {
  client.awaitingEncryption?.finish()
  const socket = client.socket
  const controller = new AbortController()
  let listener
  const owner = { active, expect, finish, fail, signal: controller.signal }
  client.awaitingEncryption = owner
  const deadline = setTimeout(() => fail('Session exchange timeout'), 30000)
  client.once('end', finish)
  client.once('state', finish)
  function open () {
    return client.socket === socket && !client.ended && !socket.destroyed && !client.serializer.writableEnded
  }
  function active () {
    return client.awaitingEncryption === owner && client.state === 'login' && open()
  }
  function expect (packet, handle) {
    owner.packet = packet
    listener = data => {
      owner.packet = undefined
      listener = undefined
      if (!active()) return
      try {
        handle(data)
      } catch {
        // Never rethrown into the packet emitter: a connection that is still open is ended here.
        fail('Session key exchange failed', open())
      }
    }
    client.once(packet, listener)
  }
  function finish () {
    clearTimeout(deadline)
    client.removeListener('end', finish)
    client.removeListener('state', finish)
    if (listener) client.removeListener(owner.packet, listener)
    if (client.awaitingEncryption === owner) delete client.awaitingEncryption
    controller.abort()
  }
  function fail (reason, connected = active()) {
    try {
      finish()
    } catch {}
    if (connected) endConnection(client, reason)
  }
  return owner
}

function offerEncryption (client, keys, ready, login = beginExchange(client)) {
  login.expect('options_applied', () => {
    client.setEncryptionDirections(keys)
    login.finish()
    ready()
  })
  client.write('apply_options', { options: 1 })
}

function confirmEncryption (client, keys, login = beginExchange(client)) {
  login.expect('apply_options', ({ options }) => {
    if (options !== 1) return login.fail('Unexpected encryption options')
    client.write('options_applied', {})
    if (!login.active()) return
    client.setEncryptionDirections(keys)
    login.finish()
  })
}

module.exports = { trafficKeys, beginExchange, offerEncryption, confirmEncryption, endExchange }
