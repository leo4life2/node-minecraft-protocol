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

function offerEncryption (client, keys, ready) {
  client.once('options_applied', () => {
    client.setEncryptionDirections(keys)
    ready()
  })
  client.write('apply_options', { options: 1 })
}

function confirmEncryption (client, keys) {
  client.awaitingEncryption = 'options'
  client.once('apply_options', ({ options }) => {
    if (options !== 1) throw new Error('Unexpected encryption options')
    client.write('options_applied', {})
    client.setEncryptionDirections(keys)
    delete client.awaitingEncryption
  })
}

module.exports = { trafficKeys, offerEncryption, confirmEncryption }
