'use strict'
/* eslint-env mocha */

const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const zlib = require('node:zlib')
const { duplexPair } = require('node:stream')
const { once } = require('node:events')
const mc = require('../')
const { trafficKeys, offerEncryption, confirmEncryption } = require('../src/transforms/loginEncryption')
const { createCipher, createDecipher } = require('../src/transforms/encryption')
const release = process.env.MC264_RELEASE === '1'
const version = release ? '26.4' : '26.4-pre-2'
const stringParser = release ? 'minecraft:word' : 'brigadier:string'
const stringProperties = release ? '' : '00'
const protocolNumber = release ? 778 : 1073742174
const commands = {
  arguments: { [stringParser]: 9 },
  suggestions: { 'minecraft:literal': 7 }
}
const worldState = {
  dimension: 0,
  name: 'minecraft:overworld',
  gamemode: 'survival',
  previousGamemode: 0,
  isFlat: true,
  portalCooldown: 0,
  seaLevel: 63
}
const login = {
  entityId: 1,
  isHardcore: false,
  worldNames: ['minecraft:overworld'],
  maxPlayers: 5,
  viewDistance: 4,
  simulationDistance: 4,
  reducedDebugInfo: false,
  enableRespawnScreen: true,
  doLimitedCrafting: false,
  worldState,
  onlineMode: false,
  enforcesSecureChat: false
}

class MemoryServer extends mc.Server {
  listen () {} // The real protocol endpoints communicate over a duplex pair.
}

function codec (state, isServer, commandRegistries = commands, compiled = true) {
  return {
    writer: mc.createSerializer({ state, isServer, version, commandRegistries, compiled }),
    reader: mc.createDeserializer({ state, isServer: !isServer, version, commandRegistries, compiled })
  }
}

function vector (state, isServer, hex, name, check) {
  const bytes = Buffer.from(hex.replace(/ /g, ''), 'hex')
  for (const compiled of [true, false]) {
    const { writer, reader } = codec(state, isServer, commands, compiled)
    const packet = reader.parsePacketBuffer(bytes)
    assert.equal(packet.metadata.size, bytes.length)
    assert.equal(packet.data.name, name)
    check?.(packet.data.params)
    assert.deepEqual(writer.createPacketBuffer(packet.data), bytes)
  }
}

function packetBytes (state, isServer, name, params, ver = version) {
  return mc.createSerializer({ state, isServer, version: ver }).createPacketBuffer({ name, params })
}

function frames (chunks) {
  const all = Buffer.concat(chunks)
  const frames = []
  for (let i = 0; i < all.length;) {
    let length = 0
    for (let shift = 0; ; shift += 7) {
      assert.ok(i < all.length && shift < 35)
      const byte = all[i++]
      length += (byte & 127) * 2 ** shift
      if (byte < 128) break
    }
    assert.ok(length > 0 && i + length <= all.length)
    frames.push(all.subarray(i, i + length))
    i += length
  }
  return frames
}

describe(version + ' pre-play bytes', function () {
  it('resolves the selected protocol number and keeps login options off older releases', () => {
    const data = require('minecraft-data')
    assert.equal(data(protocolNumber).version.minecraftVersion, version)
    assert.equal(data(version).version.dataVersion, release ? 5136 : 5132)
    assert.ok(data(version).supportFeature('acknowledgedLoginOptions'))
    for (const old of ['26.3', '26.2', '26.1', '1.21.11']) assert.equal(data(old).supportFeature('acknowledgedLoginOptions'), false)
    for (const state of Object.values(mc.states)) for (const isServer of [false, true]) codec(state, isServer)
  })

  it('encodes the salt, bounded public keys, unprefixed digest and option packets', () => {
    vector('login', true, '01 fffffffffffffffe 01 2d 02 0102 01', 'key', x => {
      assert.equal(BigInt(x.salt), -2n)
      assert.equal(x.serverId, '-')
      assert.equal(x.shouldAuthenticate, true)
    })
    vector('login', false, '01 02 aabb ' + 'ff'.repeat(32), 'key', x => assert.equal(x.digest.length, 32))
    vector('login', true, '03 8002', 'setup_compression', x => assert.equal(x.threshold, 256))
    vector('login', true, '06 01', 'apply_options')
    vector('login', false, '05', 'options_applied')
    vector('login', false, '03', 'login_acknowledged')
    const { writer, reader } = codec('login', false)
    assert.throws(() => reader.parsePacketBuffer(Buffer.from([1, 129, 3])))
    assert.throws(() => reader.parsePacketBuffer(Buffer.concat([Buffer.from([1, 0]), Buffer.alloc(31)])))
    assert.throws(() => writer.createPacketBuffer({ name: 'key', params: { publicKey: Buffer.alloc(385), digest: Buffer.alloc(32) } }))
    assert.throws(() => writer.createPacketBuffer({ name: 'key', params: { publicKey: Buffer.alloc(1), digest: Buffer.alloc(31) } }))
  })

  it('enforces the address and mod-list bounds and preserves unrelated payloads', () => {
    const addr = s => packetBytes('handshaking', false, 'set_protocol', { protocolVersion: protocolNumber, serverHost: s, serverPort: 25700, nextState: 2 })
    assert.ok(addr('a'.repeat(1024)).length > 1024)
    assert.throws(() => addr('a'.repeat(1025)))
    const channel = Buffer.from('minecraft:mod_list').toString('hex')
    vector('configuration', false, '02 12 ' + channel + ' 00', 'custom_payload', x => assert.deepEqual(x.data, []))
    vector('configuration', false, '02 12 ' + channel + ' 01 01 6d 01 01 70 01 76', 'custom_payload', x => {
      assert.deepEqual(x.data, [{ id: 'm', properties: [{ id: 'p', value: 'v' }] }])
    })
    vector('configuration', false, '02 01 78 1234', 'custom_payload', x => assert.deepEqual(x.data, Buffer.from([18, 52])))
    const { reader, writer } = codec('configuration', false)
    const prefix = '0212' + channel
    for (const end of ['8140', '01016d21']) assert.throws(() => reader.parsePacketBuffer(Buffer.from(prefix + end, 'hex')))
    assert.throws(() => writer.createPacketBuffer({
      name: 'custom_payload', params: { channel: 'minecraft:mod_list', data: [{ id: 'm', properties: [{ id: 'p', value: 'a'.repeat(129) }] }] }
    }))
  })

  it('reads numeric argument and suggestion registries independently for each connection', () => {
    const raw = `15 02 00 01 01 12 00 01 78 09 ${stringProperties} 07 02 01 61 01 62 00`
    vector('configuration', true, raw, 'declare_commands', ({ nodes, rootIndex }) => {
      assert.equal(rootIndex, 0)
      assert.equal(nodes[1].extraNodeData.parser, stringParser)
      assert.deepEqual(nodes[1].extraNodeData.suggestionType, { type: 'minecraft:literal', literals: ['a', 'b'] })
    })
    const { reader } = codec('configuration', true, { arguments: {}, suggestions: {} })
    assert.throws(() => reader.parsePacketBuffer(Buffer.from(raw.replace(/ /g, ''), 'hex')), /argument type/)
    vector('configuration', true, '0c 01 68 e4c801 01 03 5f6964 01 78', 'transfer',
      x => assert.deepEqual(x, { host: 'h', port: 25700, properties: [{ key: '_id', value: 'x' }] }))
  })

  it('removes exactly the seed and debug flag in play login and respawn', () => {
    for (const [name, params] of [['login', login], ['respawn', { worldState, copyMetadata: 1 }]]) {
      const prior = packetBytes('play', true, name, { ...params, worldState: { ...worldState, hashedSeed: 0n, isDebug: false } }, '26.3')
      const current = packetBytes('play', true, name, params)
      assert.equal(prior.length - current.length, 9)
      assert.equal(current[0], prior[0] + 1)
      vector('play', true, current.toString('hex'), name, x => {
        assert.equal(x.worldState.isFlat, true)
        assert.equal(x.worldState.seaLevel, 63)
        assert.ok(!('isDebug' in x.worldState) && !('hashedSeed' in x.worldState))
      })
    }
  })
})

describe(version + ' offline login', function () {
  for (const threshold of [-1, 0, 256]) {
    it('reaches play with threshold ' + threshold + ' and writes the acknowledgment using the old framing', async function () {
      const [clientSocket, serverSocket] = duplexPair()
      const upstream = []
      const downstream = []
      serverSocket.on('data', b => upstream.push(b))
      clientSocket.on('data', b => downstream.push(b))
      const server = mc.createServer({
        version,
        Server: MemoryServer,
        'online-mode': false,
        keepAlive: false,
        allowedConnectionIds: ['x +'],
        acceptTransfers: true,
        compressionThreshold: threshold,
        registryCodec: {}
      })
      const peer = new mc.Client(true, version)
      peer.setSocket(serverSocket)
      server.emit('connection', peer)
      const client = mc.createClient({
        version,
        username: 'Maple',
        auth: 'offline',
        stream: clientSocket,
        keepAlive: false,
        transfer: threshold === 0,
        connectionProperties: [{ key: '_id', value: 'x +' }],
        modList: { 'maple:test': { 'maple:version': '1' } }
      })
      const mod = once(peer, 'custom_payload')
      const joined = once(client, 'login')
      server.once('playerJoin', session => session.write('login', login))
      try {
        const [received] = await joined
        assert.equal(received.entityId, 1)
        assert.equal(peer.connectionProperties._id, 'x +')
        assert.equal(peer.isTransfer, threshold === 0)
        assert.deepEqual(peer.modList, { 'maple:test': { 'maple:version': '1' } })
        assert.equal(peer.state, 'play')
        assert.equal(client.state, 'play')
        const [payload] = await mod
        assert.deepEqual(payload.data[0].properties, [{ id: 'maple:version', value: '1' }])
        const sent = frames(upstream)
        const reply = frames(downstream)
        assert.deepEqual(sent[2], Buffer.from([3]))
        const firstConfig = frame => threshold === 0 ? zlib.inflateSync(frame.subarray(1)) : threshold > 0 ? frame.subarray(1) : frame
        const success = threshold < 0 ? 0 : 1
        if (threshold >= 0) assert.equal(reply[0][0], 3)
        assert.equal(reply[success][0], 2)
        assert.equal(reply[success].at(-1), threshold < 0 ? 0 : 2)
        assert.equal(firstConfig(sent[3])[0], 2)
        assert.deepEqual(firstConfig(reply[success + 1]), Buffer.from([3]))
      } finally {
        clientSocket.destroy()
        serverSocket.destroy()
      }
    })
  }
})

describe(version + ' directional encryption transport', function () {
  const south = Buffer.from(Array.from({ length: 16 }, (_, i) => i))
  const north = Buffer.from(Array.from({ length: 16 }, (_, i) => 255 - i))
  const digest = Buffer.from(Array.from({ length: 32 }, (_, i) => 255 - 3 * i))
  const serverKeys = trafficKeys(true, south, north, digest)
  const clientKeys = trafficKeys(false, south, north, digest)

  it('uses a different key and IV for each direction on all cipher implementations', () => {
    assert.deepEqual(serverKeys.inbound, clientKeys.outbound)
    assert.deepEqual(serverKeys.outbound, clientKeys.inbound)
    // Independent closed-form evaluation of the eight Java Random draws.
    assert.equal(serverKeys.outbound.iv.toString('hex'), '6f910edf72db4ca5c8e538dc34967c32')
    assert.equal(serverKeys.inbound.iv.toString('hex'), '36ea82aed2efce163471c96429abded8')
    const clear = Buffer.from('Maple')
    for (const { key, iv } of Object.values(serverKeys)) {
      const reference = crypto.createCipheriv('aes-128-cfb8', key, iv).update(clear)
      for (const ciphers of [['aes-128-cfb8'], ['aes-128-ecb'], []]) {
        const enc = createCipher(key, { iv, ciphers })
        enc.write(clear)
        assert.deepEqual(enc.read(), reference)
        const dec = createDecipher(key, { iv, ciphers })
        dec.write(reference)
        assert.deepEqual(dec.read(), clear)
      }
    }
  })

  for (const serverSide of [false, true]) {
    it('switches inside a coalesced socket read on the ' + (serverSide ? 'server' : 'client'), async () => {
      const [socket, remote] = duplexPair()
      const endpoint = new mc.Client(serverSide, version)
      endpoint.state = 'login'
      endpoint.setSocket(socket)
      const keys = serverSide ? serverKeys : clientKeys
      const remoteKeys = serverSide ? clientKeys : serverKeys
      const wire = []
      remote.on('data', b => wire.push(b))
      const done = once(endpoint, serverSide ? 'login_acknowledged' : 'setup_compression')
      if (serverSide) offerEncryption(endpoint, keys, () => endpoint.write('setup_compression', { threshold: 0 }))
      else {
        confirmEncryption(endpoint, keys)
        endpoint.once('setup_compression', () => endpoint.write('login_acknowledged', {}))
      }
      const payload = serverSide ? [1, 3] : [2, 3, 0]
      const clear = serverSide ? [1, 5] : [2, 6, 1]
      const cipher = crypto.createCipheriv('aes-128-cfb8', remoteKeys.outbound.key, remoteKeys.outbound.iv)
      try {
        remote.write(Buffer.concat([Buffer.from(clear), cipher.update(Buffer.from(payload))]))
        await done
        await new Promise(resolve => setImmediate(resolve))
        const expected = serverSide ? [2, 6, 1] : [1, 5]
        const reply = Buffer.concat(wire)
        assert.deepEqual(reply.subarray(0, expected.length), Buffer.from(expected))
        const dec = crypto.createDecipheriv('aes-128-cfb8', keys.outbound.key, keys.outbound.iv)
        assert.deepEqual(dec.update(reply.subarray(expected.length)), Buffer.from(serverSide ? [2, 3, 0] : [1, 3]))
      } finally {
        socket.destroy()
        remote.destroy()
      }
    })
  }
})

describe(version + ' session exchange with a synthetic transcript', function () {
  const exchange = require('../src/transforms/sessionExchange')
  const profile = { id: '00000000000040008000000000000001', name: 'Maple' }
  const originalService = exchange.service
  afterEach(() => {
    exchange.transcript = null
    exchange.service = originalService
  })

  // These inputs exercise the negotiation independently of Mojang's unavailable
  // transcript constants. They must never become defaults in the network library.
  function fixtureTranscript (facts) {
    const salt = Buffer.alloc(8)
    salt.writeBigInt64BE(facts.salt)
    return {
      ikm: facts.secret,
      salt,
      serverLabel: Buffer.from('fixture server'),
      clientLabel: Buffer.from('fixture client'),
      integrityLabel: Buffer.from('fixture integrity'),
      authenticationLabel: Buffer.from('fixture authentication'),
      integrityMessage: Buffer.concat([facts.serverKey, facts.clientKey, Buffer.from(facts.profileId)]),
      authenticationMessage: Buffer.from(facts.serverId + facts.username)
    }
  }

  it('matches the X25519 shared secret from RFC 7748 section 6.1', () => {
    const privateKey = crypto.createPrivateKey({
      key: Buffer.from('302e020100300506032b656e0422042077076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex'),
      format: 'der',
      type: 'pkcs8'
    })
    const peer = Buffer.from('302a300506032b656e032100de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', 'hex')
    assert.equal(exchange.sharedSecret(privateKey, peer).toString('hex'), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
  })

  it('checks HKDF against RFC 5869 case 1 and both HMACs against separate extract/expand code', () => {
    const input = {
      ikm: Buffer.alloc(22, 0x0b),
      salt: Buffer.from('000102030405060708090a0b0c', 'hex'),
      serverLabel: Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex'),
      clientLabel: Buffer.from('client'),
      integrityLabel: Buffer.from('integrity'),
      authenticationLabel: Buffer.from('session'),
      integrityMessage: Buffer.from('Maple'),
      authenticationMessage: Buffer.from('fixture')
    }
    exchange.transcript = () => input
    const actual = exchange.derive(true, {})
    assert.equal(actual.keys.outbound.key.toString('hex'), '3cb25f25faacd57a90434f64d0362f2a')
    const mac = (key, data) => crypto.createHmac('sha256', key).update(data).digest()
    const prk = mac(input.salt, input.ikm)
    const block = info => mac(prk, Buffer.concat([info, Buffer.from([1])]))
    assert.deepEqual(actual.keys.inbound.key, block(input.clientLabel).subarray(0, 16))
    assert.deepEqual(actual.digest, mac(block(input.integrityLabel), input.integrityMessage))
    const binary = [...mac(block(input.authenticationLabel), input.authenticationMessage).subarray(0, 25)]
      .map(b => b.toString(2).padStart(8, '0')).join('')
    assert.equal(actual.sessionId, binary.match(/.{5}/g).map(s => parseInt(s, 2).toString(32).toUpperCase()).join(''))
  })

  it('rejects an incorrect integrity digest before server-side session verification', async () => {
    exchange.transcript = fixtureTranscript
    let verified = 0
    exchange.service = () => ({
      async join () {},
      async hasJoined () { verified++; return profile }
    })
    const [local, remote] = duplexPair()
    const server = mc.createServer({ version, Server: MemoryServer, 'online-mode': true, keepAlive: false })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    const client = mc.createClient({
      version,
      username: 'Maple',
      stream: local,
      keepAlive: false,
      auth (client, options) {
        client.username = 'Maple'
        client.session = { selectedProfile: profile }
        options.connect(client)
      }
    })
    const write = client.write.bind(client)
    client.write = (name, packet) => {
      if (name === 'key') packet.digest[0] ^= 1
      return write(name, packet)
    }
    try {
      await once(client, 'end')
      assert.equal(verified, 0)
      assert.equal(peer.cipher, null)
      assert.equal(peer.state, 'login')
    } finally {
      local.destroy()
      remote.destroy()
    }
  })

  for (const threshold of [-1, 0, 256]) {
    it('joins with a local session service and threshold ' + threshold, async () => {
      exchange.transcript = fixtureTranscript
      let joined; let checked = 0
      exchange.service = () => ({
        async join (who, id) { assert.equal(who.name, 'Maple'); joined = id },
        async hasJoined (name, id) { assert.equal(name, 'Maple'); assert.equal(id, joined); checked++; return profile }
      })
      const [local, remote] = duplexPair()
      const server = mc.createServer({
        version,
        Server: MemoryServer,
        'online-mode': true,
        compressionThreshold: threshold,
        keepAlive: false,
        registryCodec: {}
      })
      const peer = new mc.Client(true, version)
      peer.setSocket(remote)
      server.emit('connection', peer)
      const client = mc.createClient({
        version,
        username: 'Maple',
        stream: local,
        keepAlive: false,
        auth (client, options) {
          client.username = 'Maple'
          client.session = { selectedProfile: profile }
          options.connect(client)
        }
      })
      const cb = []; const sb = []
      for (const [endpoint, trace] of [[client, cb], [peer, sb]]) {
        endpoint.on('packet', (_, meta) => trace.push([meta.name, !!endpoint.cipher, endpoint.compressionThreshold]))
      }
      server.on('playerJoin', connection => connection.write('login', { ...login, onlineMode: true }))
      try {
        const [packet] = await once(client, 'login')
        assert.equal(packet.onlineMode, true)
        assert.equal(checked, 1)
        assert.equal(joined.length, 40)
        assert.deepEqual(cb.find(row => row[0] === 'apply_options'), ['apply_options', false, -2])
        assert.deepEqual(sb.find(row => row[0] === 'options_applied'), ['options_applied', false, -2])
        assert.deepEqual(cb.find(row => row[0] === 'success'), ['success', true, -2])
        assert.deepEqual(sb.find(row => row[0] === 'login_acknowledged'), ['login_acknowledged', true, -2])
        assert.deepEqual(cb.at(-1), ['login', true, threshold < 0 ? -2 : threshold])
      } finally {
        local.destroy()
        remote.destroy()
      }
    })
  }
})

describe(version + ' connection and session properties', function () {
  it('forwards transfer properties through a new intention, including SRV origin and loader tags', () => {
    const address = require('../src/datatypes/connectionAddress')
    const options = {
      host: 'lobby@maple.invalid?repeat=old&repeat=new',
      connectionProperties: [{ key: 'label', value: 'oak + pine' }]
    }
    assert.equal(address.intentionVersion(options), '26.4')
    assert.equal(address.intentionVersion({ host: 'maple.invalid' }), '26.3')
    assert.equal(address.intentionVersion({ ...options, version: '26.2' }), '26.2')
    address.prepareAddress(options)
    assert.equal(options.host, 'maple.invalid')
    options.originalAddress = address.originalAddress('::1', 25700)
    const host = address.intentionHost('maple.invalid\0tag', options)
    assert.deepEqual(address.parseAddress(host), {
      host: 'maple.invalid\0tag',
      properties: { repeat: 'new', label: 'oak + pine', _id: 'lobby', _o: '[::1]:25700' }
    })
  })

  it('passes the session digest to both requests with an in-memory HTTP stand-in', async () => {
    const exchange = require('../src/transforms/sessionExchange')
    const id = '0'.repeat(40)
    const profile = { id: '00000000000040008000000000000001', name: 'Maple' }
    const requests = []
    const api = exchange.service({ sessionServer: 'https://maple.invalid' }, async (url, details) => {
      requests.push({ url, details })
      return { ok: true, status: 200, json: async () => profile }
    })
    await api.join(profile, id)
    assert.deepEqual(await api.hasJoined('Maple', id), profile)
    assert.deepEqual(requests.map(r => r.url.pathname), ['/session/minecraft/join', '/session/minecraft/hasJoined'])
    assert.equal(JSON.parse(requests[0].details.body).serverId, id)
    assert.equal(requests[1].url.searchParams.get('serverId'), id)
    assert.equal(requests[1].url.searchParams.get('username'), 'Maple')
  })

  it('rejects online login before requesting a session when the Mojang transcript is missing', async () => {
    const exchange = require('../src/transforms/sessionExchange')
    const [local, remote] = duplexPair()
    const server = mc.createServer({
      version, Server: MemoryServer, 'online-mode': true, keepAlive: false
    })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    const client = mc.createClient({ version, username: 'Maple', stream: local, auth: 'offline', keepAlive: false })
    try {
      assert.equal(exchange.transcript, null)
      await once(client, 'end')
      assert.match(peer._endReason, /derivation is unavailable/)
      assert.equal(client.cipher, null)
    } finally {
      local.destroy()
      remote.destroy()
    }
  })
})

describe(version + ' status and configuration', function () {
  it('admits the connection id before status and carries optional contact in the JSON reply', async () => {
    const [local, remote] = duplexPair()
    const server = mc.createServer({ version, Server: MemoryServer, 'online-mode': false, keepAlive: false, contact: 'Maple', allowedConnectionIds: ['entry'] })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    try {
      const reply = await mc.ping({ version, host: 'entry@maple.invalid', stream: local, closeTimeout: 1000 })
      assert.equal(reply.contact, 'Maple')
      assert.equal(reply.version.protocol, protocolNumber)
      assert.equal(peer.serverHost, 'maple.invalid')
      assert.equal(peer.connectionProperties._id, 'entry')
    } finally {
      local.destroy()
      remote.destroy()
    }
  })

  it('decodes configuration commands using the registry order sent during this connection', async () => {
    const [local, remote] = duplexPair()
    const registryCodec = {
      args: { id: 'minecraft:command_argument_type', entries: [{ key: stringParser }] },
      suggestions: { id: 'minecraft:command_suggestion_type', entries: [{ key: 'minecraft:literal' }] }
    }
    const server = mc.createServer({ version, Server: MemoryServer, 'online-mode': false, keepAlive: false, registryCodec })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    const write = peer.write.bind(peer)
    peer.write = (name, params) => {
      if (name === 'finish_configuration' && peer.state === 'configuration') {
        // Only this connection maps both registry entries to zero.
        peer.writeRaw(Buffer.from(`15020001011200017800${stringProperties}0001016100`, 'hex'))
      }
      return write(name, params)
    }
    const client = mc.createClient({ version, username: 'Maple', auth: 'offline', stream: local, keepAlive: false })
    try {
      const [tree, meta] = await once(client, 'declare_commands')
      assert.equal(meta.state, 'configuration')
      assert.deepEqual(tree.nodes[1].extraNodeData.suggestionType, { type: 'minecraft:literal', literals: ['a'] })
    } finally {
      local.destroy()
      remote.destroy()
    }
  })
})

describe(version + ' backpressure during the encryption switch', function () {
  for (const isServer of [false, true]) {
    it('keeps queued plaintext before encrypted bytes on the ' + (isServer ? 'server' : 'client'), async () => {
      const [socket, remote] = duplexPair({ highWaterMark: 1 })
      const endpoint = new mc.Client(isServer, version)
      endpoint.state = 'login'
      endpoint.setSocket(socket)
      const keys = trafficKeys(isServer, Buffer.alloc(16, 1), Buffer.alloc(16, 2), Buffer.alloc(32, 3))
      const data = Buffer.alloc(48000, 42)
      const name = isServer ? 'login_plugin_request' : 'login_plugin_response'
      const entry = { channel: 'maple:test', messageId: 1, data }
      const expectedBody = packetBytes('login', isServer, name, entry)
      // Keep the read side paused while the already-written frames fill the
      // socket. The transport must still preserve the old acknowledgment.
      for (let i = 0; i < 4; i++) endpoint.write(name, entry)
      const plainAck = isServer ? [2, 6, 1] : [1, 5]
      const cipherBody = isServer ? [2, 3, 0] : [1, 3]
      const transition = new Promise(resolve => {
        if (isServer) {
          offerEncryption(endpoint, keys, () => {
            endpoint.write('setup_compression', { threshold: 0 })
            resolve()
          })
          remote.write(Buffer.from([1, 5]))
        } else {
          confirmEncryption(endpoint, keys)
          endpoint.once('apply_options', () => {
            endpoint.write('login_acknowledged', {})
            resolve()
          })
          remote.write(Buffer.from([2, 6, 1]))
        }
      })
      try {
        await transition
        const chunks = []
        const count = 4 * (expectedBody.length + 3) + plainAck.length + cipherBody.length
        await new Promise(resolve => {
          let bytes = 0
          remote.on('data', chunk => {
            chunks.push(chunk)
            bytes += chunk.length
            if (bytes >= count) resolve()
          })
        })
        const wire = Buffer.concat(chunks)
        const boundary = count - cipherBody.length
        const old = frames([wire.subarray(0, boundary)])
        assert.deepEqual(old.slice(0, 4), Array(4).fill(expectedBody))
        assert.deepEqual(old[4], Buffer.from(plainAck.slice(1)))
        const cipher = crypto.createDecipheriv('aes-128-cfb8', keys.outbound.key, keys.outbound.iv)
        assert.deepEqual(cipher.update(wire.subarray(boundary)), Buffer.from(cipherBody))
      } finally {
        socket.destroy()
        remote.destroy()
      }
    })
  }
})
