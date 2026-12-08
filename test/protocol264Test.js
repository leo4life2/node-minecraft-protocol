'use strict'
/* eslint-env mocha */

const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const zlib = require('node:zlib')
const { duplexPair } = require('node:stream')
const { once, EventEmitter } = require('node:events')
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
        assert.equal(client.uuid, 'd6bc7dd6-eff4-3ef9-9e44-2af26c2b6ba2')
        assert.equal(client.cipher, null)
        assert.equal(peer.cipher, null)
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

describe('26.4 released session exchange', function () {
  const exchange = require('../src/transforms/sessionExchange')
  const profile = { id: '00000000000040008000000000000001', name: 'Maple' }
  const version = '26.4'
  const originalService = exchange.service
  afterEach(() => {
    exchange.service = originalService
  })

  it('matches the X25519 shared secret from RFC 7748 section 6.1', () => {
    const privateKey = crypto.createPrivateKey({
      key: Buffer.from('302e020100300506032b656e0422042077076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex'),
      format: 'der',
      type: 'pkcs8'
    })
    const peer = Buffer.from('302a300506032b656e032100de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', 'hex')
    assert.equal(exchange.sharedSecret(privateKey, peer).toString('hex'), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
  })

  it('matches the fixed released-game transcript for both roles', () => {
    const bytes = start => Buffer.from(Array.from({ length: 32 }, (_, i) => start + i))
    const spki = start => Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), bytes(start)])
    const facts = {
      protocol: 778,
      serverId: 'server',
      username: 'Maple',
      salt: -0x102030405060709n,
      shouldAuthenticate: true,
      secret: bytes(0),
      serverKey: spki(32),
      clientKey: spki(64)
    }
    for (const server of [false, true]) {
      const { keys, digest, sessionId } = exchange.derive(server, facts)
      const down = server ? keys.outbound : keys.inbound
      const up = server ? keys.inbound : keys.outbound
      const all = Buffer.concat([down.key, up.key, digest, Buffer.from(sessionId), down.iv, up.iv])
      assert.equal(crypto.createHash('sha256').update(all).digest('hex'),
        '60fde408313f4dc0a068d5eab933b58ffc49a7fe705b158a8c6f43a36ca457b8')
    }
  })

  for (const fault of ['digest', 'profile', 'options']) {
    it('stops before switching ciphers on a failed ' + fault, async () => {
      let verified = 0
      exchange.service = () => ({
        async join () {},
        async hasJoined () { verified++; return fault === 'profile' ? null : profile }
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
          options.haveCredentials = true
          options.connect(client)
        }
      })
      const write = client.write.bind(client)
      client.write = (name, packet) => {
        if (fault === 'digest' && name === 'key') packet.digest[0] ^= 1
        return write(name, packet)
      }
      const offer = peer.write.bind(peer)
      peer.write = (name, packet) => {
        if (fault === 'options' && name === 'apply_options') packet.options = 2
        return offer(name, packet)
      }
      try {
        await once(fault === 'options' ? peer : client, 'end')
        assert.equal(verified, fault === 'digest' ? 0 : 1)
        assert.equal(client.cipher, null)
        assert.equal(peer.cipher, null)
        assert.equal(peer.state, 'login')
      } finally {
        local.destroy()
        remote.destroy()
      }
    })
  }

  for (const pending of ['join', 'hasJoined']) {
    it('discards a late ' + pending + ' after the socket closes', async () => {
      let settle, started, requestSignal
      const entered = new Promise(resolve => { started = resolve })
      const waiting = new Promise(resolve => { settle = resolve })
      exchange.service = (_options, _fetch, signal) => ({
        async join () { if (pending === 'join') { requestSignal = signal; started(); await waiting } },
        async hasJoined () { requestSignal = signal; started(); await waiting; return profile }
      })
      const [local, remote] = duplexPair()
      const server = mc.createServer({ version, Server: MemoryServer, keepAlive: false })
      const peer = new mc.Client(true, version)
      peer.setSocket(remote)
      server.emit('connection', peer)
      const client = mc.createClient({
        version,
        username: 'Maple',
        stream: local,
        keepAlive: false,
        auth (client, options) {
          client.username = profile.name
          client.session = { selectedProfile: profile }
          options.haveCredentials = true
          options.connect(client)
        }
      })
      try {
        await entered
        const ended = Promise.all([once(client, 'end'), once(peer, 'end')])
        local.destroy()
        remote.destroy()
        await ended
        assert.equal(requestSignal.aborted, true)
        settle()
        await new Promise(resolve => setImmediate(resolve))
        for (const endpoint of [client, peer]) {
          assert.equal(endpoint.cipher, null)
          assert.equal(endpoint.awaitingEncryption, undefined)
        }
      } finally {
        settle()
        local.destroy()
        remote.destroy()
      }
    })
  }

  for (const threshold of [-1, 0, 256]) {
    it('joins with a local session service and threshold ' + threshold, async () => {
      let joined; let joins = 0; let checked = 0
      const properties = [{ name: 'fixture', value: 'maple' }]
      exchange.service = () => ({
        async join (who, id) { assert.equal(who.name, 'Maple'); joins++; joined = id },
        async hasJoined (name, id) { assert.equal(name, 'Maple'); assert.equal(id, joined); checked++; return { id: profile.id, properties } }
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
          options.haveCredentials = true
          options.connect(client)
        }
      })
      let success
      client.once('success', packet => { success = packet })
      const cb = []; const sb = []
      for (const [endpoint, trace] of [[client, cb], [peer, sb]]) {
        endpoint.on('packet', (_, meta) => trace.push([meta.name, !!endpoint.cipher, endpoint.compressionThreshold]))
      }
      server.on('playerJoin', connection => connection.write('login', { ...login, onlineMode: true }))
      try {
        const [packet] = await once(client, 'login')
        assert.equal(packet.onlineMode, true)
        assert.equal(joins, 1)
        assert.equal(checked, 1)
        assert.equal(client.uuid.replace(/-/g, ''), profile.id)
        assert.equal(peer.profile.id, profile.id)
        assert.deepEqual(peer.profile.properties, properties)
        assert.equal(success.properties[0].value, 'maple')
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

  // The cases below follow the independent check of this exchange: the vectors of its JDK program,
  // the refusals it exercised by hand in memory, and the mends that came after it.
  const hex = text => Buffer.from(text, 'hex')
  const x25519 = hex('302a300506032b656e032100')
  const token = ['SENTINEL', 'access', 'token'].join('.')
  const turn = () => new Promise(resolve => setImmediate(resolve))
  async function until (condition) {
    for (let turns = 0; turns < 5000 && !condition(); turns++) await turn()
    assert.ok(condition(), 'the awaited condition never held')
  }
  function serverPair () {
    const pair = crypto.generateKeyPairSync('x25519')
    return { privateKey: pair.privateKey, publicKey: pair.publicKey.export({ type: 'spki', format: 'der' }) }
  }
  const offer = (publicKey, shouldAuthenticate, salt = 0x1122334455667788n) => ({ salt, serverId: 'server', publicKey, shouldAuthenticate })

  it('matches the vectors of the JDK for both roles, account check on and off, without hkdfSync', () => {
    const bytes = start => Buffer.from(Array.from({ length: 32 }, (_, i) => start + i))
    // Made by the JDK's own KDF, Mac, XDH and Random. The last three use the RFC 7748 6.1 keys: server Alice, client Bob.
    const real = {
      protocol: 778,
      serverId: 'server',
      username: 'Notch_26',
      secret: hex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'),
      serverKey: hex('302a300506032b656e0321008520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'),
      clientKey: hex('302a300506032b656e032100de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
    }
    const first = { username: 'Maple', secret: bytes(0), serverKey: Buffer.concat([x25519, bytes(32)]), clientKey: Buffer.concat([x25519, bytes(64)]) }
    const vectors = [
      [{ ...real, ...first, salt: -0x102030405060709n, shouldAuthenticate: true },
        'e50dafeff00cc659123f767ec5043ffe', '7c783faf0e00323bbba7224c7d738e41', 'cd8965ba7e2ff63f11ac41c9f8004226dbe64013dba4fba90719b91d242de8dc',
        'e03e8dc8ceecffd51c2ed9569a577bd4', '7414e783bb4eac265f6869c90f866ecd', '1OCNVF4OFEOMRQFPGI9PLBRF16SRFIID8SU6VCN2'],
      [{ ...real, salt: -(2n ** 63n) + 5n, shouldAuthenticate: false },
        'cfe7be21572407e07cad6f265bc1ecb6', 'f1247c02a94fd929084c41778fd20042', '713e90c686c0fddc7687ecf953e6e0807b45307c038af28a7df960ebc2580dee',
        '170aa3058d79fb9cdfd6a8461db78bac', '8d6393ed5b50233306a738d832753cd3', '24L921UIDRS8E3JIHV0T5RA2N3KLF08R0N3644QE'],
      [{ ...real, salt: 0x180000000n, shouldAuthenticate: true },
        '606db7ecdab3c165adeca3a36a244d8a', 'be81321f39cc8f310ae77235cdd6da6a', '4e8c231bd9c51bd25a702ea2e99bed75e8c71637a81b355a3077482b1e703c7b',
        'fc74e6d02b4b15022742d9ce6e6b1cf3', '34649f903b4ee969eca177024209ed84', 'Q2G3K8113HE4FJI0K2U170VV0OV0GUK80M4NS08M'],
      [{ ...real, serverId: 'sérv;b=x', username: 'Maple', salt: -1n, shouldAuthenticate: true },
        '7c4543453d0bdde49bebff126fc7872a', '221cbff49e1fdfd719dd50185e3ade8c', '18b75926973956ec64b1d624964085cd46cd5997f5956b342d99e561f25b50b0',
        '8c5931ea9d0b89e5e4e38106ecc59672', '26fa19006b7000ccf41e0e074c25873e', 'F4L73VNTOCAIQLFL604ARLG9EKMSRI48A0132ASV']
    ]
    const hkdfSync = crypto.hkdfSync
    crypto.hkdfSync = () => { throw new Error('hkdfSync is not to be used') }
    try {
      for (const [facts, ...expected] of vectors) {
        for (const server of [false, true]) {
          const { keys, digest, sessionId } = exchange.derive(server, facts)
          const down = server ? keys.outbound : keys.inbound
          const up = server ? keys.inbound : keys.outbound
          assert.deepEqual([down.key, up.key, digest, down.iv, up.iv].map(part => part.toString('hex')).concat(sessionId), expected)
        }
      }
    } finally {
      crypto.hkdfSync = hkdfSync
    }
  })

  it('extracts and expands as RFC 5869 does in its SHA-256 test cases 1 to 3', () => {
    const run = start => Buffer.from(Array.from({ length: 80 }, (_, i) => start + i))
    const cases = [
      [Buffer.alloc(22, 0x0b), hex('000102030405060708090a0b0c'), hex('f0f1f2f3f4f5f6f7f8f9'), 42,
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'],
      [run(0), run(0x60), run(0xb0), 82,
        'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87'],
      [Buffer.alloc(22, 0x0b), Buffer.alloc(0), Buffer.alloc(0), 42,
        '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8']
    ]
    for (const [ikm, salt, info, size, okm] of cases) {
      assert.equal(exchange.hkdfExpand(exchange.hkdfExtract(salt, ikm), info, size).toString('hex'), okm)
    }
    assert.throws(() => exchange.hkdfExpand(Buffer.alloc(32), Buffer.alloc(0), 255 * 32 + 1), RangeError)
  })

  // A scripted server on a memory pair. The session service's HTTP is a stand-in that keeps each call's signal,
  // client.end is recorded, and the exchange's 30-second deadlines are held so that a test can count the live
  // ones and fire one by hand. The client is signed in with a profile unless `auth` names another sign-in.
  async function scripted (reply, body, auth) {
    const calls = []; const reasons = []; const errors = []; const deadlines = new Map()
    const timers = [global.setTimeout, global.clearTimeout]
    global.setTimeout = (fn, ms, ...rest) => {
      const timer = timers[0](fn, ms, ...rest)
      if (ms === 30000 && /beginExchange/.test(new Error().stack)) deadlines.set(timer, fn)
      return timer
    }
    global.clearTimeout = timer => {
      deadlines.delete(timer)
      return timers[1](timer)
    }
    exchange.service = (options, _fetch, signal) => originalService(options, async (url, details) => {
      calls.push(details.signal)
      if (typeof reply === 'function') return reply(details)
      if (reply instanceof Error) throw reply
      return { ok: reply === 204, status: reply }
    }, signal)
    const [local, remote] = duplexPair()
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    peer.once('set_protocol', () => { peer.state = mc.states.LOGIN })
    const started = once(peer, 'login_start')
    const client = mc.createClient({
      version,
      username: 'Maple',
      stream: local,
      keepAlive: false,
      auth (client, options) {
        client.username = 'Maple'
        client.session = { accessToken: token, selectedProfile: profile }
        options.accessToken = token
        options.haveCredentials = true
        options.connect(client)
      },
      ...(auth ? { auth } : {})
    })
    client.on('error', err => errors.push(err.message))
    const end = client.end
    client.end = function (reason) {
      reasons.push(reason)
      return end.apply(this, arguments)
    }
    let offers = 0
    client.on('key', () => offers++)
    try {
      await started
      await body({ client, peer, remote, calls, reasons, deadlines, read: count => until(() => offers === count) })
      assert.deepEqual(errors, [])
    } finally {
      [global.setTimeout, global.clearTimeout] = timers
      clearTimeout(client.closeTimer)
      local.destroy()
      remote.destroy()
    }
  }
  const pending = details => new Promise((resolve, reject) => {
    details.signal.addEventListener('abort', () => reject(new Error('aborted')))
  })

  it('answers an offer with the account check off without the session service, and refuses an offer once encrypted', async () => {
    await scripted(204, async ({ client, peer, calls, reasons, deadlines }) => {
      const server = serverPair()
      const salt = -0x0102030405060708n
      const answered = once(peer, 'key')
      peer.write('key', offer(server.publicKey, false, salt))
      const [reply] = await answered
      const material = exchange.derive(true, {
        salt,
        serverId: 'server',
        username: 'Maple',
        shouldAuthenticate: false,
        protocol: 778,
        serverKey: server.publicKey,
        clientKey: reply.publicKey,
        secret: exchange.sharedSecret(server.privateKey, reply.publicKey)
      })
      assert.deepEqual(reply.digest, material.digest)
      const applied = once(peer, 'options_applied')
      peer.write('apply_options', { options: 1 })
      await applied
      peer.setEncryptionDirections(material.keys)
      await until(() => client.cipher)
      assert.equal(deadlines.size, 0)
      peer.write('key', offer(server.publicKey, true))
      await until(() => reasons.length === 1)
      assert.deepEqual(reasons, ['Unexpected session key'])
      assert.equal(calls.length, 0)
    })
  })

  // The offer asks for the account check. A client without credentials asks the session service nothing and
  // answers the offer, as the older road sends its key response without a join: the server decides.
  const derivedBy = (server, salt, reply) => exchange.derive(true, {
    salt,
    serverId: 'server',
    username: 'Maple',
    shouldAuthenticate: true,
    protocol: 778,
    serverKey: server.publicKey,
    clientKey: reply.publicKey,
    secret: exchange.sharedSecret(server.privateKey, reply.publicKey)
  })

  it('answers an offer with the account check on without the session service when it has no credentials', async () => {
    await scripted(204, async ({ client, peer, calls, reasons, deadlines }) => {
      const server = serverPair()
      const salt = 0x0807060504030201n
      let reply
      peer.once('key', packet => { reply = packet })
      peer.write('key', offer(server.publicKey, true, salt))
      await until(() => reply || reasons.length)
      assert.deepEqual(reasons, [])
      assert.equal(calls.length, 0)
      const material = derivedBy(server, salt, reply)
      assert.deepEqual(reply.digest, material.digest)
      const applied = once(peer, 'options_applied')
      peer.write('apply_options', { options: 1 })
      await applied
      peer.setEncryptionDirections(material.keys)
      await until(() => client.cipher)
      assert.equal(deadlines.size, 0)
      const fromClient = once(peer, 'login_acknowledged')
      client.write('login_acknowledged', {})
      await fromClient
      const fromServer = once(client, 'setup_compression')
      peer.write('setup_compression', { threshold: 256 })
      await fromServer
      assert.equal(client.session, undefined)
      assert.equal(client.ended, false)
      assert.deepEqual(reasons, [])
      assert.equal(calls.length, 0)
    }, 'offline')
  })

  it('requires a session profile of a client with credentials when the offer asks for the account check', async () => {
    await scripted(204, async ({ client, peer, calls, reasons, deadlines }) => {
      let replies = 0
      peer.on('key', () => replies++)
      peer.write('key', offer(serverPair().publicKey, true))
      await until(() => reasons.length === 1)
      await turn()
      assert.deepEqual(reasons, ['Session profile required'])
      assert.equal(calls.length, 0)
      assert.equal(replies, 0)
      assert.equal(client.cipher, null)
      assert.equal(deadlines.size, 0)
    }, (client, options) => {
      client.username = 'Maple'
      client.uuid = '00000000-0000-4000-8000-000000000001'
      client.session = { accessToken: token }
      options.accessToken = token
      options.haveCredentials = true
      options.connect(client)
    })
  })

  it('joins once with its profile before it answers an offer with the account check on when it has credentials', async () => {
    const bodies = []
    const served = details => { bodies.push(JSON.parse(details.body)); return { ok: true, status: 204 } }
    await scripted(served, async ({ client, peer, calls, reasons, deadlines }) => {
      const server = serverPair()
      const salt = 0x0102030405060708n
      const answered = once(peer, 'key')
      peer.write('key', offer(server.publicKey, true, salt))
      const [reply] = await answered
      const material = derivedBy(server, salt, reply)
      assert.deepEqual(reply.digest, material.digest)
      assert.equal(calls.length, 1)
      assert.deepEqual(bodies, [{ accessToken: token, selectedProfile: profile.id, serverId: material.sessionId }])
      const applied = once(peer, 'options_applied')
      peer.write('apply_options', { options: 1 })
      await applied
      peer.setEncryptionDirections(material.keys)
      await until(() => client.cipher)
      assert.equal(deadlines.size, 0)
      assert.deepEqual(reasons, [])
      assert.equal(calls.length, 1)
    })
  })

  const strangeKeys = {
    'a malformed key': Buffer.concat([x25519, Buffer.alloc(28, 0x11)]),
    'a key with a trailing byte': Buffer.concat([x25519, Buffer.from([9]), Buffer.alloc(32)]),
    'a key of another curve (X448)': hex('3042300506032b656f0339009b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0'),
    'a key of another kind (Ed25519)': hex('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
    'the low-order point 0': Buffer.concat([x25519, Buffer.alloc(32)]),
    'the low-order point 1': Buffer.concat([x25519, Buffer.from([1]), Buffer.alloc(31)])
  }
  for (const [label, publicKey] of Object.entries(strangeKeys)) {
    it('refuses ' + label + ' without asking the session service', async () => {
      await scripted(204, async ({ peer, calls, reasons, deadlines }) => {
        peer.write('key', offer(publicKey, true))
        await until(() => reasons.length === 1)
        assert.deepEqual(reasons, ['Session key exchange failed'])
        assert.equal(calls.length, 0)
        assert.equal(deadlines.size, 0)
      })
    })
  }

  for (const [second, reason] of [['key', 'Unexpected session key'], ['apply_options', 'Unexpected login options']]) {
    it('refuses ' + (second === 'key' ? 'a second offer' : 'early options') + ' while the session request is pending', async () => {
      await scripted(pending, async ({ peer, calls, reasons, deadlines }) => {
        peer.write('key', offer(serverPair().publicKey, true))
        await until(() => calls.length === 1)
        peer.write(second, second === 'key' ? offer(serverPair().publicKey, true) : { options: 1 })
        await until(() => reasons.length === 1)
        assert.deepEqual(reasons, [reason])
        assert.equal(calls.length, 1)
        assert.equal(calls[0].aborted, true)
        assert.equal(deadlines.size, 0)
      })
    })
  }

  for (const authenticated of [true, false]) {
    it('ends at the deadline ' + (authenticated ? 'during the session request' : 'while it waits for the options'), async () => {
      await scripted(pending, async ({ peer, calls, reasons, deadlines }) => {
        const answered = authenticated ? until(() => calls.length === 1) : once(peer, 'key')
        peer.write('key', offer(serverPair().publicKey, authenticated))
        await answered
        assert.equal(deadlines.size, 1)
        for (const fire of [...deadlines.values()]) fire()
        assert.deepEqual(reasons, ['Session exchange timeout'])
        assert.deepEqual(calls.map(signal => signal.aborted), authenticated ? [true] : [])
        assert.equal(deadlines.size, 0)
      })
    })
  }

  it('answers none of 21 further offers after it has refused one, and keeps no deadline', async () => {
    await scripted(204, async ({ client, peer, calls, reasons, deadlines, read }) => {
      const listeners = client.listenerCount('end')
      peer.write('key', offer(strangeKeys['a malformed key'], true))
      await until(() => reasons.length === 1)
      for (let more = 0; more < 21; more++) peer.write('key', offer(serverPair().publicKey, true))
      await read(22)
      await turn()
      assert.equal(calls.length, 0)
      assert.equal(deadlines.size, 0)
      assert.deepEqual(reasons, ['Session key exchange failed'])
      assert.equal(client.listenerCount('end'), listeners)
      assert.equal(client.awaitingEncryption, undefined)
    })
  })

  it('answers no third offer after it has refused a second', async () => {
    await scripted(pending, async ({ client, peer, calls, reasons, deadlines, read }) => {
      peer.write('key', offer(serverPair().publicKey, true))
      await until(() => calls.length === 1)
      peer.write('key', offer(serverPair().publicKey, true))
      await until(() => reasons.length === 1)
      peer.write('key', offer(serverPair().publicKey, true))
      await read(3)
      await turn()
      assert.equal(calls.length, 1)
      assert.equal(deadlines.size, 0)
      assert.deepEqual(reasons, ['Unexpected session key'])
      assert.equal(client.awaitingEncryption, undefined)
    })
  })

  it('answers one offer at most when 200 arrive in one read', async () => {
    await scripted(pending, async ({ client, remote, calls, reasons, deadlines, read }) => {
      const writer = mc.createSerializer({ state: 'login', isServer: true, version })
      const frame = () => {
        const packet = writer.createPacketBuffer({ name: 'key', params: offer(serverPair().publicKey, true) })
        assert.ok(packet.length < 128) // so that the frame's length is one byte
        return Buffer.concat([Buffer.from([packet.length]), packet])
      }
      remote.write(Buffer.concat(Array.from({ length: 200 }, frame)))
      await read(200)
      await turn()
      assert.equal(calls.length, 1)
      assert.equal(calls[0].aborted, true)
      assert.equal(deadlines.size, 0)
      assert.deepEqual(reasons, ['Unexpected session key'])
      assert.equal(client.awaitingEncryption, undefined)
    })
  })

  for (const own of ['a reason of its own', undefined]) {
    it('answers no offer after it has ended ' + (own ? 'for a reason of its own' : 'without a reason'), async () => {
      await scripted(204, async ({ client, peer, calls, reasons, deadlines, read }) => {
        client.end(own)
        peer.write('key', offer(serverPair().publicKey, true))
        await read(1)
        await turn()
        assert.equal(calls.length, 0)
        assert.equal(deadlines.size, 0)
        assert.deepEqual(reasons, [own])
        assert.equal(client.awaitingEncryption, undefined)
      })
    })
  }

  it('clears a pending exchange when the client ends for a reason of its own before the session service answers', async () => {
    let release
    const held = () => new Promise(resolve => { release = () => resolve({ ok: true, status: 204 }) })
    await scripted(held, async ({ client, peer, calls, reasons, deadlines }) => {
      let replies = 0
      peer.on('key', () => replies++)
      peer.write('key', offer(serverPair().publicKey, true))
      await until(() => calls.length === 1)
      client.end('a reason of its own')
      release()
      await turn()
      await turn()
      assert.equal(deadlines.size, 0)
      assert.equal(client.awaitingEncryption, undefined)
      assert.equal(replies, 0)
      assert.deepEqual(reasons, ['a reason of its own'])
    })
  })

  it('ends the connection through client.end when the exchange cannot start, and throws nothing', async () => {
    const ended = []
    const client = {
      state: 'login',
      socket: {},
      serializer: {},
      once () { throw new Error('fault') },
      removeListener () {},
      end (reason) { ended.push(reason) }
    }
    await exchange.answerOffer(client, { protocolVersion: 778 }, offer(serverPair().publicKey, false))
    assert.deepEqual(ended, ['Session key exchange failed'])
    assert.equal(client.awaitingEncryption, undefined)
  })

  it('destroys the socket when client.end itself fails, and still throws nothing', async () => {
    let destroyed = 0
    const client = {
      state: 'login',
      socket: { destroy () { destroyed++ } },
      serializer: {},
      once () {},
      removeListener () {},
      end () { throw new Error('fault') }
    }
    await exchange.answerOffer(client, { protocolVersion: 778 }, offer(strangeKeys['a malformed key'], false))
    assert.equal(destroyed, 1)
    assert.equal(client.awaitingEncryption, undefined)
  })

  it('ends the connection and does not rethrow into the packet emitter when a handler fails after the switch', () => {
    const ended = []
    const client = Object.assign(new EventEmitter(), {
      state: 'login',
      socket: {},
      serializer: {},
      write () {},
      setEncryptionDirections () {},
      end (reason) { ended.push(reason) }
    })
    offerEncryption(client, {}, () => { throw new Error('fault') })
    assert.doesNotThrow(() => client.emit('options_applied', {}))
    assert.deepEqual(ended, ['Session key exchange failed'])
    assert.equal(client.awaitingEncryption, undefined)
  })

  const unreachable = Object.assign(new Error('request to https://sessionserver.invalid/session/minecraft/join failed, body ' + token), { type: 'system' })
  const redirected = Object.assign(new Error('uri requested responds with a redirect: https://sessionserver.invalid/'), { type: 'no-redirect' })
  const timedOut = Object.assign(new Error('network timeout at: https://sessionserver.invalid/'), { type: 'request-timeout' })
  for (const [label, reply, kind] of [['a 403 answer', 403, 'refused'], ['a failed request', unreachable, 'unreachable'],
    ['a refused redirect', redirected, 'unreachable'], ['a request timeout', timedOut, 'timeout']]) {
    it('ends with the one word "' + kind + '" on ' + label + ' to the session join', async () => {
      await scripted(reply, async ({ peer, calls, reasons, deadlines }) => {
        peer.write('key', offer(serverPair().publicKey, true))
        await until(() => reasons.length === 1)
        assert.deepEqual(reasons, ['Session join ' + kind])
        assert.equal(calls.length, 1)
        assert.equal(deadlines.size, 0)
      })
    })
  }

  for (const [label, reply, kind] of [['a 204 answer', 204, 'refused'], ['a failed request', unreachable, 'unreachable'],
    ['a request timeout', timedOut, 'timeout']]) {
    it('ends with the one word "' + kind + '" on ' + label + ' to the library server\'s verification', async () => {
      exchange.service = (options, _fetch, signal) => ({
        async join () {},
        hasJoined: originalService(options, async () => {
          if (reply instanceof Error) throw reply
          return { ok: true, status: reply }
        }, signal).hasJoined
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
          options.haveCredentials = true
          options.connect(client)
        }
      })
      try {
        await once(client, 'end')
        assert.equal(peer._endReason, 'Session verification ' + kind)
        assert.equal(peer.cipher, null)
        assert.equal(peer.awaitingEncryption, undefined)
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

  it('answers the released server\'s request for authentication without credentials, and the server refuses', async () => {
    const version = '26.4'
    const exchange = require('../src/transforms/sessionExchange')
    const originalService = exchange.service
    const requests = []
    exchange.service = (options, _fetch, signal) => originalService(options, async url => {
      requests.push(url.pathname)
      return { ok: true, status: 204 }
    }, signal)
    const [local, remote] = duplexPair()
    const server = mc.createServer({
      version, Server: MemoryServer, 'online-mode': true, keepAlive: false
    })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    const client = mc.createClient({ version, username: 'Maple', stream: local, auth: 'offline', keepAlive: false })
    try {
      const [reason] = await once(client, 'end')
      assert.deepEqual(requests, ['/session/minecraft/hasJoined'])
      assert.equal(peer._endReason, 'Session verification refused')
      assert.equal(reason, 'socketClosed')
      assert.equal(client._endReason, undefined)
      assert.equal(client.cipher, null)
      assert.equal(peer.cipher, null)
    } finally {
      exchange.service = originalService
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
