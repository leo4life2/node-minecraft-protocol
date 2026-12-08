'use strict'
/* eslint-env mocha */
const assert = require('node:assert/strict')
const mc = require('..')
const data = require('minecraft-data')
const { duplexPair } = require('node:stream')
const { once } = require('node:events')
const release = process.env.MC264_RELEASE === '1'
const version = release ? '26.4' : '26.4-rc-1'

// One argument node named x, no children and no redirect. The last byte is the root index.
// Numeric IDs are from the game's registry. Field encodings follow its argument stream codecs.
function fixture (hex, registries, compiled = true) {
  const bytes = Buffer.from(('15 01 02 00 01 78 ' + hex + ' 00').replaceAll(' ', ''), 'hex')
  const codec = { state: 'configuration', version, commandRegistries: registries, compiled }
  const reader = mc.createDeserializer({ ...codec, isServer: false })
  const writer = mc.createSerializer({ ...codec, isServer: true })
  const packet = reader.parsePacketBuffer(bytes)
  assert.equal(packet.metadata.size, bytes.length)
  assert.deepEqual(writer.createPacketBuffer(packet.data), bytes)
  return packet.data.params.nodes[0].extraNodeData
}

describe('Minecraft ' + version, function () {
  it('resolves its handshake number and compiles ten state and direction pairs', function () {
    const d = data(release ? 778 : 1073742176)
    assert.equal(d.version.minecraftVersion, version)
    assert.equal(d.version.dataVersion, release ? 5136 : 5134)
    for (const state of Object.values(mc.states)) {
      for (const isServer of [true, false]) {
        const options = { state, isServer, version }
        assert.ok(mc.createSerializer(options))
        assert.ok(mc.createDeserializer(options))
      }
    }
  })

  for (const compiled of [true, false]) {
    it('reads the argument bytes with the ' + (compiled ? 'compiled' : 'interpreted') + ' codec', function () {
      const arg = hex => fixture(hex, undefined, compiled)
      assert.equal(arg('2a').parser, 'minecraft:quoted_string')
      assert.equal(arg('18 03 ffffffff 000003e8').properties.max, 1000)
      assert.equal(arg('3a 00').properties.flags.min_present, 0)
      assert.equal(arg('3a 01 00000001').properties.min, 1)
      assert.equal(arg('3d 01').properties.autoCenter, true)
      assert.equal(arg('07 1f').properties.context, 31)
      assert.equal(arg('0c 03').properties.playersOnly, 1)
      assert.equal(arg('29 02 612b 00').properties.pattern, 'a+')
      const pattern = arg('29 02 612b 01 08 0001 78').properties
      assert.deepEqual(pattern.errorMessage, { type: 'string', value: 'x' })
    })
  }
  it('takes an offline Maple through configuration and play in memory', async function () {
    class MemoryServer extends mc.Server {
      listen () {}
    }
    const [local, remote] = duplexPair()
    const server = mc.createServer({ Server: MemoryServer, version, 'online-mode': false, keepAlive: false, registryCodec: {} })
    const peer = new mc.Client(true, version)
    peer.setSocket(remote)
    server.emit('connection', peer)
    const client = mc.createClient({ version, username: 'Maple', auth: 'offline', stream: local, keepAlive: false })
    const received = once(client, 'login')
    server.once('playerJoin', player => {
      const previous = data('26.3').loginPacket
      player.write('login', { ...previous, entityId: 1, onlineMode: false })
    })
    try {
      const [login] = await received
      assert.equal(login.entityId, 1)
      assert.equal(client.state, 'play')
      assert.equal(peer.state, 'play')
    } finally {
      local.destroy()
      remote.destroy()
    }
  })

  it('uses an explicit per-connection registry ahead of the game defaults', function () {
    const registries = { arguments: { 'minecraft:word': 3 }, suggestions: {} }
    assert.equal(fixture('03', registries).parser, 'minecraft:word')
    assert.throws(() => fixture('2a', registries), /Unknown argument type/)
    assert.equal(fixture('2a').parser, 'minecraft:quoted_string')
  })
})
