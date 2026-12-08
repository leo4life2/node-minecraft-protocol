'use strict'

const assert = require('node:assert/strict')
const { test } = require('node:test')
const { createDeserializer, createSerializer } = require('..')

const release = process.env.MC264_RELEASE === '1'
const version = release ? '26.4' : '26.4-rc-1'
const syncPrefix = '24 06 01 01 4041400000000000 c04e000000000000 402f000000000000 03 00 43af'
const coordinates = '3ff0000000000000 c000000000000000 400c000000000000'
const velocity = '3fe0000000000000 bfd0000000000000 3fc0000000000000'

function bytes (hex) {
  return Buffer.from(hex.replaceAll(' ', ''), 'hex')
}

function playCodec (compiled, gameVersion = version) {
  const options = { state: 'play', compiled, version: gameVersion }
  const reader = createDeserializer({ ...options, isServer: false })
  const writer = createSerializer({ ...options, isServer: true })
  return {
    read (buffer) { return reader.proto.parsePacketBuffer('packet', buffer) },
    cycle (name, hex) {
      const input = bytes(hex)
      const packet = this.read(input)
      assert.equal(packet.data.name, name)
      assert.equal(packet.metadata.size, input.length)
      assert.deepEqual(writer.createPacketBuffer(packet.data), input)
      return packet.data.params
    }
  }
}

for (const compiled of [true, false]) {
  const mode = compiled ? 'compiled' : 'interpreted'
  const codec = playCodec(compiled)
  test(mode + ' reads the two complete first movement frames', () => {
    assert.deepEqual(codec.cycle('rel_entity_move', '37 0f 03 00 03 025f 0000 ff42'), {
      entityId: 15,
      delta: { onGround: true, startImmediately: false, steps: [{ ticks: 3, dX: 607, dY: 0, dZ: -190 }] }
    })
    assert.deepEqual(codec.cycle('entity_move_look', '38 0f 03 00 03 0035 0000 ff4f b3 00'), {
      entityId: 15,
      delta: { onGround: true, startImmediately: false, steps: [{ ticks: 3, dX: 53, dY: 0, dZ: -177 }] },
      yaw: -77,
      pitch: 0
    })
  })

  test(mode + ' preserves the captured sync prefix and reads all fields of a completed frame', () => {
    // Only 32 of 43 bytes were saved. The last two yaw bytes, pitch, head yaw and ground flag are examples.
    assert.throws(() => codec.read(bytes(syncPrefix)))
    const packet = codec.cycle('sync_entity_position', syncPrefix + ' 0000 c1a00000 42b40000 01')
    assert.deepEqual(packet, {
      entityId: 6,
      position: { pathType: 'stepped', path: [{ position: { x: 34.5, y: -60, z: 15.5 }, tickOffset: 3 }], startImmediately: false },
      yaw: 350, pitch: -20, headYaw: 90, onGround: true
    })
  })

  test(mode + ' separates linear moves from multi-step moves and carries the start flag once', () => {
    assert.deepEqual(codec.cycle('rel_entity_move', '37 8001 00 8000 0001 7fff'), {
      entityId: 128, delta: { onGround: false, dX: -32768, dY: 1, dZ: 32767 }
    })
    assert.deepEqual(codec.cycle('entity_move_look', '38 01 04 01 8001 0001 ffff 0002 03 0004 0005 8000 7f 80'), {
      entityId: 1,
      delta: { onGround: false, startImmediately: true, steps: [{ ticks: 128, dX: 1, dY: -1, dZ: 2 }, { ticks: 3, dX: 4, dY: 5, dZ: -32768 }] },
      yaw: 127, pitch: -128
    })
    assert.throws(() => codec.read(bytes('37 01 02')))
    assert.throws(() => codec.read(bytes('37 01 04 00 01 0000 0000 0000')))
  })

  test(mode + ' reads linear and immediate stepped sync paths', () => {
    const linear = codec.cycle('sync_entity_position', '24 01 00 ' + coordinates + ' 00000000 00000000 42b40000 00')
    assert.deepEqual(linear.position.path, { x: 1, y: -2, z: 3.5 })
    assert.equal(linear.headYaw, 90)
    const stepped = codec.cycle('sync_entity_position', '24 01 01 01 ' + coordinates + ' 8001 01 00000000 00000000 00000000 00')
    assert.deepEqual(stepped.position, { pathType: 'stepped', path: [{ position: { x: 1, y: -2, z: 3.5 }, tickOffset: 128 }], startImmediately: true })
  })

  test(mode + ' reads minecart steps with double coordinates and byte angles', () => {
    const packet = codec.cycle('move_minecart', '39 01 01 ' + coordinates + ' ' + velocity + ' 80 7f 3f400000')
    assert.deepEqual(packet, {
      entityId: 1,
      steps: [{ position: { x: 1, y: -2, z: 3.5 }, velocity: { x: 0.5, y: -0.25, z: 0.125 }, yaw: -128, pitch: 127, weight: 0.75 }]
    })
  })

  test(mode + ' reads teleport velocity, float angles and relative flags', () => {
    const packet = codec.cycle('entity_teleport', '8101 ac02 ' + coordinates + ' ' + velocity + ' 42b40000 c1a00000 00000121 01')
    assert.deepEqual([packet.entityId, packet.x, packet.y, packet.z, packet.dx, packet.dy, packet.dz], [300, 1, -2, 3.5, 0.5, -0.25, 0.125])
    assert.deepEqual([packet.yaw, packet.pitch, packet.flags._value, packet.onGround], [90, -20, 289, true])
    assert.ok(packet.flags.x && packet.flags.dx && packet.flags.yawDelta)
  })

  test(mode + ' reads an explosion with both optional effects absent', () => {
    const packet = codec.cycle('explosion', '25 ' + coordinates + ' 40800000 00000005 00 00 00')
    assert.deepEqual(packet.center, { x: 1, y: -2, z: 3.5 })
    assert.equal(packet.radius, 4)
    assert.equal(packet.blockCount, 5)
    assert.ok(packet.explosionParticle == null && packet.sound == null)
    assert.deepEqual(packet.blockParticles, [])
  })
}

test('explosion effects and weighted particles follow the block count', () => {
  const packet = playCodec(true).cycle('explosion', '25 ' + coordinates + ' 40800000 00000005 01 1e 01 02 01 27 3f800000 3f000000 07')
  assert.equal(packet.explosionParticle.type, 'explosion')
  assert.equal(packet.sound.soundId, 1)
  assert.equal(packet.blockParticles[0].data.particle.type, 'flame')
  assert.equal(packet.blockParticles[0].weight, 7)
})

test('26.3 retains its stepped movement layout', () => {
  const move = require('minecraft-data')('26.3').protocol.play.toClient.types.packet[1][0].type[1].mappings
  const id = Number(Object.keys(move).find(id => move[id] === 'rel_entity_move'))
  const packet = playCodec(true, '26.3').cycle('rel_entity_move', id.toString(16) + ' 0f 03 03 025f 0000 ff42')
  assert.deepEqual(packet.delta, { onGround: true, steps: [{ ticks: 3, dX: 607, dY: 0, dZ: -190 }] })
})
