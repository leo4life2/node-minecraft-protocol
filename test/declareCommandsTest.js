// The 209-byte vanilla fixture was captured on 2026-12-05 when an offline non-operator joined Mojang’s 1.20.1 dedicated server through minecraft-protocol with default server settings except online-mode=false (server.jar SHA-1 84194a2f286ef7c14ed7ce0090dba59902951553, SHA-256 3af73a9dc5a102e38147946360dd27d4d70bae7055bf91cf2151cd5d121b79e0).
const assert = require('assert')
const { describe, it, beforeEach, afterEach } = global.describe ? global : require('node:test')
const EventEmitter = require('events')
const minecraftDataPath = require.resolve('minecraft-data')
const injectChatPlugin = require('../src/client/chat')

describe('declare_commands handling', () => {
  let originalMinecraftData

  beforeEach(() => {
    originalMinecraftData = require.cache[minecraftDataPath]?.exports
    require.cache[minecraftDataPath] = {
      exports: () => ({
        supportFeature (feature) {
          return feature === 'useChatSessions' || feature === 'seperateSignedChatCommandPacket'
        }
      })
    }
  })

  afterEach(() => {
    if (originalMinecraftData) {
      require.cache[minecraftDataPath] = { exports: originalMinecraftData }
    } else {
      delete require.cache[minecraftDataPath]
    }
  })

  it('tracks message arguments from structured declare_commands nodes', () => {
    const client = new EventEmitter()
    client.version = '26.1'
    client.verifyMessage = () => true
    client.profileKeys = true
    client._session = { uuid: '00000000-0000-0000-0000-000000000000' }

    const writes = []
    client.write = (name, data) => writes.push({ name, data })

    injectChatPlugin(client, {})
    client.signMessage = () => Buffer.from([1])

    client.emit('declare_commands', {
      rootIndex: 0,
      nodes: [
        { children: [1] },
        { children: [2], extraNodeData: { name: 'msg' } },
        { children: [], extraNodeData: { name: 'message', parser: 'minecraft:message' } }
      ]
    })

    client._signedChat('/msg hello there', { timestamp: 1n, salt: 1n })

    assert.strictEqual(writes.length, 1)
    assert.strictEqual(writes[0].name, 'chat_command_signed')
    assert.deepStrictEqual(writes[0].data.argumentSignatures.map(sig => sig.argumentName), ['message'])
  })

  it('signs the message after the recipient through chained command redirects', () => {
    const client = new EventEmitter()
    client.version = '26.1'
    client.profileKeys = true
    client._session = {}
    injectChatPlugin(client, {})
    client.signMessage = text => Buffer.from(text)
    const writes = []
    client.write = (name, data) => writes.push(data.argumentSignatures)

    client.emit('declare_commands', {
      rootIndex: 0,
      nodes: [
        { children: [1, 2, 3] },
        { children: [], redirectNode: 2, extraNodeData: { name: 'w' } },
        { children: [], redirectNode: 3, extraNodeData: { name: 'tell' } },
        { children: [4], extraNodeData: { name: 'msg' } },
        { children: [5], extraNodeData: { name: 'targets', parser: 'minecraft:entity' } },
        { children: [], extraNodeData: { name: 'message', parser: 'minecraft:message' } }
      ]
    })
    for (const command of ['w', 'tell', 'msg']) {
      client._signedChat(`/${command} Alex two words`)
    }
    const signature = [{ argumentName: 'message', signature: Buffer.from('two words') }]
    assert.deepStrictEqual(writes, [signature, signature, signature])
  })

  it('replaces the message arguments when the server declares commands again', () => {
    const client = new EventEmitter()
    client.version = '26.1'
    client.profileKeys = true
    client._session = {}
    injectChatPlugin(client, {})
    client.signMessage = text => Buffer.from(text)
    const writes = []
    client.write = (name, data) => writes.push(data.argumentSignatures)
    const root = { children: [1] }
    const command = { children: [2], extraNodeData: { name: 'say' } }
    function declare (parser) {
      client.emit('declare_commands', {
        rootIndex: 0,
        nodes: [root, command, { children: [], extraNodeData: { name: 'text', parser } }]
      })
    }

    declare('minecraft:message')
    client._signedChat('/say hello')
    declare('brigadier:string')
    client._signedChat('/say hello')
    assert.deepStrictEqual(writes, [[{ argumentName: 'text', signature: Buffer.from('hello') }], []])
  })

  it('signs the message on the typed branch of a command or its alias', () => {
    const client = new EventEmitter()
    client.version = '26.1'
    client.profileKeys = true
    client._session = {}
    injectChatPlugin(client, {})
    client.signMessage = text => Buffer.from(text)
    const writes = []
    client.write = (name, data) => writes.push(data.argumentSignatures.map(sig => [sig.argumentName, sig.signature.toString()]))

    const node = (name, children, parser) => ({ children, extraNodeData: { name, parser } })
    client.emit('declare_commands', {
      rootIndex: 0,
      nodes: [
        { children: [1, 7, 8] },
        node('post', [2, 4]), node('public', [3]), node('text', [], 'minecraft:message'),
        node('to', [5]), node('recipient', [6], 'minecraft:entity'), node('body', [], 'minecraft:message'),
        { ...node('p', []), redirectNode: 1 },
        node('share', [3, 9]), node('with', [10]), node('recipient', [11], 'minecraft:entity'),
        node('about', [6])
      ]
    })
    for (const word of ['post', 'p']) {
      for (const [args, expected] of [
        ['public first second', [['text', 'first second']]],
        ['to Alex two words', [['body', 'two words']]],
        ['public ', []],
        ['to  two words', []],
        ['other first second', []]
      ]) {
        client._signedChat(`/${word} ${args}`)
        assert.deepStrictEqual(writes.pop(), expected, word + ' ' + args)
      }
    }
    // Both paths fit the first line. The later literal must also match to use the specific path.
    client._signedChat('/share with Alex about two words')
    client._signedChat('/share with Alex other two words')
    assert.deepStrictEqual(writes, [[['body', 'two words']], [['text', 'with Alex other two words']]])
  })
})

it('verifies signed arguments from the vanilla 1.20.1 player command list', () => {
  const { generateKeyPairSync, verify } = require('node:crypto')
  const { readFileSync } = require('node:fs')
  const { join } = require('node:path')
  const { createDeserializer } = require('../src/transforms/serializer')
  const { concat } = require('../src/transforms/binaryStream')
  const version = '1.20.1'
  const hex = readFileSync(join(__dirname, 'fixtures', 'hf48p2-declare-commands-vanilla-1.20.1.hex'), 'utf8')
  const frame = Buffer.from(hex.trim(), 'hex')
  const { data, metadata } = createDeserializer({ state: 'play', version }).parsePacketBuffer(frame)
  assert.strictEqual(data.name, 'declare_commands')
  assert.strictEqual(metadata.size, frame.length)
  const { rootIndex, nodes } = data.params
  const roots = nodes[rootIndex].children.map(i => nodes[i].extraNodeData.name).sort()
  assert.deepStrictEqual(roots, ['help', 'list', 'me', 'msg', 'teammsg', 'tell', 'tm', 'trigger', 'w'])
  assert.strictEqual(nodes.length, 20)
  assert.strictEqual(nodes.filter(n => n.redirectNode !== undefined).length, 3)

  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const client = new EventEmitter()
  client.version = version
  client.uuid = '00000000-0000-4000-8000-000000000001'
  client._session = { uuid: '00000000-0000-4000-8000-000000000002', index: 0 }
  client.profileKeys = { private: privateKey }
  const writes = []
  client.write = (name, packet) => writes.push({ name, packet })
  injectChatPlugin(client, {})
  client.emit('declare_commands', data.params)

  const expected = {
    'tell Alex': ['message'], 'w Alex': ['message'], 'msg Alex': ['message'],
    tm: ['message'], teammsg: ['message'], me: ['action'], say: []
  }
  const fields = {}
  let index = 0
  for (const command of Object.keys(expected)) {
    const text = `two  words for ${command.split(' ')[0]} ✓`
    client._signedChat(`/${command} ${text}`)
    assert.strictEqual(writes.length, 1)
    const { name, packet } = writes.pop()
    assert.strictEqual(name, 'chat_command')
    assert.strictEqual(packet.command, `${command} ${text}`)
    fields[command] = packet.argumentSignatures.map(s => s.argumentName)
    for (const { signature } of packet.argumentSignatures) {
      const body = concat('i32', 1, 'UUID', client.uuid, 'UUID', client._session.uuid, 'i32', index++,
        'i64', packet.salt, 'i64', packet.timestamp / 1000n, 'i32', Buffer.byteLength(text), 'pstring', text, 'i32', 0)
      assert.ok(verify('RSA-SHA256', body, publicKey, signature), command)
    }
  }
  assert.deepStrictEqual(fields, expected)
})
