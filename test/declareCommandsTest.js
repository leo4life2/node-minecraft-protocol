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

const crypto = require('node:crypto')
const { concat } = require('../src/transforms/binaryStream')
const signingKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
const player = '00000000-0000-4000-8000-000000000001'
const session = '00000000-0000-4000-8000-000000000002'

function signedClient (options) {
  const client = new EventEmitter()
  client.version = '1.20.1'
  client.uuid = player
  client.profileKeys = { private: signingKeys.privateKey }
  client._session = { uuid: session, index: 0 }
  client.packets = []
  client.write = (name, packet) => client.packets.push(packet)
  injectChatPlugin(client, options)
  return client
}

function verifyAt (packet, index, text, signature, seen = []) {
  const bytes = concat('i32', 1, 'UUID', player, 'UUID', session, 'i32', index,
    'i64', packet.salt, 'i64', packet.timestamp / 1000n, 'i32', Buffer.byteLength(text),
    'pstring', text, 'i32', seen.length, 'buffer', Buffer.concat(seen))
  assert.ok(crypto.verify('RSA-SHA256', bytes, signingKeys.publicKey, signature), text)
}

function vanillaList () {
  const hex = require('fs').readFileSync(require('path').join(__dirname, 'fixtures',
    'hf48p2-declare-commands-vanilla-1.20.1.hex'), 'utf8')
  return require('../src/transforms/serializer').createDeserializer({ state: 'play', version: '1.20.1' })
    .parsePacketBuffer(Buffer.from(hex.trim(), 'hex')).data.params
}

function node (name, children = [], parser, redirectNode) {
  return {
    flags: { command_node_type: name === null ? 0 : parser ? 2 : 1 },
    children,
    redirectNode,
    extraNodeData: { name, parser, properties: parser === 'brigadier:string' ? 'SINGLE_WORD' : undefined }
  }
}

function branches () {
  return { rootIndex: 0, nodes: [node(null, [1, 2, 7, 8]), node('store', [3, 5]), node('tell', [], undefined, 1),
    node('save', [4]), node('value'), node('send', [6]), node('body', [], 'minecraft:message'),
    node('w', [], undefined, 2), node('shout', [], undefined, 1)] }
}

it('reads one redirect and signs only the message on the typed branch', () => {
  const client = signedClient()
  client.emit('declare_commands', branches())
  for (const line of ['/tell save value', '/w send hello', '/shout send hello', '/tell send hello']) client._signedChat(line)
  assert.deepStrictEqual(client.packets.map(p => p.argumentSignatures.map(s => s.argumentName)), [[], [], [], ['body']])
  verifyAt(client.packets[3], 0, 'hello', client.packets[3].argumentSignatures[0].signature)
})

it('keeps the message argument main already signed after the command is removed', () => {
  const client = signedClient()
  client.emit('declare_commands', vanillaList())
  client.emit('declare_commands', branches())
  client._signedChat('/msg Name retained')
  verifyAt(client.packets[0], 0, 'retained', client.packets[0].argumentSignatures[0].signature)
})

it('leaves eight uncertain whispers on the captured player list unsigned', () => {
  const client = signedClient()
  client.emit('declare_commands', vanillaList())
  for (const line of ['/tell Name ', '/tell  Name hello', '/tell 12345678901234567 hello',
    '/tell Name!x hello', '/tell Name-1 hello', '/tell "Na me" hello', '/tell .Steve hello', '/tell Name hi @a[oops']) {
    client._signedChat(line)
    assert.deepStrictEqual(client.packets.pop().argumentSignatures, [], line)
  }
  client._signedChat('next')
  verifyAt(client.packets[0], 0, 'next', client.packets[0].signature)
})

// Compare the complete play packet, including its kind, clock, salt and acknowledgements.
function assertImmediateUnsigned (client, command, timestamp = 1000n) {
  const serializer = require('../src/transforms/serializer').createSerializer({ state: 'play', version: client.version })
  const salt = 42n
  const expected = serializer.createPacketBuffer({
    name: 'chat_command',
    params: { command, timestamp, salt, argumentSignatures: [], messageCount: 0, acknowledged: Buffer.alloc(3) }
  })
  const writes = []
  const write = client.write
  client.write = (name, params) => {
    writes.push(serializer.createPacketBuffer({ name, params }))
    write(name, params)
  }
  try {
    client._signedChat('/' + command, { timestamp, salt })
    assert.deepStrictEqual(writes, [expected], command)
  } finally {
    client.write = write
  }
}

it("sends a whisper typed before the list at once as main's bytes and signs the next one once a list is current", () => {
  const client = signedClient()
  assertImmediateUnsigned(client, 'tell Name early')
  client.emit('declare_commands', vanillaList())
  assert.equal(client.packets.length, 1)
  client._signedChat('/tell Name hello')
  const command = client.packets[1]
  assert.deepStrictEqual(command.argumentSignatures.map(sig => sig.argumentName), ['message'])
  verifyAt(command, 0, 'hello', command.argumentSignatures[0].signature)
  client._signedChat('next')
  verifyAt(client.packets[2], 1, 'next', client.packets[2].signature)
})

it('invalidates the previous list when held, dropped, interrupted or leaving play', () => {
  for (const event of ['hold', 'drop', 'throw', 're-entry']) {
    const client = signedClient()
    client.emit('declare_commands', vanillaList())
    if (event === 're-entry') {
      client.emit('state', 'configuration', 'play')
      client.emit('state', 'play', 'configuration')
    } else if (event === 'throw') {
      assert.throws(() => client.emit('declare_commands', { get nodes () { throw Error('interrupted') } }), /interrupted/)
    } else client.emit('declare_commands_' + (event === 'hold' ? 'held' : 'dropped'))
    client._signedChat('/tell Name hello')
    assert.equal(client.packets.length, 1, event)
    assert.equal(client.packets[0].command, 'tell Name hello', event)
    assert.deepStrictEqual(client.packets[0].argumentSignatures, [], event)
    client._signedChat('next')
    verifyAt(client.packets[1], 0, 'next', client.packets[1].signature)
  }
})

it('keeps no line back and no timer: before the list, at a held list, after a dropped list and outside play', () => {
  const client = signedClient()
  const list = vanillaList()
  const timers = []
  const hook = require('node:async_hooks').createHook({
    init (id, type) { if (type === 'Timeout') timers.push(id) }
  })
  const phases = [
    ['before', () => {}],
    ['held', () => {
      client.emit('declare_commands', list)
      client.emit('declare_commands_held')
    }],
    ['dropped', () => client.emit('declare_commands_dropped')],
    ['outside', () => {
      client.emit('declare_commands', list)
      client.emit('state', 'configuration', 'play')
    }]
  ]
  hook.enable()
  try {
    for (const [index, [phase, enter]] of phases.entries()) {
      enter()
      assertImmediateUnsigned(client, 'tell Name ' + phase, BigInt(1000 + index))
      assert.equal(client.packets.length, index + 1, phase)
    }
    client.emit('state', 'play', 'configuration')
    client.emit('declare_commands', list)
    client.emit('end')
    assert.equal(client.packets.length, phases.length)
    assert.deepStrictEqual(timers, [])
  } finally {
    hook.disable()
  }
})

it('publishes a private list and keeps an interrupted replacement out of the parser', () => {
  const client = signedClient()
  const list = branches()
  client.emit('declare_commands', list)
  list.nodes[6].extraNodeData.name = 'mutated'
  list.nodes[1].children.length = 0
  client._signedChat('/tell send hello')
  assert.deepStrictEqual(client.packets[0].argumentSignatures.map(s => s.argumentName), ['body'])
  const replacement = branches()
  Object.defineProperty(replacement.nodes[6], 'flags', { get () { throw Error('snapshot interrupted') } })
  assert.throws(() => client.emit('declare_commands', replacement), /snapshot interrupted/)
  client._signedChat('/tell send hello')
  client.emit('declare_commands_dropped')
  assert.deepStrictEqual(client.packets[1].argumentSignatures, [])
  const incomplete = branches()
  incomplete.nodes[4].children.push(999)
  client.emit('declare_commands', incomplete)
  client._signedChat('/tell send hello')
  assert.deepStrictEqual(client.packets[2].argumentSignatures, [])
})

it('defers ambiguous, unknown and quoted arguments and stops collecting at the root redirect', () => {
  const { snapshotList, parseCommandLine } = require('../src/client/parseCommandLine')
  function parse (children, tail, edits = () => {}) {
    const list = { rootIndex: 0, nodes: [node(null, [1, 2]), node('tell', [], undefined, 2),
      node('target', children), node('field', [4], 'brigadier:string'), node('body', [], 'minecraft:message')] }
    edits(list.nodes)
    return parseCommandLine(snapshotList(list), 'tell ' + tail)
  }
  assert.deepStrictEqual(parse([3], 'some.word+1 hi'), { exact: true, args: [{ name: 'body', text: 'hi' }] })
  assert.deepStrictEqual(parse([3], 'entire phrase', nodes => {
    nodes[3].extraNodeData.properties = 'GREEDY_PHRASE'
  }), { exact: true, args: [] })
  assert.equal(parse([3], '"a b" hi').exact, false)
  assert.equal(parse([3, 4], 'value hi').exact, false)
  assert.equal(parse([3], 'value hi', nodes => { nodes[3].extraNodeData.parser = 'plugin:type' }).exact, false)
  assert.equal(parse([3], 'value hi', nodes => { nodes[1].children.push(3) }).exact, false)
  assert.equal(parse([3, 4], 'value hi', nodes => { nodes[3] = node('value'); nodes[4] = node('value') }).exact, false)
  assert.deepStrictEqual(parse([3], 'value target hi', nodes => { nodes[3] = node('value', [], undefined, 0) }).args, [])
})

it('keeps the legacy signed client and the client awaiting a session on their immediate command path', () => {
  for (const version of ['1.19', '1.20.1']) {
    const client = new EventEmitter()
    client.version = version
    client.uuid = player
    client.profileKeys = { private: signingKeys.privateKey }
    const packets = []
    client.write = (name, packet) => packets.push(packet)
    injectChatPlugin(client, {})
    client._signedChat('/tell Name hello')
    client.emit('declare_commands', vanillaList())
    client._signedChat('/tell Name hello')
    client.emit('state', 'configuration', 'play')
    client._signedChat('/tell Name hello')
    assert.deepStrictEqual(packets.map(p => p.argumentSignatures), [[], [], []], version)
  }
})

it("a whisper typed before a list the validator rejects has left as main's bytes", () => {
  const client = signedClient()
  const errors = []
  client.on('error', error => errors.push(error.message))
  client.end = reason => { assert.equal(reason, 'impossibleCommandTree'); client.emit('end') }
  assertImmediateUnsigned(client, 'tell Name hello')
  client.emit('declare_commands', { rootIndex: 0, nodes: [node(null, [1]), node('tell', [1])] })
  assert.deepStrictEqual(errors, ['Server sent an impossible command tree'])
  client.emit('declare_commands', vanillaList())
  assert.equal(client.packets.length, 1)
})

it("decides each command from main's table as it stands when the command is typed", () => {
  const client = signedClient()
  const direct = name => ({ rootIndex: 0, nodes: [node(null, [1]), node('msg', [2]), node(name, [], 'minecraft:message')] })
  client.emit('declare_commands', direct('old'))
  client.emit('declare_commands_held')
  client._signedChat('/msg hello')
  const interrupted = direct('new')
  interrupted.nodes[0].children.push(3)
  interrupted.nodes.push({ children: [], get extraNodeData () { throw Error('interrupted') } })
  assert.throws(() => client.emit('declare_commands', interrupted), /interrupted/)
  client._signedChat('/msg again')
  assert.deepStrictEqual(client.packets.map(p => p.argumentSignatures[0].argumentName), ['old', 'new'])
  verifyAt(client.packets[0], 0, 'hello', client.packets[0].argumentSignatures[0].signature)
  verifyAt(client.packets[1], 1, 'again', client.packets[1].argumentSignatures[0].signature)
})
