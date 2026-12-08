'use strict'
/* eslint-env mocha */

const assert = require('node:assert/strict')
const Client = require('../src/client')
const play = require('../src/client/play')

function enter (version, overrides) {
  const client = new Client(false, version, undefined, true, overrides)
  client.write = () => {}
  play(client, {})
  client.emit('success', { uuid: '00000000-0000-4000-8000-000000000000', username: 'Juniper', options: 0 })
  return client
}

function sendRegistry (client, type, names) {
  client.emit('registry_data', { id: 'minecraft:command_' + type + '_type', entries: names.map(key => ({ key })) })
}

function checkTree (client, argumentId, suggestionId) {
  // Root with one integer argument "n", bounded from 2 to 8, and one literal suggestion "x".
  const bytes = Buffer.from([client.state === 'play' ? 0x11 : 0x15, 2, 0, 1, 1,
    0x12, 0, 1, 110, argumentId, 3, 0, 0, 0, 2, 0, 0, 0, 8, suggestionId, 1, 1, 120, 0])
  const { data, metadata } = client.deserializer.parsePacketBuffer(bytes)
  assert.equal(metadata.size, bytes.length)
  assert.equal(data.name, 'declare_commands')
  assert.equal(data.params.rootIndex, 0)
  assert.deepEqual(data.params.nodes[0].children, [1])
  assert.deepEqual(data.params.nodes[1].extraNodeData, {
    name: 'n',
    parser: 'minecraft:integer',
    properties: { flags: { unused: 0, min_present: 1, max_present: 1 }, min: 2, max: 8 },
    suggestionType: { type: 'minecraft:literal', literals: ['x'] }
  })
}

const overrides = { arguments: { 'minecraft:integer': 6 }, suggestions: { 'minecraft:literal': 7 } }

describe('command registries belong to the current backend', () => {
  for (const supplied of [false, true]) {
    it('starts the next backend with ' + (supplied ? 'caller overrides' : 'release defaults'), () => {
      const client = enter('26.4', supplied ? overrides : undefined)
      const other = enter('26.4', overrides)
      sendRegistry(client, 'argument', ['minecraft:uuid', 'minecraft:integer'])
      sendRegistry(client, 'suggestion', ['minecraft:literal', 'minecraft:ask_server'])
      client.emit('start_configuration')
      checkTree(client, 1, 0)
      client.emit('finish_configuration')
      checkTree(client, 1, 0)

      client.emit('start_configuration')
      const suggestion = supplied ? 7 : 4
      checkTree(client, supplied ? 6 : 24, suggestion)
      checkTree(other, 6, 7)
      sendRegistry(client, 'argument', ['minecraft:integer'])
      checkTree(client, 0, suggestion)
      client.emit('finish_configuration')
      checkTree(client, 0, suggestion)
      checkTree(other, 6, 7)
    })
  }

  it('ignores a registry event if an earlier listener finished the phase during dispatch', () => {
    const client = enter('26.4', overrides)
    client.prependOnceListener('registry_data', () => client.emit('finish_configuration'))
    sendRegistry(client, 'argument', ['minecraft:uuid'])
    checkTree(client, 6, 7)
  })

  it('retires the active maps and their registry listener on departure', () => {
    const client = enter('26.4', overrides)
    sendRegistry(client, 'argument', ['minecraft:uuid'])
    client.emit('end')
    assert.equal(client.listenerCount('registry_data'), 0)
    assert.deepEqual(client.commandRegistries, overrides)
    sendRegistry(client, 'suggestion', ['minecraft:ask_server'])
    assert.deepEqual(client.commandRegistries, overrides)
  })

  it('leaves the 26.3 registry object and listener counts alone across configurations', () => {
    const client = enter('26.3', overrides)
    const original = client.commandRegistries
    assert.equal(client.listenerCount('registry_data'), 0)
    client.emit('finish_configuration')
    client.emit('start_configuration')
    assert.equal(client.listenerCount('registry_data'), 0)
    assert.equal(client.commandRegistries, original)
  })
})
