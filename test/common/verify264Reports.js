'use strict'
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const mc = require('../..')
const data = require('minecraft-data')
const aliases = require('./packetNames264.json')
const defaults = require('../../src/datatypes/commandRegistries264.json')
const version = '26.4-rc-1'

function verifyPackets (report, schema) {
  const states = { handshake: 'handshaking', status: 'status', login: 'login', configuration: 'configuration', play: 'play' }
  assert.deepEqual(Object.keys(report).sort(), Object.keys(states).sort())
  const counts = {}
  for (const [state, schemaState] of Object.entries(states)) {
    assert.ok(Object.keys(report[state]).every(d => ['clientbound', 'serverbound'].includes(d)))
    for (const [direction, side] of [['clientbound', 'toClient'], ['serverbound', 'toServer']]) {
      const group = state + '/' + direction
      const vocabulary = aliases[group] || {}
      const types = schema[schemaState][side].types
      const [name, params] = types.packet[1]
      const registrations = name.type[1].mappings || {}
      const fields = params.type[1].fields
      assert.deepEqual(Object.values(registrations).sort(), Object.keys(fields).sort(), group + ' packet codecs')
      const actual = {}
      for (const [hex, publicName] of Object.entries(registrations)) {
        const official = 'minecraft:' + (vocabulary[publicName] || publicName)
        assert.ok(!(official in actual), group + ' duplicate ' + official)
        actual[official] = Number(hex)
      }
      const expected = Object.fromEntries(Object.entries(report[state][direction] || {}).map(([k, v]) => [k, v.protocol_id]))
      assert.deepEqual(actual, expected, group)
      counts[group] = Object.keys(expected).length
    }
  }
  return counts
}

function ids (registries, name) {
  return Object.fromEntries(Object.entries(registries['minecraft:' + name].entries).map(([k, v]) => [k, v.protocol_id]))
}

function properties (argument, contexts) {
  const { type, ...values } = argument
  const numeric = ['minecraft:time', 'minecraft:integer', 'minecraft:long', 'minecraft:double', 'minecraft:float'].includes(type)
  if (numeric) {
    assert.ok(Object.keys(values).every(k => k === 'min' || k === 'max'))
    const value = x => type === 'minecraft:float' ? Math.fround(x) : type === 'minecraft:long' ? BigInt(x) : x
    const result = { flags: { unused: 0, min_present: Number('min' in values), max_present: Number('max' in values) } }
    for (const [key, x] of Object.entries(values)) result[key] = value(x)
    return result
  }
  if ('context' in values) {
    assert.deepEqual(Object.keys(values), ['context'])
    assert.ok(Number.isInteger(contexts[values.context]), 'unknown loot context ' + values.context)
    return { context: contexts[values.context] }
  }
  if ('single_result' in values) {
    assert.deepEqual(Object.keys(values).sort(), ['players_only', 'single_result'])
    return { unused: 0, singleResult: Number(values.single_result), playersOnly: Number(values.players_only) }
  }
  if ('auto_center' in values) {
    assert.deepEqual(Object.keys(values), ['auto_center'])
    return { autoCenter: values.auto_center }
  }
  if (Object.keys(values).length) return values
}

function commandTree (root, contexts) {
  const rows = []
  const indices = new Map()
  const counts = { root: 0, literal: 0, argument: 0 }
  function visit (node, parts) {
    assert.ok(Object.hasOwn(counts, node.type))
    counts[node.type]++
    const index = rows.length
    indices.set(JSON.stringify(parts), index)
    const row = { node, name: parts.at(-1), children: [] }
    rows.push(row)
    row.children = Object.entries(node.children || {}).map(([name, child]) => visit(child, [...parts, name]))
    return index
  }
  const rootIndex = visit(root, [])
  const nodes = rows.map(({ node, name, children }) => {
    const restricted = node.permissions?.type === 'minecraft:require'
    assert.ok(!node.permissions || restricted || node.permissions.type === 'minecraft:always_pass')
    const result = {
      flags: {
        unused: 0, restricted: Number(restricted), has_custom_suggestions: Number(!!node.custom_suggestion),
        has_redirect_node: Number(!!node.redirect), has_command: Number(!!node.executable),
        command_node_type: { root: 0, literal: 1, argument: 2 }[node.type]
      },
      children
    }
    if (node.redirect) {
      result.redirectNode = indices.get(JSON.stringify(node.redirect))
      assert.ok(Number.isInteger(result.redirectNode), 'missing redirect target')
    }
    if (node.type !== 'root') result.extraNodeData = { name }
    if (node.type === 'argument') {
      const extra = result.extraNodeData
      extra.parser = node.argument.type
      extra.properties = properties(node.argument, contexts)
      if (node.custom_suggestion) {
        const { type, values } = node.custom_suggestion
        extra.suggestionType = type === 'minecraft:literal' ? { type, literals: values } : { type }
      }
    }
    return result
  })
  return { params: { nodes, rootIndex }, counts }
}

// Void fields may be absent on input. Preserve values including BigInt during normalization.
function normalize (value) {
  if (Array.isArray(value)) return value.map(normalize)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).map(([k, v]) => [k, normalize(v)]))
  return value
}

function verify (folder, target = version) {
  const release = target === '26.4'
  assert.ok(release || target === version)
  const protocolNumber = release ? 778 : 1073742176
  const load = name => JSON.parse(fs.readFileSync(path.join(folder, name + '.json')))
  const md = data(target)
  assert.equal(md.version.version, protocolNumber)
  assert.equal(data(protocolNumber).version.minecraftVersion, target)
  assert.equal(md.version.dataVersion, release ? 5136 : 5134)
  assert.ok(md.supportFeature('acknowledgedLoginOptions'))
  const counts = verifyPackets(load('packets'), md.protocol)
  const registries = load('registries')
  const args = ids(registries, 'command_argument_type')
  const suggestions = ids(registries, 'command_suggestion_type')
  assert.deepEqual(defaults, { arguments: args, suggestions })
  const parserFields = md.protocol.types.command_node[1].find(f => f.name === 'extraNodeData').type[1].fields[2][1].find(f => f.name === 'properties').type[1].fields
  assert.deepEqual(Object.keys(parserFields).sort(), Object.keys(args).sort())
  const tree = commandTree(load('commands'), ids(registries, 'context_key_set'))
  const result = {}
  for (const state of ['configuration', 'play']) {
    const writer = mc.createSerializer({ state, isServer: true, version: target })
    const reader = mc.createDeserializer({ state, isServer: false, version: target })
    const bytes = writer.createPacketBuffer({ name: 'declare_commands', params: tree.params })
    const packet = reader.parsePacketBuffer(bytes)
    assert.equal(packet.metadata.size, bytes.length)
    assert.equal(packet.data.name, 'declare_commands')
    assert.deepEqual(normalize(packet.data.params), normalize(tree.params))
    assert.deepEqual(writer.createPacketBuffer(packet.data), bytes)
    result[state] = { bytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex') }
  }
  return { schema: target, reports: fs.realpathSync(folder), counts, nodes: tree.counts, arguments: Object.keys(args).length, suggestions: Object.keys(suggestions).length, roundTrips: result }
}
if (require.main === module) {
  const result = process.argv[2] === '--packet-list'
    ? verifyPackets(JSON.parse(fs.readFileSync(0)), data(process.argv[3] || version).protocol)
    : verify(process.argv[2], process.argv[3])
  console.log(JSON.stringify(result, null, 2))
}
module.exports = { verifyPackets, verify }
