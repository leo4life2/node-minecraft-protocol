'use strict'

const { ProtoDef, Serializer, FullPacketParser } = require('protodef')
const { ProtoDefCompiler } = require('protodef').Compiler

const nbt = require('prismarine-nbt')
const minecraft = require('../datatypes/minecraft')
const states = require('../states')
const merge = require('lodash.merge')

const minecraftData = require('minecraft-data')
const protocols = {}
const registryProtocols = new WeakMap()
const loginOptionsTypes = require('../datatypes/loginOptions')

function createProtocol (state, direction, version, customPackets, compiled = true, commandRegistries) {
  const key = `${state};${direction};${version}${compiled ? ';c' : ''}`
  let cache = protocols
  if (commandRegistries) {
    if (!registryProtocols.has(commandRegistries)) registryProtocols.set(commandRegistries, {})
    cache = registryProtocols.get(commandRegistries)
  }
  if (cache[key]) return cache[key]

  const mcData = minecraftData(version)
  const versionInfo = minecraftData.versionsByMinecraftVersion.pc[version]
  if (mcData === null) {
    throw new Error(`No data available for version ${version}`)
  } else if (versionInfo && versionInfo.version !== mcData.version.version) {
    // The protocol version returned by node-minecraft-data constructor does not match the data in minecraft-data's protocolVersions.json
    throw new Error(`Unsupported protocol version '${versionInfo.version}' (attempted to use '${mcData.version.version}' data); try updating your packages with 'npm update'`)
  }

  const mergedProtocol = merge(mcData.protocol, customPackets?.[mcData.version.majorVersion] ?? {})

  const commandDefaults = ['26.4-rc-1', '26.4'].includes(mcData.version.minecraftVersion) ? require('../datatypes/commandRegistries264.json') : undefined
  const connectionTypes = mcData.supportFeature('acknowledgedLoginOptions') ? loginOptionsTypes(commandRegistries, commandDefaults) : null
  if (compiled) {
    const compiler = new ProtoDefCompiler()
    compiler.addTypes(require('../datatypes/compiler-minecraft'))
    if (connectionTypes) {
      const extra = { Read: {}, Write: {}, SizeOf: {} }
      for (const [name, [read, write, sizeOf]] of Object.entries(connectionTypes)) {
        extra.Read[name] = ['native', read]
        extra.Write[name] = ['native', write]
        extra.SizeOf[name] = ['native', sizeOf]
      }
      compiler.addTypes(extra)
    }
    compiler.addProtocol(mergedProtocol, [state, direction])
    nbt.addTypesToCompiler('big', compiler)
    const proto = compiler.compileProtoDefSync()
    cache[key] = proto
    return proto
  }

  const proto = new ProtoDef(false)
  proto.addTypes(minecraft)
  if (connectionTypes) proto.addTypes(connectionTypes)
  proto.addProtocol(mergedProtocol, [state, direction])
  if (connectionTypes) nbt.addTypesToInterpreter('big', proto)
  else nbt.addTypesToInterperter('big', proto)
  cache[key] = proto
  return proto
}

function createSerializer ({ state = states.HANDSHAKING, isServer = false, version, customPackets, compiled = true, commandRegistries } = {}) {
  return new Serializer(createProtocol(state, !isServer ? 'toServer' : 'toClient', version, customPackets, compiled, commandRegistries), 'packet')
}

function createDeserializer ({ state = states.HANDSHAKING, isServer = false, version, customPackets, compiled = true, commandRegistries, noErrorLogging = false } = {}) {
  return new FullPacketParser(createProtocol(state, isServer ? 'toServer' : 'toClient', version, customPackets, compiled, commandRegistries), 'packet', noErrorLogging)
}

module.exports = {
  createSerializer,
  createDeserializer
}
