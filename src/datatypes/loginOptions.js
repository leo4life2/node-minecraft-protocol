'use strict'

const { types, utils: { PartialReadError } } = require('protodef')
const [readInt, writeInt, sizeInt] = types.varint

function count (maximum) {
  function check (value) {
    if (!Number.isInteger(value) || value < 0 || value > maximum) throw new RangeError('Count outside packet limits')
    return value
  }
  return [
    (buffer, offset) => {
      const field = readInt(buffer, offset)
      check(field.value)
      return field
    },
    (value, buffer, offset) => writeInt(check(value), buffer, offset),
    value => sizeInt(check(value))
  ]
}

function string (maximum) {
  const [readLength, writeLength, sizeLength] = count(maximum * 3)
  function length (value) {
    if (typeof value !== 'string' || value.length > maximum) throw new RangeError('String outside packet limits')
    return Buffer.byteLength(value)
  }
  return [
    (buffer, offset) => {
      const prefix = readLength(buffer, offset)
      const start = offset + prefix.size
      if (start + prefix.value > buffer.length) throw new PartialReadError('Truncated string')
      const value = buffer.toString('utf8', start, start + prefix.value)
      length(value)
      return { value, size: prefix.size + prefix.value }
    },
    (value, buffer, offset) => {
      const size = length(value)
      const start = writeLength(size, buffer, offset)
      return start + buffer.write(value, start)
    },
    value => {
      const size = length(value)
      return sizeLength(size) + size
    }
  ]
}

function digestSize (value) {
  if (!Buffer.isBuffer(value) || value.length !== 32) throw new RangeError('Expected a 32-byte integrity digest')
  return 32
}

function commandType (registries, field, label, defaults) {
  let entries
  let names = new Map()
  let ids = new Map()
  function lookup (byName, value) {
    const current = registries[field] ?? defaults?.[field]
    if (current !== entries) {
      const nextNames = new Map()
      const nextIds = new Map()
      for (const [name, id] of Object.entries(current || {})) {
        if (!Number.isInteger(id) || id < 0 || id > 0x7fffffff || nextNames.has(id)) throw new Error('Invalid ' + label + ' registry')
        nextNames.set(id, name)
        nextIds.set(name, id)
      }
      entries = current
      names = nextNames
      ids = nextIds
    }
    const map = byName ? ids : names
    if (!map.has(value)) throw new Error('Unknown ' + label + ' in the supplied command registry')
    return map.get(value)
  }
  return [
    (buffer, offset) => {
      const field = readInt(buffer, offset)
      return { value: lookup(false, field.value), size: field.size }
    },
    (value, buffer, offset) => writeInt(lookup(true, value), buffer, offset),
    value => sizeInt(lookup(true, value))
  ]
}

function unknownArgument () { throw new Error('Missing command argument properties codec') }

module.exports = function loginOptionsTypes (registries = {}, defaults) {
  return {
    intentionHost: string(1024),
    keyServerId: string(20),
    keyLength: count(384),
    integrityDigest: [
      (buffer, offset) => {
        if (offset + 32 > buffer.length) throw new PartialReadError('Truncated integrity digest')
        return { value: buffer.subarray(offset, offset + 32), size: 32 }
      },
      (value, buffer, offset) => {
        digestSize(value)
        return offset + value.copy(buffer, offset)
      },
      digestSize
    ],
    modCount: count(8192),
    propertyCount: count(32),
    modPropertyValue: string(128),
    commandArgument: commandType(registries, 'arguments', 'argument type', defaults),
    commandSuggestion: commandType(registries, 'suggestions', 'suggestion type', defaults),
    unknownArgumentProperties: [unknownArgument, unknownArgument, unknownArgument]
  }
}
