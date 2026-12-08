'use strict'

const net = require('node:net')

function intentionVersion (options) {
  if (options.version) return options.version
  // Before discovery, explicit connection properties need a status intention
  // which supports them. Ordinary automatic discovery uses the stable version.
  if (options.connectionProperties || /[?@]/.test(options.host || '')) return '26.4'
  return require('../version').defaultVersion
}

function parseAddress (value) {
  const separator = value.indexOf('?')
  if (separator < 0) return { host: value, properties: {} }
  return {
    host: value.slice(0, separator),
    properties: Object.fromEntries(new URLSearchParams(value.slice(separator + 1)))
  }
}

function prepareAddress (options) {
  const address = parseAddress(options.host)
  const incoming = options.connectionProperties
  const properties = Array.isArray(incoming) ? Object.fromEntries(incoming.map(({ key, value }) => [key, value])) : incoming
  const props = { ...address.properties, ...properties }
  const at = address.host.indexOf('@')
  if (at >= 0) {
    props._id = address.host.slice(0, at)
    address.host = address.host.slice(at + 1)
  }
  options.host = address.host
  options.connectionProperties = props
}

function intentionHost (host, options, typedAddress = options.originalAddress) {
  const address = parseAddress(host)
  const query = new URLSearchParams({ ...address.properties, ...options.connectionProperties })
  query.delete('_o')
  if (typedAddress && typedAddress !== `${options.host}:${options.port}`) query.set('_o', typedAddress)
  const suffix = query.toString()
  return suffix ? address.host + '?' + suffix : address.host
}

function originalAddress (host, port) {
  return (net.isIPv6(host) ? '[' + host + ']' : host) + ':' + port
}

module.exports = { intentionVersion, parseAddress, prepareAddress, intentionHost, originalAddress }
