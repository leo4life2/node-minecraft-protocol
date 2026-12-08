const states = require('../states')
const { parseAddress } = require('../datatypes/connectionAddress')

module.exports = function (client, server, { version, fallbackVersion, allowedConnectionIds = [], acceptTransfers = false }) {
  client.once('set_protocol', onHandshake)

  function onHandshake (packet) {
    client.serverHost = packet.serverHost
    client.serverPort = packet.serverPort
    client.protocolVersion = packet.protocolVersion

    const usesProperties = version === false
      ? require('minecraft-data')(packet.protocolVersion)?.supportFeature('acknowledgedLoginOptions')
      : client._supportFeature('acknowledgedLoginOptions')
    if (usesProperties) {
      const { host, properties } = parseAddress(packet.serverHost)
      client.serverHost = host
      client.connectionProperties = properties
      client.isTransfer = packet.nextState === 3
      if (allowedConnectionIds.length && !allowedConnectionIds.includes(properties._id)) return client.end()
      if (packet.nextState === 3 && !acceptTransfers) return client.end()
    }

    if (version === false) {
      const mcData = require('minecraft-data')(client.protocolVersion)
      if (mcData) {
        client.version = client.protocolVersion
        client._supportFeature = mcData.supportFeature
        client._hasBundlePacket = mcData.supportFeature('hasBundlePacket')
      } else {
        let fallback
        if (fallbackVersion !== undefined) {
          fallback = require('minecraft-data')(fallbackVersion)
        }
        if (fallback) {
          client.version = fallback.version.version
          client._supportFeature = fallback.supportFeature
          client._hasBundlePacket = fallback.supportFeature('hasBundlePacket')
        } else {
          client.end('Protocol version ' + client.protocolVersion + ' is not supported')
        }
      }
    } else if (client.protocolVersion !== server.mcversion.version && packet.nextState !== 1) {
      client.end('Wrong protocol version, expected: ' + server.mcversion.version + ' and you are using: ' + client.protocolVersion)
    }

    if (packet.nextState === 1) {
      client.state = states.STATUS
    } else if (packet.nextState === 2 || (usesProperties && packet.nextState === 3)) {
      client.state = states.LOGIN
    }
  }
}
