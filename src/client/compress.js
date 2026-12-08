module.exports = function (client, options) {
  client.once('setup_compression', ({ threshold }) => {
    if (!require('minecraft-data')(client.version).supportFeature('acknowledgedLoginOptions')) return
    if (threshold < 0) throw new RangeError('Invalid staged compression threshold')
    client.pendingCompression = threshold
  })
  client.once('compress', onCompressionRequest)
  client.on('set_compression', onCompressionRequest)

  function onCompressionRequest (packet) {
    client.compressionThreshold = packet.threshold
  }
  // TODO: refactor with transforms/compression.js -- enable it here
}
