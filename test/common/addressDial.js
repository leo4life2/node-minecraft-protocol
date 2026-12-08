'use strict'

const assert = require('node:assert/strict')
const dns = require('node:dns')
const net = require('node:net')
const { duplexPair } = require('node:stream')
const mc = require('../..')
const tcpDns = require('../../src/client/tcp_dns')

function packets (chunks, version, states) {
  let bytes = Buffer.concat(chunks)
  return states.map(state => {
    // These small fixture packets have a one-byte frame length.
    const size = bytes[0]
    assert.ok(size < 128 && bytes.length > size)
    const frame = bytes.subarray(0, size + 1)
    bytes = bytes.subarray(frame.length)
    const { data, metadata } = mc.createDeserializer({ version, state, isServer: true }).parsePacketBuffer(frame.subarray(1))
    assert.equal(metadata.size, size)
    return { hex: frame.toString('hex'), ...data }
  })
}

async function dial (road, version, settings = {}) {
  const options = { username: 'Maple', auth: 'offline', version, host: 'play.example.invalid', port: 25565, ...settings }
  const detecting = road === 'detect'
  const statusOnly = road === 'status'
  const statusVersion = detecting ? '26.3' : version
  const sockets = []
  const lookups = []
  const resolveSrv = dns.resolveSrv
  const connect = net.connect
  try {
    dns.resolveSrv = (name, cb) => {
      lookups.push(name)
      queueMicrotask(() => cb(null, [{ name: 'edge.example.invalid', port: 25570 }]))
    }
    net.connect = (port, host) => {
      const [local, peer] = duplexPair()
      const chunks = []
      sockets.push({ local, peer, chunks, host, port })
      peer.on('data', chunk => chunks.push(chunk))
      queueMicrotask(() => {
        local.emit('connect')
        if ((detecting || statusOnly) && sockets[0].local === local) {
          const writer = mc.createSerializer({ version: statusVersion, state: 'status', isServer: true })
          const response = JSON.stringify({ version: { name: version, protocol: require('minecraft-data')(version).version.version } })
          for (const packet of [{ name: 'server_info', params: { response } }, { name: 'ping', params: { time: [0, 0] } }]) {
            const body = writer.createPacketBuffer(packet)
            assert.ok(body.length < 128)
            peer.write(Buffer.concat([Buffer.from([body.length]), body]))
          }
        }
      })
      return local
    }

    if (detecting) {
      options.version = false
      // The app defers login until discovery and borrows the default dial on these same options.
      options.connect = function gate (connection) {
        function borrow () {
          delete options.connect
          tcpDns(connection, options)
          const dial = options.connect
          options.connect = gate
          dial(connection)
        }
        if (connection.username) connection.once('connect_allowed', borrow)
        else borrow()
      }
    } else if (road === 'caller') {
      options.connect = connection => {
        dns.resolveSrv('_minecraft._tcp.' + options.host, (err, [target]) => {
          assert.ifError(err)
          options.host = target.name
          options.port = target.port
          connection.setSocket(net.connect(options.port, options.host))
        })
      }
    }

    if (statusOnly) await mc.ping(options)
    else mc.createClient(options)
    await new Promise(resolve => setImmediate(resolve))
    const result = { lookups, targets: sockets.map(({ host, port }) => [host, port]) }
    if (detecting || statusOnly) result.status = packets(sockets[0].chunks, statusVersion, ['handshaking'])[0]
    if (!statusOnly) {
      const socket = sockets[detecting ? 1 : 0]
      ;[result.intention, result.hello] = packets(socket.chunks, version, ['handshaking', 'login'])
    }
    return result
  } finally {
    net.connect = connect
    dns.resolveSrv = resolveSrv
    for (const { local, peer } of sockets) {
      local.destroy()
      peer.destroy()
    }
  }
}

module.exports = dial
