'use strict'
/* eslint-env mocha */

const assert = require('node:assert/strict')
const { createHash } = require('node:crypto')
const dial = require('./common/addressDial')

const edge = 'edge.example.invalid'
const origin = edge + '?_o=play.example.invalid%3A25565'
const statusDigest = 'fd0cf5d020dc2485a49441569447756268744997e5c81556dd6750766a22c2dd'
const helloDigest = '7ec80f82ecb732a96ab6818f7bf6d66620307ebcbb453c2c335739749ed33a00'
const legacy = [
  ['1.21.1', 'b02898e7abbd2119e6d3d270ce1fbed7ae7be7bf768a037e95eb1780c4c2caea'],
  ['26.3', '67d70e23cbd66afe0b3bbb546e1cd3f0a6a60a54690a17aaeaa2115fadc9100f']
]
const digest = packet => createHash('sha256').update(Buffer.from(packet.hex, 'hex')).digest('hex')

describe('the typed address in the intention', () => {
  for (const road of ['detect', 'default', 'caller']) {
    it('keeps the 26.4 address through the ' + road + ' dial', async () => {
      const { intention, hello, status, targets, lookups } = await dial(road, '26.4')
      assert.deepEqual(lookups, ['_minecraft._tcp.play.example.invalid'])
      assert.deepEqual(targets, Array(road === 'detect' ? 2 : 1).fill([edge, 25570]))
      if (road === 'detect') assert.equal(digest(status), statusDigest)
      assert.deepEqual(intention.params, { protocolVersion: 778, serverHost: origin, serverPort: 25570, nextState: 2 })
      assert.equal(hello.name, 'login_start')
      assert.deepEqual(hello.params, { username: 'Maple', playerUUID: 'd6bc7dd6-eff4-3ef9-9e44-2af26c2b6ba2' })
    })
    for (const [version, expected] of legacy) {
      it('keeps the ' + version + ' frames on the ' + road + ' dial', async () => {
        const { intention, hello, status } = await dial(road, version)
        assert.equal(digest(intention), expected)
        assert.equal(digest(hello), helloDigest)
        if (road === 'detect') assert.equal(digest(status), statusDigest)
      })
    }
  }

  it('releases the typed pair when the client departs', () => {
    const client = require('..').createClient({ version: '26.4', username: 'Hazel', host: 'play.example.invalid', connect () {} })
    assert.equal(client.typedAddress, 'play.example.invalid:25565')
    client.emit('end')
    assert.equal(client.typedAddress, undefined)
  })

  it('writes the redirected origin for a 26.4 status request', async () => {
    const { status } = await dial('status', '26.4')
    assert.deepEqual(status.params, { protocolVersion: 778, serverHost: origin, serverPort: 25570, nextState: 1 })
  })

  it('skips SRV on a nondefault port and drops a supplied origin on an equal pair', async () => {
    const result = await dial('default', '26.4', { host: 'play.example.invalid?_o=ignored&room=oak', port: 25571 })
    assert.deepEqual(result.lookups, [])
    assert.deepEqual(result.targets, [['play.example.invalid', 25571]])
    assert.equal(result.intention.params.serverHost, 'play.example.invalid?room=oak')
  })

  for (const host of ['192.0.2.1', '2001:db8::1', 'localhost']) {
    it('dials ' + host + ' on the default port without an SRV lookup', async () => {
      const result = await dial('default', '26.4', { host })
      assert.deepEqual(result.lookups, [])
      assert.deepEqual(result.targets, [[host, 25565]])
      assert.ok(!result.intention.params.serverHost.includes('_o='))
    })
  }

  it('keeps other properties, replaces a supplied origin, and starts a later client fresh', async () => {
    const first = await dial('caller', '26.4', { host: 'lobby@play.example.invalid?_o=ignored', connectionProperties: { label: 'oak + pine' } })
    assert.equal(first.intention.params.serverHost, edge + '?label=oak+%2B+pine&_id=lobby&_o=play.example.invalid%3A25565')
    const next = await dial('caller', '26.4', { host: 'next.example.invalid' })
    assert.equal(next.intention.params.serverHost, edge + '?_o=next.example.invalid%3A25565')
  })
})
