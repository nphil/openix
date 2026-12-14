// Start with serve.py. Never share this broker with another MQTT client.
import { Aedes } from 'aedes'
import { mkdirSync, readFileSync, statSync, unlinkSync } from 'node:fs'
import { createServer, isIPv4 } from 'node:net'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { createServer as tlsServer } from 'node:tls'

const [bind, peer, order] = process.argv.slice(2)
if (!order || ![bind, peer].every(ip => isIPv4(ip) && ip !== '0.0.0.0') || bind === peer) {
  throw Error('Set distinct listener and purifier IPv4 addresses and the certificate directory')
}
process.umask(0o077)
const dir = join(homedir(), '.local/share/openix')
mkdirSync(dir, { recursive: true })
const info = statSync(dir)
if (info.uid !== process.getuid() || info.mode & 0o077) throw Error('Use an owner-only Openix directory (0700)')
const socketPath = join(dir, 'control.sock')
const log = (...args) => console.log(new Date().toISOString(), ...args)
const commands = {
  on: ['A02', '1'], off: ['A02', '0'], auto: ['A03', '01'], manual: ['A03', '02'],
  low: ['A04', '01'], medium: ['A04', '02'], high: ['A04', '03'], turbo: ['A04', '05'],
  sleep: ['A04', '06'], plasmaon: ['A07', '1'], plasmaoff: ['A07', '0'],
}
const readings = { A21: 'filterHours', P01: 'ratedHours', S07: 'airQualityLevel', S08: 'airRaw', S14: 'lightRaw' }
const broker = await Aedes.createBroker({
  maximumPacketSize: 65536, maxSubscriptions: 1, pendingSessionsLimit: 1, connectTimeout: 12000,
  authorizeSubscribe(client, sub, done) {
    done(null, /^Winix\/Control\/[^/+#]+\/C545\/[^/+#]+$/.test(sub.topic) ? sub : null)
  },
})
let session, pending
function finish(message) {
  if (!pending) return
  clearTimeout(pending.timer)
  pending.reply.end(message + '\n')
  pending = null
}
broker.on('subscribe', (subs, client) => {
  const topic = subs[0]?.topic
  if (!client || !topic) return
  finish('Session changed; command not confirmed')
  session = { client, topic, state: {} }
  log('C545 subscribed')
})
broker.on('clientDisconnect', client => {
  if (session?.client !== client) return
  session = null
  finish('Device disconnected; command not confirmed')
  log('C545 disconnected')
})
broker.on('publish', (packet, client) => {
  if (!client || session?.client !== client) return
  let data
  try { data = JSON.parse(packet.payload.toString('utf8')) } catch { return }
  const { header, values } = data ?? {}
  if (values?.modelId !== 'C545' || !header?.deviceId || !values.deviceGroup) return
  const suffix = `${values.deviceGroup}/C545/${header.deviceId}`
  if (session.topic !== `Winix/Control/${suffix}`) return
  if (packet.topic === `Winix/Conn/${suffix}` && values.apiNo === 'A100') {
    session.identity = { deviceId: header.deviceId, deviceGroup: values.deviceGroup }
    log('C545 ready')
    return
  }
  if (packet.topic !== `Winix/Event/${suffix}` || !values.attributes) return
  const a = values.attributes
  const state = session.state
  if (values.apiNo === 'A240' && /^\d+$/.test(a.P01)) state.ratedHours = Number(a.P01)
  if (values.apiNo !== 'A210') return
  session.identity = { deviceId: header.deviceId, deviceGroup: values.deviceGroup }
  state.reported = new Date().toISOString()
  for (const [key, label] of Object.entries(readings)) {
    if (/^\d{1,8}$/.test(a[key])) state[label] = Number(a[key])
  }
  for (const [key, label] of [['A02', 'power'], ['A03', 'mode'], ['A04', 'fan'], ['A07', 'plasma']]) {
    state[label] = Object.keys(commands).find(name => commands[name][0] === key && commands[name][1] === a[key]) ?? 'unknown'
  }
  if (a.A02 === '0') state.fan = 'off'
  log('C545 state', JSON.stringify(state))
  if (pending && a[pending.key] === pending.value) finish(`OK ${JSON.stringify(state)}`)
})

function operate(reply, name) {
  if (name === 'help') return reply.end(`OK status ${Object.keys(commands).join(' ')}\n`)
  if (!session?.identity) return reply.end('No connected C545 ready\n')
  if (name === 'status') {
    return reply.end(session.state.reported ? `OK ${JSON.stringify(session.state)}\n` : 'Connected; waiting for a state report\n')
  }
  if (!Object.hasOwn(commands, name)) return reply.end('Unknown command; use help\n')
  if (pending) return reply.end('Another command is awaiting confirmation\n')
  const [key, value] = commands[name]
  const { deviceId, deviceGroup } = session.identity
  const payload = Buffer.from(JSON.stringify({
    header: { deviceId, sndDate: new Date().toISOString().replace(/\D/g, '') },
    values: { apiNo: 'A211', apiGroup: '001', deviceGroup, modelId: 'C545', attributes: { [key]: value } },
  }))
  const timer = setTimeout(() => finish('No matching device report within 5 s; check status'), 5000)
  pending = { key, value, reply, timer }
  broker.publish({ topic: session.topic, payload, qos: 1, retain: false }, error => {
    if (error && pending?.reply === reply) finish('Local publish failed')
  })
}
const controls = createServer(socket => {
  socket.setTimeout(6500, () => socket.destroy())
  socket.on('error', () => socket.destroy())
  let line = ''
  socket.on('data', function receive(chunk) {
    line += chunk.toString('ascii')
    if (line.length > 32) return socket.destroy()
    if (!line.includes('\n')) return
    socket.off('data', receive)
    operate(socket, line.trim().toLowerCase())
  })
})
const tls = tlsServer({
  key: readFileSync(join(order, 'server.key')), cert: readFileSync(join(order, 'fullchain.pem')),
  minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: 'AES128-SHA256:AES256-SHA256', handshakeTimeout: 12000,
}, socket => broker.handle(socket))
tls.on('tlsClientError', error => log('TLS failed', error.code))
const listener = createServer(socket => {
  if (socket.remoteAddress !== peer) return socket.destroy()
  tls.emit('connection', socket)
})
listener.maxConnections = 3
listener.listen(8883, bind, () => {
  // Only remove a stale socket after claiming the single listener port.
  if (statSync(socketPath, { throwIfNoEntry: false })?.isSocket()) unlinkSync(socketPath)
  controls.listen(socketPath, () => log('Openix LAN ready'))
})
