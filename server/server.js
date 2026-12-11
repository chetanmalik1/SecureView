import express from 'express'
import http from 'http'
import { Server } from 'socket.io'
import cors from 'cors'
import { BruteForceDetector } from './engine/BruteForceDetector.js'
import { PortScanDetector } from './engine/PortScanDetector.js'
import { EventQueue } from './engine/EventQueue.js'
import { InvertedIndex } from './engine/InvertedIndex.js'
import { MinHeap } from './engine/MinHeap.js'
import { Trie } from './engine/Trie.js'
import { LogStreamer } from './streamer.js'
import { getLogs, getAlerts, getStats } from './db.js'

const app = express()
const server = http.createServer(app)

const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
})

app.use(cors())
app.use(express.json())

const bruteForceDetector = new BruteForceDetector({
  windowMs: 15 * 1000,
  threshold: 5,
  cooldownMs: 10 * 1000
})

const portScanDetector = new PortScanDetector({
  windowMs: 15 * 1000,
  portThreshold: 5,
  cooldownMs: 10 * 1000
})

const eventQueue = new EventQueue(1024)
const invertedIndex = new InvertedIndex()
const alertHeap = new MinHeap()
const ipTrie = new Trie()

// Warm up in-memory data structures from persisted SQLite logs/alerts
const existingLogs = getLogs(1024).reverse()
for (const log of existingLogs) {
  eventQueue.enqueue(log)
  invertedIndex.addEvent(log)
  if (log.src_ip) ipTrie.insert(log.src_ip)
  if (log.dst_ip) ipTrie.insert(log.dst_ip)
}
const existingAlerts = getAlerts(50)
for (const al of existingAlerts) {
  alertHeap.insert(al)
}

const streamer = new LogStreamer(io, {
  bruteForceDetector,
  portScanDetector,
  eventQueue,
  invertedIndex,
  alertHeap,
  ipTrie
})

// REST API endpoints
app.get('/api/status', (req, res) => {
  res.json({
    streamer: streamer.getStatus(),
    detector: streamer.getEngineMetrics(),
    stats: getStats()
  })
})

app.get('/api/logs', (req, res) => {
  const limit = req.query.limit ? parseInt(req.query.limit, 10) : 100
  res.json(getLogs(limit))
})

app.get('/api/alerts', (req, res) => {
  const limit = req.query.limit ? parseInt(req.query.limit, 10) : 50
  res.json(getAlerts(limit))
})

app.get('/api/stats', (req, res) => {
  res.json(getStats())
})

app.get('/api/search', (req, res) => {
  const q = (req.query.q || '').trim()
  if (!q) {
    return res.json({ ips: [], events: eventQueue.toArray().reverse() })
  }
  const matchedIps = ipTrie.getAllWithPrefix(q)
  const matchedEvents = []
  if (matchedIps.length > 0) {
    for (const ip of matchedIps) {
      matchedEvents.push(...invertedIndex.searchByIP(ip))
    }
  } else {
    matchedEvents.push(...invertedIndex.search(q))
  }
  res.json({ ips: matchedIps, events: matchedEvents })
})

app.post('/api/stream/start', (req, res) => {
  streamer.start(350)
  res.json({ success: true, message: 'Stream started' })
})

app.post('/api/stream/stop', (req, res) => {
  streamer.stop()
  res.json({ success: true, message: 'Stream stopped' })
})

app.post('/api/stream/reset', (req, res) => {
  streamer.reset()
  res.json({ success: true, message: 'Database and stream reset' })
})

// Socket.IO event handling
io.on('connection', (socket) => {
  socket.emit('initial_state', {
    logs: getLogs(50),
    alerts: alertHeap.size() > 0 ? alertHeap.toArray().slice(0, 20) : getAlerts(20),
    stats: getStats(),
    dsMetrics: streamer.getEngineMetrics(),
    streamStatus: streamer.getStatus()
  })

  socket.on('start_stream', () => {
    streamer.start(350)
  })

  socket.on('stop_stream', () => {
    streamer.stop()
  })

  socket.on('reset_stream', () => {
    streamer.reset()
  })
})

const PORT = process.env.PORT || 3001
server.listen(PORT, () => {
  console.log(`[SecureView Backend] SIEM Server running on http://localhost:${PORT}`)
})
