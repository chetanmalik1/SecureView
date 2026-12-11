import express from 'express'
import http from 'http'
import { Server } from 'socket.io'
import cors from 'cors'
import { BruteForceDetector } from './engine/BruteForceDetector.js'
import { LogStreamer } from './streamer.js'
import { getLogs, getAlerts, getStats, clearDatabase } from './db.js'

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

const detector = new BruteForceDetector({
  windowMs: 15 * 1000, // 15s sliding window
  threshold: 5,        // 5 blocked/auth attempts trigger brute force
  cooldownMs: 10 * 1000
})

const streamer = new LogStreamer(io, detector)

// REST API endpoints
app.get('/api/status', (req, res) => {
  res.json({
    streamer: streamer.getStatus(),
    detector: detector.getMetrics(),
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
  // Send initial data to newly connected client
  socket.emit('initial_state', {
    logs: getLogs(50),
    alerts: getAlerts(20),
    stats: getStats(),
    dsMetrics: detector.getMetrics(),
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
