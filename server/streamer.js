import fs from 'fs'
import readline from 'readline'
import path from 'path'
import { fileURLToPath } from 'url'
import { parseLogLine } from './parser.js'
import { insertLog, insertAlert, getStats, clearDatabase } from './db.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

export class LogStreamer {
  constructor(io, detector) {
    this.io = io
    this.detector = detector
    this.isStreaming = false
    this.timer = null
    this.currentLineIndex = 0
    this.lines = []
    this.logFilePath = path.resolve(__dirname, '../logs/demo_firewall.log')
  }

  loadLogFile() {
    if (!fs.existsSync(this.logFilePath)) {
      console.warn(`Demo log file not found at ${this.logFilePath}`)
      this.lines = []
      return
    }

    const content = fs.readFileSync(this.logFilePath, 'utf-8')
    this.lines = content
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 0)
  }

  start(intervalMs = 300) {
    if (this.isStreaming) return

    this.loadLogFile()
    if (this.lines.length === 0) {
      console.warn('No log lines found in demo log file.')
      return
    }

    this.isStreaming = true
    this.io.emit('stream_status', { isStreaming: true, source: 'demo_firewall.log' })

    const processNext = () => {
      if (!this.isStreaming) return

      if (this.currentLineIndex >= this.lines.length) {
        // Reset to beginning to continuously stream if demo loops, or stop
        this.currentLineIndex = 0
      }

      const rawLine = this.lines[this.currentLineIndex++]
      const event = parseLogLine(rawLine)

      if (event) {
        // 1. Long-term persistent storage in SQLite
        insertLog(event)

        // 2. Data Structures Threat Detection (Sliding-Window Deque)
        const alert = this.detector.processEvent(event)

        if (alert) {
          insertAlert(alert)
          this.io.emit('new_alert', alert)
        }

        // 3. Push real-time event to connected frontend
        this.io.emit('new_event', event)

        // 4. Push updated metrics and DS engine state
        const dsMetrics = this.detector.getMetrics()
        const dbStats = getStats()

        this.io.emit('engine_update', {
          windowEntries: dsMetrics.totalWindowEntries,
          activeIPs: dsMetrics.activeIPs,
          bruteForceCount: dbStats.bruteForceCount,
          totalEvents: dbStats.totalLogs
        })
      }

      this.timer = setTimeout(processNext, intervalMs)
    }

    processNext()
  }

  stop() {
    this.isStreaming = false
    if (this.timer) {
      clearTimeout(this.timer)
      this.timer = null
    }
    this.io.emit('stream_status', { isStreaming: false, source: 'demo_firewall.log' })
  }

  reset() {
    this.stop()
    this.currentLineIndex = 0
    this.detector.reset()
    clearDatabase()
    this.io.emit('stream_reset')
    this.io.emit('engine_update', {
      windowEntries: 0,
      activeIPs: 0,
      bruteForceCount: 0,
      totalEvents: 0
    })
  }

  getStatus() {
    return {
      isStreaming: this.isStreaming,
      currentLine: this.currentLineIndex,
      totalLines: this.lines.length,
      source: 'demo_firewall.log'
    }
  }
}
