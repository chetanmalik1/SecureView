import fs from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'
import { parseLogLine } from './parser.js'
import { insertLog, insertAlert, getStats, clearDatabase } from './db.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

export class LogStreamer {
  constructor(io, engine) {
    this.io = io
    this.detector = engine.bruteForceDetector
    this.portScanDetector = engine.portScanDetector
    this.eventQueue = engine.eventQueue
    this.invertedIndex = engine.invertedIndex
    this.alertHeap = engine.alertHeap
    this.ipTrie = engine.ipTrie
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
      .filter(l => l.length > 0 && !l.startsWith('#'))
  }

  getEngineMetrics() {
    const bfMetrics = this.detector.getMetrics()
    const psMetrics = this.portScanDetector.getMetrics()
    return {
      queueSize: this.eventQueue.size(),
      indexEntries: this.invertedIndex.getEntryCount(),
      heapSize: this.alertHeap.size(),
      trieEntries: this.ipTrie.size(),
      activeIPs: Math.max(bfMetrics.activeIPs, psMetrics.activeIPs),
      totalWindowEntries: bfMetrics.totalWindowEntries + psMetrics.totalWindowEntries
    }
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
        this.currentLineIndex = 0
      }

      const rawLine = this.lines[this.currentLineIndex++]
      const event = parseLogLine(rawLine)

      if (event) {
        // 1. Long-term persistent storage in SQLite
        insertLog(event)

        // 2. Push into custom fixed-capacity Queue, Inverted Index, and IP Trie
        this.eventQueue.enqueue(event)
        this.invertedIndex.addEvent(event)
        if (event.src_ip) this.ipTrie.insert(event.src_ip)
        if (event.dst_ip) this.ipTrie.insert(event.dst_ip)

        // 3. Data Structures Threat Detection (Brute-Force + Port Scan)
        const alertsToEmit = []
        const bfAlert = this.detector.processEvent(event)
        if (bfAlert) alertsToEmit.push(bfAlert)

        const psAlert = this.portScanDetector.processEvent(event)
        if (psAlert) alertsToEmit.push(psAlert)

        for (const alert of alertsToEmit) {
          insertAlert(alert)
          this.alertHeap.insert(alert)
          this.io.emit('new_alert', alert)
        }

        // 4. Push real-time event to connected frontend
        this.io.emit('new_event', event)

        // 5. Push updated metrics and DS engine state
        const dsMetrics = this.getEngineMetrics()
        const dbStats = getStats()

        this.io.emit('engine_update', {
          queueSize: dsMetrics.queueSize,
          indexEntries: dsMetrics.indexEntries,
          heapSize: dsMetrics.heapSize,
          windowEntries: dsMetrics.totalWindowEntries,
          activeIPs: dsMetrics.activeIPs,
          bruteForceCount: dbStats.bruteForceCount,
          portScanCount: dbStats.portScanCount,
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
    this.portScanDetector.reset()
    this.eventQueue.clear()
    this.invertedIndex.clear()
    this.alertHeap.clear()
    this.ipTrie.clear()
    clearDatabase()
    this.io.emit('stream_reset')
    this.io.emit('engine_update', {
      queueSize: 0,
      indexEntries: 0,
      heapSize: 0,
      windowEntries: 0,
      activeIPs: 0,
      bruteForceCount: 0,
      portScanCount: 0,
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
