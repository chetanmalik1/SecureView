/* Aditya: Ek IP se alag-alag ports par rapid scan pakadne ke liye sliding-window port scan detector */
import { SlidingWindowDeque } from './SlidingWindowDeque.js'

export class PortScanDetector {
  constructor(options = {}) {
    this.windowMs = options.windowMs || 15 * 1000
    this.portThreshold = options.portThreshold || 5
    this.cooldownMs = options.cooldownMs || 10 * 1000
    this.ipWindows = new Map()
    this.lastAlertTime = new Map()
    this.totalDetections = 0
  }

  processEvent(event) {
    if (!event || !event.src_ip || !event.port) return null

    const ip = event.src_ip
    const port = Number(event.port)
    if (!port) return null

    const eventTime = event.timestamp ? new Date(event.timestamp).getTime() : Date.now()
    const validTime = isNaN(eventTime) ? Date.now() : eventTime

    if (!this.ipWindows.has(ip)) {
      this.ipWindows.set(ip, new SlidingWindowDeque())
    }
    const deque = this.ipWindows.get(ip)

    deque.push({
      time: validTime,
      port,
      protocol: event.protocol
    })

    const cutoff = validTime - this.windowMs
    while (!deque.isEmpty() && deque.peekFront().time < cutoff) {
      deque.popFront()
    }

    const distinctPorts = new Set()
    for (const entry of deque.toArray()) {
      distinctPorts.add(entry.port)
    }

    if (distinctPorts.size >= this.portThreshold) {
      const lastAlert = this.lastAlertTime.get(ip) || 0
      if (validTime - lastAlert >= this.cooldownMs) {
        this.lastAlertTime.set(ip, validTime)
        this.totalDetections++

        return {
          type: 'PORT_SCAN',
          severity: 'HIGH',
          src_ip: ip,
          target_port: port,
          protocol: event.protocol,
          count: distinctPorts.size,
          window_seconds: this.windowMs / 1000,
          timestamp: new Date(validTime).toISOString(),
          message: `Port scan detected from ${ip} probing ${distinctPorts.size} distinct ports in ${this.windowMs / 1000}s`
        }
      }
    }

    return null
  }

  getMetrics() {
    let totalEntries = 0
    for (const deque of this.ipWindows.values()) {
      totalEntries += deque.size()
    }
    return {
      activeIPs: this.ipWindows.size,
      totalWindowEntries: totalEntries,
      totalDetections: this.totalDetections
    }
  }

  reset() {
    this.ipWindows.clear()
    this.lastAlertTime.clear()
    this.totalDetections = 0
  }
}

