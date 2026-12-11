import { SlidingWindowDeque } from './SlidingWindowDeque.js'

/**
 * BruteForceDetector
 * Implements sliding-window anomaly detection using custom Deques and a Hash Map.
 *
 * Algorithm:
 * - Maintains a Map<IP, SlidingWindowDeque> of connection attempts.
 * - When an event arrives with 'deny' or targeting authentication/management services (SSH: 22, RDP: 3389, Telnet: 23, FTP: 21):
 *   1. Push event timestamp into the IP's deque.
 *   2. Slide window: popFront() any timestamps older than (now - windowMs).
 *   3. If deque.size >= threshold (e.g., 5 attempts in 15 seconds), trigger a Brute-Force Alert.
 *   4. Apply an alert cooldown to prevent notification fatigue while still tracking counts.
 */
export class BruteForceDetector {
  constructor(options = {}) {
    this.windowMs = options.windowMs || 15 * 1000 // 15-second sliding window
    this.threshold = options.threshold || 5 // 5 failed/blocked attempts in window
    this.cooldownMs = options.cooldownMs || 10 * 1000 // 10-second alert cooldown per IP

    // Hash Map: IP -> SlidingWindowDeque
    this.ipWindows = new Map()

    // Hash Map: IP -> Last Alert Timestamp
    this.lastAlertTime = new Map()

    // Statistics
    this.totalDetections = 0
  }

  /**
   * Process a normalized firewall event
   * @param {Object} event - { timestamp, src_ip, dst_ip, port, protocol, action, bytes }
   * @returns {Object|null} Alert object if brute force detected, null otherwise
   */
  processEvent(event) {
    if (!event || !event.src_ip) return null

    // Brute force typically targets auth services or shows up as repeated blocked/denied packets
    const sensitivePorts = [21, 22, 23, 80, 443, 3389, 8080]
    const isDeny = event.action?.toLowerCase() === 'deny' || event.action?.toLowerCase() === 'block'
    const isSensitive = sensitivePorts.includes(Number(event.port))

    // Only inspect denied connections or sensitive port hits
    if (!isDeny && !isSensitive) {
      return null
    }

    const ip = event.src_ip
    const eventTime = event.timestamp ? new Date(event.timestamp).getTime() : Date.now()
    const validTime = isNaN(eventTime) ? Date.now() : eventTime

    // Retrieve or initialize the sliding-window deque for this IP
    if (!this.ipWindows.has(ip)) {
      this.ipWindows.set(ip, new SlidingWindowDeque())
    }
    const deque = this.ipWindows.get(ip)

    // 1. Enqueue the current attempt (O(1))
    deque.push({
      time: validTime,
      port: event.port,
      protocol: event.protocol,
      action: event.action
    })

    // 2. Slide the window: evict attempts older than the window boundary (O(k))
    const cutoff = validTime - this.windowMs
    while (!deque.isEmpty() && deque.peekFront().time < cutoff) {
      deque.popFront()
    }

    // 3. Evaluate threshold
    if (deque.size() >= this.threshold) {
      const lastAlert = this.lastAlertTime.get(ip) || 0
      if (validTime - lastAlert >= this.cooldownMs) {
        this.lastAlertTime.set(ip, validTime)
        this.totalDetections++

        return {
          type: 'BRUTE_FORCE',
          severity: 'CRITICAL',
          src_ip: ip,
          target_port: event.port,
          protocol: event.protocol,
          count: deque.size(),
          window_seconds: this.windowMs / 1000,
          timestamp: new Date(validTime).toISOString(),
          message: `Brute-force attack detected from ${ip} targeting port ${event.port} (${deque.size()} attempts in ${this.windowMs / 1000}s)`
        }
      }
    }

    return null
  }

  /**
   * Get total active window entries across all tracked IPs
   */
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

  /**
   * Reset detector state
   */
  reset() {
    this.ipWindows.clear()
    this.lastAlertTime.clear()
    this.totalDetections = 0
  }
}
