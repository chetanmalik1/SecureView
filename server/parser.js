/**
 * Firewall Log Parser
 * Parses raw iptables, UFW, and common firewall syslog formats into structured event objects.
 */
export function parseLogLine(rawLine) {
  if (!rawLine || typeof rawLine !== 'string' || !rawLine.trim()) {
    return null
  }

  const line = rawLine.trim()

  // Extract action (allow / deny / block)
  let action = 'allow'
  if (/\[UFW BLOCK\]/i.test(line) || /BLOCK/i.test(line) || /DROP/i.test(line) || /REJECT/i.test(line) || /DENY/i.test(line)) {
    action = 'deny'
  } else if (/\[UFW ALLOW\]/i.test(line) || /ALLOW/i.test(line) || /ACCEPT/i.test(line) || /PASS/i.test(line)) {
    action = 'allow'
  }

  // Extract IP addresses
  const srcMatch = line.match(/\bSRC=([0-9a-fA-F:.]+)/)
  const dstMatch = line.match(/\bDST=([0-9a-fA-F:.]+)/)

  const src_ip = srcMatch ? srcMatch[1] : '127.0.0.1'
  const dst_ip = dstMatch ? dstMatch[1] : '127.0.0.1'

  // Extract protocol
  const protoMatch = line.match(/\bPROTO=([A-Za-z0-9]+)/)
  const protocol = protoMatch ? protoMatch[1].toUpperCase() : 'TCP'

  // Extract Ports
  const dptMatch = line.match(/\bDPT=(\d+)/)
  const sptMatch = line.match(/\bSPT=(\d+)/)
  const port = dptMatch ? parseInt(dptMatch[1], 10) : 0
  const src_port = sptMatch ? parseInt(sptMatch[1], 10) : 0

  // Extract packet length/bytes
  const lenMatch = line.match(/\bLEN=(\d+)/)
  const bytes = lenMatch ? parseInt(lenMatch[1], 10) : 64

  // Extract timestamp if syslog format (e.g. "Oct 29 08:30:01")
  const dateMatch = line.match(/^([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/)
  let timestamp = new Date().toISOString()
  if (dateMatch) {
    const parsedDate = new Date(`${dateMatch[1]} ${new Date().getFullYear()}`)
    if (!isNaN(parsedDate.getTime())) {
      timestamp = parsedDate.toISOString()
    }
  }

  return {
    timestamp,
    src_ip,
    dst_ip,
    port,
    src_port,
    protocol,
    action,
    bytes,
    raw_log: line
  }
}
