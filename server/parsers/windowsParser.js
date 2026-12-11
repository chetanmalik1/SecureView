/* Chetan: Windows firewall pfirewall.log lines ko common event format me convert karne ke liye */
export function parseWindowsLog(rawLine) {
  if (!rawLine || typeof rawLine !== 'string') {
    return null
  }

  const line = rawLine.trim()
  if (!line || line.startsWith('#')) {
    return null
  }

  const parts = line.split(/\s+/)
  if (parts.length < 8) {
    return null
  }

  const [dateStr, timeStr, rawAction, rawProto, srcIp, dstIp, srcPortStr, dstPortStr, sizeStr] = parts
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr) || !/^\d{2}:\d{2}:\d{2}$/.test(timeStr)) {
    return null
  }

  const upperAction = rawAction.toUpperCase()
  const action = (upperAction === 'DROP' || upperAction === 'BLOCK' || upperAction === 'DENY') ? 'deny' : 'allow'

  const parsedDate = new Date(`${dateStr}T${timeStr}`)
  const timestamp = !isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : new Date().toISOString()

  const port = dstPortStr && dstPortStr !== '-' && !isNaN(Number(dstPortStr)) ? parseInt(dstPortStr, 10) : 0
  const src_port = srcPortStr && srcPortStr !== '-' && !isNaN(Number(srcPortStr)) ? parseInt(srcPortStr, 10) : 0
  const bytes = sizeStr && sizeStr !== '-' && !isNaN(Number(sizeStr)) ? parseInt(sizeStr, 10) : 64

  return {
    timestamp,
    src_ip: srcIp && srcIp !== '-' ? srcIp : '127.0.0.1',
    dst_ip: dstIp && dstIp !== '-' ? dstIp : '127.0.0.1',
    port,
    src_port,
    protocol: rawProto && rawProto !== '-' ? rawProto.toUpperCase() : 'TCP',
    action,
    bytes,
    raw_log: line
  }
}

