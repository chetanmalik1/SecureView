import { parseIptablesLog } from './parsers/iptablesParser.js'
import { parseWindowsLog } from './parsers/windowsParser.js'

/**
 * Firewall Log Parser
 * Detects Linux iptables/UFW or Windows Firewall log lines and routes them to the right parser.
 */
export function parseLogLine(rawLine) {
  if (!rawLine || typeof rawLine !== 'string' || !rawLine.trim()) {
    return null
  }

  const line = rawLine.trim()
  if (line.startsWith('#')) {
    return null
  }

  // Windows Firewall logs start with YYYY-MM-DD HH:MM:SS
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+/.test(line)) {
    return parseWindowsLog(line)
  }

  return parseIptablesLog(line)
}
