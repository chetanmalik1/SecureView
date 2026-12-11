import Database from 'better-sqlite3'
import path from 'path'
import fs from 'fs'
import { fileURLToPath } from 'url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const dataDir = path.resolve(__dirname, '../data')

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true })
}

const dbPath = path.join(dataDir, 'secureview.db')
const db = new Database(dbPath)

// Initialize schema
db.pragma('journal_mode = WAL')

db.exec(`
  CREATE TABLE IF NOT EXISTS firewall_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    port INTEGER,
    protocol TEXT,
    action TEXT NOT NULL,
    bytes INTEGER DEFAULT 0,
    raw_log TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON firewall_logs(timestamp);
  CREATE INDEX IF NOT EXISTS idx_logs_src_ip ON firewall_logs(src_ip);
  CREATE INDEX IF NOT EXISTS idx_logs_port ON firewall_logs(port);

  CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    target_port INTEGER,
    protocol TEXT,
    message TEXT NOT NULL,
    details TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
  CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(type);
`)

const insertLogStmt = db.prepare(`
  INSERT INTO firewall_logs (timestamp, src_ip, dst_ip, port, protocol, action, bytes, raw_log)
  VALUES (@timestamp, @src_ip, @dst_ip, @port, @protocol, @action, @bytes, @raw_log)
`)

const insertAlertStmt = db.prepare(`
  INSERT INTO alerts (timestamp, type, severity, src_ip, target_port, protocol, message, details)
  VALUES (@timestamp, @type, @severity, @src_ip, @target_port, @protocol, @message, @details)
`)

export function insertLog(log) {
  try {
    const info = insertLogStmt.run({
      timestamp: log.timestamp || new Date().toISOString(),
      src_ip: log.src_ip || '0.0.0.0',
      dst_ip: log.dst_ip || '0.0.0.0',
      port: log.port ? Number(log.port) : null,
      protocol: log.protocol || 'TCP',
      action: log.action || 'allow',
      bytes: log.bytes ? Number(log.bytes) : 0,
      raw_log: log.raw_log || ''
    })
    return info.lastInsertRowid
  } catch (err) {
    console.error('Error inserting log into SQLite:', err)
    return null
  }
}

export function insertAlert(alert) {
  try {
    const info = insertAlertStmt.run({
      timestamp: alert.timestamp || new Date().toISOString(),
      type: alert.type || 'BRUTE_FORCE',
      severity: alert.severity || 'CRITICAL',
      src_ip: alert.src_ip || '0.0.0.0',
      target_port: alert.target_port ? Number(alert.target_port) : null,
      protocol: alert.protocol || 'TCP',
      message: alert.message || '',
      details: typeof alert.details === 'object' ? JSON.stringify(alert.details) : (alert.details || '')
    })
    return info.lastInsertRowid
  } catch (err) {
    console.error('Error inserting alert into SQLite:', err)
    return null
  }
}

export function getLogs(limit = 100) {
  return db.prepare('SELECT * FROM firewall_logs ORDER BY id DESC LIMIT ?').all(limit)
}

export function getAlerts(limit = 50) {
  return db.prepare('SELECT * FROM alerts ORDER BY id DESC LIMIT ?').all(limit)
}

export function getStats() {
  const logCount = db.prepare('SELECT COUNT(*) as count FROM firewall_logs').get().count
  const alertCount = db.prepare('SELECT COUNT(*) as count FROM alerts').get().count
  const bruteForceCount = db.prepare("SELECT COUNT(*) as count FROM alerts WHERE type = 'BRUTE_FORCE'").get().count
  const portScanCount = db.prepare("SELECT COUNT(*) as count FROM alerts WHERE type = 'PORT_SCAN'").get().count

  return {
    totalLogs: logCount,
    totalAlerts: alertCount,
    bruteForceCount,
    portScanCount
  }
}

export function clearDatabase() {
  db.exec('DELETE FROM firewall_logs; DELETE FROM alerts;')
}

export default db
