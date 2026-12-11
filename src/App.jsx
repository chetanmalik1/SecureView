import { useState, useEffect, useMemo, useRef } from 'react'
import { io } from 'socket.io-client'
import { exportEventsToPdf } from './exportPdf.js'

export default function App() {
  const [search, setSearch] = useState('')
  const [action, setAction] = useState('all')
  const [protocol, setProtocol] = useState('')
  const [timeRange, setTimeRange] = useState('')
  const [paused, setPaused] = useState(false)

  // Real-time stream state
  const [connected, setConnected] = useState(false)
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [isStreaming, setIsStreaming] = useState(false)
  const [logSource, setLogSource] = useState('demo_firewall.log')
  const [engineMetrics, setEngineMetrics] = useState({
    queueSize: 0,
    indexEntries: 0,
    heapSize: 0,
    windowEntries: 0,
    activeIPs: 0,
    bruteForceCount: 0,
    portScanCount: 0,
    totalEvents: 0
  })

  const socketRef = useRef(null)
  const pausedRef = useRef(paused)
  pausedRef.current = paused
  const backendUrl = `http://${window.location.hostname || 'localhost'}:3001`

  useEffect(() => {
    // Connect to SecureView SIEM Backend on port 3001
    const socket = io(backendUrl, {
      transports: ['websocket', 'polling'],
      reconnectionAttempts: Infinity,
      reconnectionDelay: 500
    })
    socketRef.current = socket

    socket.on('connect', () => {
      setConnected(true)
    })

    socket.on('disconnect', () => {
      setConnected(false)
    })

    socket.on('initial_state', (data) => {
      setEvents(data.logs || [])
      setAlerts(data.alerts || [])
      if (data.dsMetrics || data.stats) {
        setEngineMetrics({
          queueSize: data.dsMetrics?.queueSize || 0,
          indexEntries: data.dsMetrics?.indexEntries || 0,
          heapSize: data.dsMetrics?.heapSize || 0,
          windowEntries: data.dsMetrics?.totalWindowEntries || 0,
          activeIPs: data.dsMetrics?.activeIPs || 0,
          bruteForceCount: data.stats?.bruteForceCount || 0,
          portScanCount: data.stats?.portScanCount || 0,
          totalEvents: data.stats?.totalLogs || 0
        })
      }
      if (data.streamStatus) {
        setIsStreaming(data.streamStatus.isStreaming)
        if (data.streamStatus.source) {
          setLogSource(data.streamStatus.source)
        }
      }
    })

    socket.on('new_event', (event) => {
      if (!pausedRef.current) {
        setEvents((prev) => [event, ...prev.slice(0, 199)])
      }
    })

    socket.on('new_alert', (newAlert) => {
      setAlerts((prev) => [newAlert, ...prev.slice(0, 49)])
    })

    socket.on('engine_update', (metrics) => {
      setEngineMetrics((prev) => ({ ...prev, ...metrics }))
    })

    socket.on('stream_status', (status) => {
      setIsStreaming(status.isStreaming)
      if (status.source) setLogSource(status.source)
    })

    socket.on('stream_reset', () => {
      setEvents([])
      setAlerts([])
      setEngineMetrics({
        queueSize: 0,
        indexEntries: 0,
        heapSize: 0,
        windowEntries: 0,
        activeIPs: 0,
        bruteForceCount: 0,
        portScanCount: 0,
        totalEvents: 0
      })
    })

    return () => {
      socket.disconnect()
    }
  }, [])

  // Stream controls
  const handleToggleStream = async () => {
    const endpoint = isStreaming ? 'stop' : 'start'
    if (socketRef.current?.connected) {
      socketRef.current.emit(isStreaming ? 'stop_stream' : 'start_stream')
      return
    }
    try {
      await fetch(`${backendUrl}/api/stream/${endpoint}`, { method: 'POST' })
      setIsStreaming(!isStreaming)
    } catch (err) {
      console.error('Failed to toggle demo stream:', err)
    }
  }

  const handleResetStream = async () => {
    if (socketRef.current?.connected) {
      socketRef.current.emit('reset_stream')
      return
    }
    try {
      await fetch(`${backendUrl}/api/stream/reset`, { method: 'POST' })
    } catch (err) {
      console.error('Failed to reset demo stream:', err)
    }
  }

  // Filter calculations
  const hasFilter = search !== '' || action !== 'all' || protocol !== '' || timeRange !== ''

  function clearFilters() {
    setSearch('')
    setAction('all')
    setProtocol('')
    setTimeRange('')
  }

  const filteredEvents = useMemo(() => {
    const rangeDurations = {
      '1h': 60 * 60 * 1000,
      '6h': 6 * 60 * 60 * 1000,
      '24h': 24 * 60 * 60 * 1000,
      '7d': 7 * 24 * 60 * 60 * 1000
    }
    const cutoffTime = timeRange && rangeDurations[timeRange] ? Date.now() - rangeDurations[timeRange] : null

    return events.filter((ev) => {
      // Search filter (IP or Port)
      if (search) {
        const q = search.toLowerCase()
        const matchSrc = ev.src_ip?.toLowerCase().includes(q)
        const matchDst = ev.dst_ip?.toLowerCase().includes(q)
        const matchPort = String(ev.port).includes(q)
        if (!matchSrc && !matchDst && !matchPort) return false
      }

      // Action filter
      if (action !== 'all') {
        const evAction = ev.action?.toLowerCase() === 'block' ? 'deny' : ev.action?.toLowerCase()
        if (evAction !== action.toLowerCase()) return false
      }

      // Protocol filter
      if (protocol && ev.protocol?.toUpperCase() !== protocol.toUpperCase()) {
        return false
      }

      // Time range filter
      if (cutoffTime !== null && ev.timestamp) {
        const evTime = new Date(ev.timestamp).getTime()
        if (!isNaN(evTime) && evTime < cutoffTime) return false
      }

      return true
    })
  }, [events, search, action, protocol, timeRange])

  const handleExportCSV = () => {
    const rowsToExport = filteredEvents.length > 0 ? filteredEvents : events
    if (rowsToExport.length === 0) return

    const headers = ['Time', 'Source IP', 'Destination IP', 'Port', 'Protocol', 'Action', 'Bytes']
    const csvRows = [
      headers.join(','),
      ...rowsToExport.map((ev) => {
        const vals = [
          formatTime(ev.timestamp),
          ev.src_ip || '',
          ev.dst_ip || '',
          ev.port ?? 0,
          ev.protocol || '',
          ev.action?.toUpperCase() === 'BLOCK' ? 'DENY' : (ev.action || '').toUpperCase(),
          ev.bytes || 0
        ]
        return vals.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')
      })
    ]

    const blob = new Blob([csvRows.join('\n')], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'secureview-events.csv'
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
  }

  const handleExportPDF = () => {
    const rowsToExport = filteredEvents.length > 0 ? filteredEvents : events
    if (rowsToExport.length === 0) return
    exportEventsToPdf(rowsToExport, alerts)
  }

  // Analytics: Top Attackers (from Deny/Block events or alerts)
  const topAttackers = useMemo(() => {
    const counts = {}
    events.forEach((ev) => {
      const isBlocked = ev.action?.toLowerCase() === 'deny' || ev.action?.toLowerCase() === 'block'
      if (isBlocked && ev.src_ip) {
        counts[ev.src_ip] = (counts[ev.src_ip] || 0) + 1
      }
    })
    return Object.entries(counts)
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 3)
  }, [events])

  // Analytics: Top Targeted Ports
  const topPorts = useMemo(() => {
    const counts = {}
    events.forEach((ev) => {
      if (ev.port) {
        const portName = ev.port === 22 ? '22 (SSH)' : ev.port === 3389 ? '3389 (RDP)' : ev.port === 80 ? '80 (HTTP)' : ev.port === 443 ? '443 (HTTPS)' : ev.port === 23 ? '23 (Telnet)' : String(ev.port)
        counts[portName] = (counts[portName] || 0) + 1
      }
    })
    return Object.entries(counts)
      .map(([port, count]) => ({ port, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 3)
  }, [events])

  const formatTime = (ts) => {
    if (!ts) return ''
    try {
      const d = new Date(ts)
      return isNaN(d.getTime()) ? String(ts).slice(0, 19) : d.toTimeString().split(' ')[0]
    } catch {
      return String(ts)
    }
  }

  return (
    <div className="dashboard">

      <header className="topbar">
        <span className="topbar-name">SecureView SIEM</span>

        <div className="topbar-right">
          <button
            className={`topbar-btn ${isStreaming ? 'btn-stream-stop' : 'btn-stream-start'}`}
            onClick={handleToggleStream}
            title={isStreaming ? 'Stop streaming logs' : 'Start streaming demo firewall logs'}
          >
            {isStreaming ? '■ Stop Stream' : '▶ Start Demo Stream'}
          </button>

          <button
            className="topbar-btn btn-stream-reset"
            onClick={handleResetStream}
            title="Clear SQLite database and reset sliding window state"
          >
            ↺ Reset Demo
          </button>

          <div className="status">
            <span className="status-lbl">Log source</span>
            <span className="status-val">
              <span className={`status-dot ${isStreaming ? 'active' : ''}`}></span>
              {logSource}
            </span>
          </div>

          <div className="status">
            <span className="status-lbl">Stream</span>
            <span className="status-val">{isStreaming ? 'streaming' : (connected ? 'connected' : 'disconnected')}</span>
          </div>

          <div className="status">
            <span className="status-lbl">Events</span>
            <span className="status-val">{engineMetrics.totalEvents || events.length}</span>
          </div>

          <button
            className="topbar-btn"
            disabled={events.length === 0}
            onClick={handleExportCSV}
            title={events.length === 0 ? 'No events to export' : 'Export events as CSV'}
            aria-label="Export events as CSV"
          >
            Export CSV
          </button>
          <button
            className="topbar-btn"
            disabled={events.length === 0}
            onClick={handleExportPDF}
            title={events.length === 0 ? 'No events to export' : 'Export events as PDF'}
            aria-label="Export events as PDF"
          >
            Export PDF
          </button>
        </div>
      </header>

      <div className="filters" role="search" aria-label="Event filters">
        <input
          type="search"
          className={`search-input${search ? ' active' : ''}`}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search IP or port"
          aria-label="Search by IP address or port number"
        />

        <div className="action-toggle" role="group" aria-label="Filter by action">
          {['all', 'allow', 'deny'].map((a) => (
            <button
              key={a}
              aria-pressed={action === a}
              onClick={() => setAction(a)}
            >
              {a.charAt(0).toUpperCase() + a.slice(1)}
            </button>
          ))}
        </div>

        <select
          className={`filter-select${protocol ? ' active' : ''}`}
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
          aria-label="Filter by protocol"
        >
          <option value="">All protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP</option>
        </select>

        <select
          className={`filter-select${timeRange ? ' active' : ''}`}
          value={timeRange}
          onChange={(e) => setTimeRange(e.target.value)}
          aria-label="Filter by time range"
        >
          <option value="">All time</option>
          <option value="1h">Last hour</option>
          <option value="6h">Last 6 hours</option>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
        </select>

        <div className="filter-actions">
          <button
            className="filter-btn"
            aria-pressed={paused}
            onClick={() => setPaused(!paused)}
            title={paused ? 'Resume live feed' : 'Pause live feed'}
            aria-label={paused ? 'Resume feed' : 'Pause feed'}
          >
            {paused ? 'Resume' : 'Pause'}
          </button>

          <button
            className="filter-btn"
            disabled={!hasFilter}
            onClick={clearFilters}
            title={hasFilter ? 'Clear filters' : undefined}
            aria-label="Clear all filters"
          >
            Clear filters
          </button>
        </div>
      </div>

      <div className="content">

        <section className="feed" aria-label="Live event feed">
          <div className="panel-head">
            <span className="panel-lbl">Live feed {isStreaming && '(streaming)'}</span>
          </div>

          <div className="feed-scroll">
            <table className="feed-table">
              <colgroup>
                <col className="col-time" />
                <col className="col-srcip" />
                <col className="col-dstip" />
                <col className="col-port" />
                <col className="col-proto" />
                <col className="col-action" />
                <col className="col-bytes" />
              </colgroup>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Port</th>
                  <th>Proto</th>
                  <th>Action</th>
                  <th>Bytes</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.length === 0 ? (
                  <tr>
                    <td colSpan={7}>
                      <div className="feed-empty">
                        <p className="empty">
                          {hasFilter ? (
                            <>
                              No events match these filters.{' '}
                              <button className="link-btn" onClick={clearFilters}>
                                Clear filters
                              </button>
                            </>
                          ) : (
                            'No events yet. Click "Start Demo Stream" above to stream demo firewall logs.'
                          )}
                        </p>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredEvents.map((ev, idx) => (
                    <tr key={ev.id || idx}>
                      <td>{formatTime(ev.timestamp)}</td>
                      <td>{ev.src_ip}</td>
                      <td>{ev.dst_ip}</td>
                      <td>{ev.port}</td>
                      <td>{ev.protocol}</td>
                      <td>
                        <span className={`badge-action ${ev.action?.toLowerCase() === 'deny' || ev.action?.toLowerCase() === 'block' ? 'deny' : 'allow'}`}>
                          {ev.action?.toUpperCase() === 'BLOCK' ? 'DENY' : ev.action?.toUpperCase()}
                        </span>
                      </td>
                      <td>{ev.bytes || 0}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <aside className="alerts" aria-label="Alerts and incident timeline">
          <div className="panel-head">
            <span className="panel-lbl">Active Alerts ({alerts.length})</span>
          </div>

          <div className="alerts-scroll">
            {alerts.length === 0 ? (
              <p className="empty">
                No active alerts. Connect a log source or click "Start Demo Stream" to begin threat detection.
              </p>
            ) : (
              alerts.map((al, idx) => (
                <div key={al.id || idx} className="alert-card">
                  <div className="alert-header">
                    <span className="alert-title">{al.type?.replace('_', ' ')}</span>
                    <span className="alert-severity">{al.severity || 'CRITICAL'}</span>
                  </div>
                  <div className="alert-meta">
                    <strong>{al.src_ip}</strong> ➔ Port {al.target_port} ({al.protocol || 'TCP'})
                  </div>
                  <div className="alert-msg">{al.message}</div>
                  <div className="alert-time">{formatTime(al.timestamp)}</div>
                </div>
              ))
            )}
          </div>
        </aside>

        <div className="stats">
          <section className="stat-panel" aria-label="Top attackers">
            <div className="panel-head">
              <span className="panel-lbl">Top attackers</span>
            </div>
            <div className="stat-body">
              {topAttackers.length === 0 ? (
                <p className="empty">No attacker data available yet.</p>
              ) : (
                <div className="stat-list">
                  {topAttackers.map((item) => (
                    <div key={item.ip} className="stat-list-item">
                      <span className="stat-item-label">{item.ip}</span>
                      <span className="stat-item-count">{item.count} hits</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>

          <section className="stat-panel" aria-label="Top targeted ports">
            <div className="panel-head">
              <span className="panel-lbl">Top targeted ports</span>
            </div>
            <div className="stat-body">
              {topPorts.length === 0 ? (
                <p className="empty">No port activity recorded yet.</p>
              ) : (
                <div className="stat-list">
                  {topPorts.map((item) => (
                    <div key={item.port} className="stat-list-item">
                      <span className="stat-item-label">{item.port}</span>
                      <span className="stat-item-count">{item.count} reqs</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>

          <section className="stat-panel" aria-label="Detections">
            <div className="panel-head">
              <span className="panel-lbl">Detections</span>
            </div>
            <div className="stat-body">
              <div className="det-row">
                <span>Brute-force attempts</span>
                <span className={`det-val ${engineMetrics.bruteForceCount > 0 ? 'alert-count' : ''}`}>
                  {engineMetrics.bruteForceCount}
                </span>
              </div>
              <div className="det-row">
                <span>Port scans</span>
                <span className={`det-val ${engineMetrics.portScanCount > 0 ? 'alert-count' : ''}`}>
                  {engineMetrics.portScanCount}
                </span>
              </div>
            </div>
          </section>
        </div>

      </div>

      <footer className="engine" aria-label="Engine status">
        <span className="engine-item">
          <span className="engine-lbl">queue</span>{engineMetrics.queueSize || events.length} / 1024
        </span>
        <span className="engine-sep" aria-hidden="true">·</span>
        <span className="engine-item">
          <span className="engine-lbl">index entries</span>{engineMetrics.indexEntries || engineMetrics.activeIPs}
        </span>
        <span className="engine-sep" aria-hidden="true">·</span>
        <span className="engine-item">
          <span className="engine-lbl">heap size</span>{engineMetrics.heapSize}
        </span>
        <span className="engine-sep" aria-hidden="true">·</span>
        <span className="engine-item">
          <span className="engine-lbl">window entries</span>{engineMetrics.windowEntries}
        </span>
      </footer>

    </div>
  )
}
