import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { spawn } from 'child_process'
import net from 'net'

function isPortOpen(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const socket = net.createConnection({ port, host })
    socket.once('connect', () => {
      socket.end()
      resolve(true)
    })
    socket.once('error', () => {
      resolve(false)
    })
  })
}

function autoStartBackend() {
  let backendProc = null

  return {
    name: 'secureview-backend',
    async configureServer(server) {
      const alreadyRunning = await isPortOpen(3001)
      if (!alreadyRunning) {
        backendProc = spawn('node', ['server/server.js'], {
          stdio: 'inherit'
        })
      }

      const stopBackend = () => {
        if (backendProc && !backendProc.killed) {
          backendProc.kill()
          backendProc = null
        }
      }

      server.httpServer?.once('close', stopBackend)
      process.once('exit', stopBackend)
    }
  }
}

export default defineConfig({
  plugins: [react(), autoStartBackend()],
})
