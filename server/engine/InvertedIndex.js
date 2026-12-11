/* Aditya: Fast IP aur port search ke liye custom inverted index data structure */
export class InvertedIndex {
  constructor() {
    this.ipMap = new Map()
    this.portMap = new Map()
  }

  addEvent(event) {
    if (!event) return
    if (event.src_ip) {
      this._addToIndex(this.ipMap, event.src_ip, event)
    }
    if (event.dst_ip) {
      this._addToIndex(this.ipMap, event.dst_ip, event)
    }
    if (event.port !== undefined && event.port !== null) {
      this._addToIndex(this.portMap, String(event.port), event)
    }
  }

  _addToIndex(map, key, event) {
    if (!map.has(key)) {
      map.set(key, [])
    }
    const list = map.get(key)
    list.push(event)
    if (list.length > 200) {
      list.shift()
    }
  }

  searchByIP(ip) {
    return this.ipMap.get(ip) || []
  }

  searchByPort(port) {
    return this.portMap.get(String(port)) || []
  }

  search(query) {
    if (!query) return []
    const q = String(query).trim()
    if (this.ipMap.has(q)) return this.ipMap.get(q)
    if (this.portMap.has(q)) return this.portMap.get(q)
    return []
  }

  getEntryCount() {
    return this.ipMap.size
  }

  clear() {
    this.ipMap.clear()
    this.portMap.clear()
  }
}

