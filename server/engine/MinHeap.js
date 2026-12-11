/* Aditya: Alerts ko severity priority ke hisaab se order karne ke liye custom min-heap */
export class MinHeap {
  constructor() {
    this.heap = []
    this.priorityRank = {
      CRITICAL: 1,
      HIGH: 2,
      MEDIUM: 3,
      LOW: 4
    }
  }

  _getScore(alert) {
    const sev = (alert?.severity || 'LOW').toUpperCase()
    return this.priorityRank[sev] || 5
  }

  _compare(a, b) {
    const scoreA = this._getScore(a)
    const scoreB = this._getScore(b)
    if (scoreA !== scoreB) return scoreA - scoreB
    const timeA = a?.timestamp ? new Date(a.timestamp).getTime() : 0
    const timeB = b?.timestamp ? new Date(b.timestamp).getTime() : 0
    return timeB - timeA
  }

  insert(alert) {
    this.heap.push(alert)
    this._bubbleUp(this.heap.length - 1)
  }

  extractMin() {
    if (this.heap.length === 0) return null
    if (this.heap.length === 1) return this.heap.pop()
    const min = this.heap[0]
    this.heap[0] = this.heap.pop()
    this._sinkDown(0)
    return min
  }

  peek() {
    return this.heap.length > 0 ? this.heap[0] : null
  }

  size() {
    return this.heap.length
  }

  isEmpty() {
    return this.heap.length === 0
  }

  clear() {
    this.heap = []
  }

  toArray() {
    return [...this.heap].sort((a, b) => this._compare(a, b))
  }

  _bubbleUp(index) {
    let idx = index
    while (idx > 0) {
      const parentIdx = Math.floor((idx - 1) / 2)
      if (this._compare(this.heap[idx], this.heap[parentIdx]) >= 0) break
      const temp = this.heap[idx]
      this.heap[idx] = this.heap[parentIdx]
      this.heap[parentIdx] = temp
      idx = parentIdx
    }
  }

  _sinkDown(index) {
    let idx = index
    const len = this.heap.length
    while (true) {
      const left = 2 * idx + 1
      const right = 2 * idx + 2
      let smallest = idx

      if (left < len && this._compare(this.heap[left], this.heap[smallest]) < 0) {
        smallest = left
      }
      if (right < len && this._compare(this.heap[right], this.heap[smallest]) < 0) {
        smallest = right
      }
      if (smallest === idx) break

      const temp = this.heap[idx]
      this.heap[idx] = this.heap[smallest]
      this.heap[smallest] = temp
      idx = smallest
    }
  }
}

