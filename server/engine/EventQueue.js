/* Aditya: Fixed-capacity circular queue jo recent firewall events ko O(1) me store karti hai */
export class EventQueue {
  constructor(capacity = 1024) {
    this.capacity = capacity
    this.buffer = new Array(capacity)
    this.head = 0
    this.tail = 0
    this.length = 0
  }

  enqueue(item) {
    if (this.length === this.capacity) {
      this.head = (this.head + 1) % this.capacity
      this.length--
    }
    this.buffer[this.tail] = item
    this.tail = (this.tail + 1) % this.capacity
    this.length++
  }

  dequeue() {
    if (this.length === 0) return null
    const item = this.buffer[this.head]
    this.buffer[this.head] = undefined
    this.head = (this.head + 1) % this.capacity
    this.length--
    return item
  }

  peek() {
    return this.length === 0 ? null : this.buffer[this.head]
  }

  size() {
    return this.length
  }

  isEmpty() {
    return this.length === 0
  }

  isFull() {
    return this.length === this.capacity
  }

  clear() {
    this.buffer = new Array(this.capacity)
    this.head = 0
    this.tail = 0
    this.length = 0
  }

  toArray() {
    const result = []
    for (let i = 0; i < this.length; i++) {
      result.push(this.buffer[(this.head + i) % this.capacity])
    }
    return result
  }
}

