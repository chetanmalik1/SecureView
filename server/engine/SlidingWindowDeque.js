/**
 * Custom Doubly-Linked Node for Deque
 */
class Node {
  constructor(value) {
    this.value = value
    this.prev = null
    this.next = null
  }
}

/**
 * SlidingWindowDeque: A custom Double-Ended Queue data structure
 * Designed for O(1) push at rear and O(1) eviction from front.
 * Used for high-throughput sliding window threat detection in SecureView.
 */
export class SlidingWindowDeque {
  constructor() {
    this.head = null
    this.tail = null
    this.length = 0
  }

  /**
   * Append an entry to the back of the deque (O(1))
   */
  push(value) {
    const newNode = new Node(value)
    if (this.length === 0) {
      this.head = newNode
      this.tail = newNode
    } else {
      this.tail.next = newNode
      newNode.prev = this.tail
      this.tail = newNode
    }
    this.length++
  }

  /**
   * Remove and return the oldest entry from the front (O(1))
   */
  popFront() {
    if (this.length === 0) return null
    const removedNode = this.head
    if (this.length === 1) {
      this.head = null
      this.tail = null
    } else {
      this.head = this.head.next
      this.head.prev = null
      removedNode.next = null
    }
    this.length--
    return removedNode.value
  }

  /**
   * Peek at the oldest entry at the front without removing (O(1))
   */
  peekFront() {
    return this.head ? this.head.value : null
  }

  /**
   * Peek at the newest entry at the back without removing (O(1))
   */
  peekBack() {
    return this.tail ? this.tail.value : null
  }

  /**
   * Returns current size of the deque (O(1))
   */
  size() {
    return this.length
  }

  /**
   * Check if empty (O(1))
   */
  isEmpty() {
    return this.length === 0
  }

  /**
   * Clear all entries
   */
  clear() {
    this.head = null
    this.tail = null
    this.length = 0
  }

  /**
   * Return an array copy of items from oldest to newest
   */
  toArray() {
    const result = []
    let curr = this.head
    while (curr) {
      result.push(curr.value)
      curr = curr.next
    }
    return result
  }
}
