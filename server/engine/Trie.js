/* Aditya: IP prefix search aur fast IP lookup ke liye custom Trie data structure */
class TrieNode {
  constructor() {
    this.children = new Map()
    this.isEnd = false
  }
}

export class Trie {
  constructor() {
    this.root = new TrieNode()
    this.wordCount = 0
  }

  insert(word) {
    if (!word || typeof word !== 'string') return
    let curr = this.root
    for (const ch of word) {
      if (!curr.children.has(ch)) {
        curr.children.set(ch, new TrieNode())
      }
      curr = curr.children.get(ch)
    }
    if (!curr.isEnd) {
      curr.isEnd = true
      this.wordCount++
    }
  }

  search(word) {
    if (!word || typeof word !== 'string') return false
    let curr = this.root
    for (const ch of word) {
      if (!curr.children.has(ch)) return false
      curr = curr.children.get(ch)
    }
    return curr.isEnd
  }

  startsWith(prefix) {
    if (!prefix || typeof prefix !== 'string') return false
    let curr = this.root
    for (const ch of prefix) {
      if (!curr.children.has(ch)) return false
      curr = curr.children.get(ch)
    }
    return true
  }

  getAllWithPrefix(prefix) {
    if (!prefix || typeof prefix !== 'string') return []
    let curr = this.root
    for (const ch of prefix) {
      if (!curr.children.has(ch)) return []
      curr = curr.children.get(ch)
    }
    const results = []
    this._collect(curr, prefix, results)
    return results
  }

  _collect(node, prefix, results) {
    if (node.isEnd) {
      results.push(prefix)
    }
    for (const [ch, child] of node.children.entries()) {
      this._collect(child, prefix + ch, results)
    }
  }

  size() {
    return this.wordCount
  }

  clear() {
    this.root = new TrieNode()
    this.wordCount = 0
  }
}

