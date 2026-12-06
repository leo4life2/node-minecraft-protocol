// Copy only the wire fields used by the parser. No packet-owned object is
// consulted after publication, even for a parser that has options.
function snapshotList (packet) {
  const rootIndex = packet.rootIndex
  const nodes = packet.nodes.map(node => {
    const data = node.extraNodeData
    const properties = data?.properties
    return Object.freeze({
      kind: node.flags?.command_node_type,
      children: Object.freeze([...node.children]),
      redirect: node.redirectNode,
      name: data?.name,
      parser: data?.parser,
      stringMode: typeof properties === 'string' ? properties : properties?.type
    })
  })
  const validIndex = i => Number.isInteger(i) && i >= 0 && i < nodes.length
  // The original validator also accepts some incomplete decoded objects. Keep
  // its table for those, but don't publish a list for additional signatures.
  if (!validIndex(rootIndex) || nodes[rootIndex].kind !== 0 || !nodes.every(node =>
    [0, 1, 2].includes(node.kind) && (node.kind === 0 || typeof node.name === 'string') &&
    (node.kind !== 2 || typeof node.parser === 'string') && node.children.every(validIndex) &&
    (node.redirect === undefined || validIndex(node.redirect)))) return undefined
  return Object.freeze({ rootIndex, nodes: Object.freeze(nodes) })
}

const plainName = /^[a-zA-Z0-9_]{1,16}$/
const plainWord = /^[a-zA-Z0-9_.+-]+$/
const uncertain = why => ({ exact: false, why })

// Brigadier selects the matching literal exclusively. Without a match we
// understand only a single argument alternative. Each step consumes input.
function parseCommandLine (list, line) {
  const { nodes, rootIndex } = list
  const args = []
  let parent = nodes[rootIndex]
  if (parent.kind !== 0) return uncertain('unknown root')
  let cursor = 0
  while (cursor < line.length) {
    const space = line.indexOf(' ', cursor)
    let end = space < 0 ? line.length : space
    const word = line.slice(cursor, end)
    const literals = new Set()
    let literal, argument
    for (const index of parent.children) {
      const node = nodes[index]
      if (typeof node.name !== 'string' || !node.name) return uncertain('missing name')
      if (node.kind === 1) {
        if (literals.has(node.name)) return uncertain('duplicate literal')
        literals.add(node.name)
        if (node.name === word) literal = node
      } else if (node.kind === 2) {
        if (argument) return uncertain('competing arguments')
        argument = node
      } else return uncertain('unknown node')
    }
    const child = literal || argument
    if (!child) break
    if (child.redirect !== undefined && child.children.length) return uncertain('redirect with children')
    if (child.kind === 2) {
      switch (child.parser) {
        case 'minecraft:entity':
          if (!plainName.test(word)) return uncertain('non-plain player name')
          break
        case 'minecraft:message': {
          const text = line.slice(cursor)
          if (text.includes('@')) return uncertain('possible selector in message')
          args.push({ name: child.name, text })
          end = line.length
          break
        }
        case 'brigadier:string':
          if (line[cursor] === '"' || line[cursor] === "'") return uncertain('quoted string')
          if (child.stringMode === 'GREEDY_PHRASE') end = line.length
          else if (!['SINGLE_WORD', 'QUOTABLE_PHRASE'].includes(child.stringMode) || !plainWord.test(word)) return uncertain('unsupported string')
          break
        default: return uncertain('unknown argument type')
      }
    }
    const redirect = child.redirect
    if (line.length - end < (redirect === undefined ? 2 : 1) || redirect === rootIndex) break
    // Enter the immediate target's children. Its own redirect is irrelevant.
    parent = redirect === undefined ? child : nodes[redirect]
    cursor = end + 1
    if (cursor === line.length) return uncertain('unfinished redirect')
  }
  return { exact: true, args }
}

module.exports = { parseCommandLine, snapshotList }
