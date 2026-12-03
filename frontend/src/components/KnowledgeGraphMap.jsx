import { useMemo } from 'react'

// Layered drawing of the Neo4j knowledge graph of one repository:
// Repository -CONTAINS-> Component -USES-> Dependency -AFFECTED_BY-> Vulnerability.
// Large graphs are trimmed (most vulnerable dependencies first) and the rest is counted.

const SEVERITY_COLOR = { CRITICAL: '#dc2626', HIGH: '#f59e0b', MEDIUM: '#7c3aed', LOW: '#06b6d4' }
const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
const COLUMNS = [
  { type: 'Repository', title: 'Repository', x: 0 },
  { type: 'Component', title: 'Components', x: 1 },
  { type: 'Dependency', title: 'Dependencies', x: 2 },
  { type: 'Vulnerability', title: 'Advisories', x: 3 },
]
const ROW = 34
const NODE_H = 26
const COL_W = 190
const GAP = 64
const TOP = 34

function worst(severities) {
  return [...severities].sort((a, b) => (SEVERITY_RANK[a] ?? 9) - (SEVERITY_RANK[b] ?? 9))[0]
}

export function layoutGraph(graph, { maxDependencies = 12, maxAdvisories = 14 } = {}) {
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : []
  const edges = Array.isArray(graph?.edges) ? graph.edges : []
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const vulnsOf = new Map()
  for (const e of edges) {
    if (e.type !== 'AFFECTED_BY') continue
    if (!vulnsOf.has(e.source)) vulnsOf.set(e.source, [])
    vulnsOf.get(e.source).push(e.target)
  }
  const usedBy = new Set(edges.filter((e) => e.type === 'USES').map((e) => e.target))
  const deps = nodes
    .filter((n) => n.type === 'Dependency')
    .map((n) => {
      const vulns = (vulnsOf.get(n.id) || []).map((id) => byId.get(id)).filter(Boolean)
      return { node: n, vulns, used: usedBy.has(n.id), severity: worst(vulns.map((v) => v.props?.severity)) }
    })
    .sort((a, b) => (b.vulns.length > 0) - (a.vulns.length > 0) || (b.used - a.used)
      || (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) || b.vulns.length - a.vulns.length
      || String(a.node.label).localeCompare(String(b.node.label)))
  const shownDeps = deps.slice(0, maxDependencies)
  const shownDepIds = new Set(shownDeps.map((d) => d.node.id))

  // One advisory row per shown dependency's most severe advisories, up to maxAdvisories in total.
  const advisories = []
  const seen = new Set()
  for (const d of shownDeps) {
    const sorted = [...d.vulns].sort((a, b) => (SEVERITY_RANK[a.props?.severity] ?? 9) - (SEVERITY_RANK[b.props?.severity] ?? 9))
    for (const v of sorted.slice(0, 2)) {
      if (advisories.length >= maxAdvisories || seen.has(v.id)) continue
      seen.add(v.id)
      advisories.push(v)
    }
  }
  const columns = {
    Repository: nodes.filter((n) => n.type === 'Repository').slice(0, 1),
    Component: nodes.filter((n) => n.type === 'Component').slice(0, 8),
    Dependency: shownDeps.map((d) => d.node),
    Vulnerability: advisories,
  }
  const rows = Math.max(...Object.values(columns).map((c) => c.length), 1)
  const height = TOP + rows * ROW + 8
  const position = new Map()
  for (const col of COLUMNS) {
    const list = columns[col.type]
    const offset = ((rows - list.length) * ROW) / 2
    list.forEach((n, i) => position.set(n.id, { x: col.x * (COL_W + GAP), y: TOP + offset + i * ROW, col: col.x }))
  }
  const drawn = edges.filter((e) => position.has(e.source) && position.has(e.target) && position.get(e.source).col < position.get(e.target).col)
  const depInfo = new Map(deps.map((d) => [d.node.id, d]))
  return {
    columns, position, edges: drawn, height, depInfo,
    width: 3 * (COL_W + GAP) + COL_W,
    hidden: {
      dependencies: deps.length - shownDeps.length,
      advisories: new Set(deps.filter((d) => shownDepIds.has(d.node.id)).flatMap((d) => d.vulns.map((v) => v.id))).size - advisories.length,
      components: nodes.filter((n) => n.type === 'Component').length - columns.Component.length,
    },
  }
}

function shorten(text, max = 24) {
  const s = String(text ?? '')
  return s.length > max ? `${s.slice(0, max - 1)}…` : s
}

export default function KnowledgeGraphMap({ graph }) {
  const layout = useMemo(() => layoutGraph(graph), [graph])
  const { columns, position, edges, width, height, depInfo, hidden } = layout
  if (!columns.Repository.length) return <p className="muted">The graph is empty: run an analysis first.</p>

  const edgeColor = (e) => {
    if (e.type === 'AFFECTED_BY') {
      const target = columns.Vulnerability.find((v) => v.id === e.target)
      return SEVERITY_COLOR[target?.props?.severity] || '#94a3b8'
    }
    return e.type === 'USES' ? '#06b6d4' : '#cbd5e1'
  }

  return (
    <div className="kg-map">
      <svg viewBox={`-4 0 ${width + 8} ${height}`} width="100%" role="img" aria-label="Knowledge graph of the repository">
        {COLUMNS.map((c) => (
          <text key={c.type} x={c.x * (COL_W + GAP)} y={14} className="kg-col-title">{c.title} ({c.type === 'Dependency' ? columns.Dependency.length + hidden.dependencies : c.type === 'Component' ? columns.Component.length + hidden.components : c.type === 'Vulnerability' ? (graph.stats?.vulnerabilities ?? columns.Vulnerability.length) : 1})</text>
        ))}
        {edges.map((e, i) => {
          const a = position.get(e.source)
          const b = position.get(e.target)
          const x1 = a.x + COL_W
          const y1 = a.y + NODE_H / 2
          const x2 = b.x
          const y2 = b.y + NODE_H / 2
          const mid = (x1 + x2) / 2
          const skips = b.col - a.col > 1 // e.g. a dependency used by the repository root, not one component
          return <path key={i} d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`} fill="none" stroke={edgeColor(e)} strokeWidth={e.type === 'CONTAINS' ? 1.5 : 1.8} strokeOpacity={skips ? 0.35 : e.type === 'AFFECTED_BY' ? 0.75 : 0.9} strokeDasharray={skips ? '4 4' : undefined} />
        })}
        {Object.entries(columns).flatMap(([type, list]) => list.map((n) => {
          const p = position.get(n.id)
          const info = depInfo.get(n.id)
          const sev = type === 'Vulnerability' ? n.props?.severity : info?.severity
          const fill = type === 'Repository' ? '#0b1b3a' : '#ffffff'
          const stroke = type === 'Repository' ? '#0b1b3a' : sev ? SEVERITY_COLOR[sev] || '#cbd5e1' : type === 'Dependency' ? '#10b981' : '#cbd5e1'
          const label = type === 'Dependency' ? `${n.props?.name ?? n.label} ${n.props?.version ?? ''}` : n.label
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <title>{type}: {n.label}{n.props?.summary ? ` (${n.props.summary})` : ''}</title>
              <rect width={COL_W} height={NODE_H} rx={NODE_H / 2} fill={fill} stroke={stroke} strokeWidth={sev || type === 'Repository' ? 1.8 : 1.2} />
              {sev && <circle cx={14} cy={NODE_H / 2} r={4} fill={SEVERITY_COLOR[sev] || '#94a3b8'} />}
              <text x={sev ? 24 : 12} y={NODE_H / 2 + 4} className={type === 'Repository' ? 'kg-label kg-label-ink' : 'kg-label'}>{shorten(label, sev ? 22 : 24)}</text>
              {type === 'Dependency' && info?.vulns.length > 0 && (
                <text x={COL_W - 10} y={NODE_H / 2 + 4} textAnchor="end" className="kg-count">{info.vulns.length}</text>
              )}
            </g>
          )
        }))}
      </svg>
      <div className="kg-legend">
        <span><i style={{ background: '#cbd5e1' }} />Contains</span>
        <span><i style={{ background: '#06b6d4' }} />Uses (imported by the component)</span>
        <span><i style={{ background: '#dc2626' }} />Affected by, coloured by severity</span>
        <span><i style={{ background: '#10b981' }} />No known advisory</span>
        {(hidden.dependencies > 0 || hidden.advisories > 0) && (
          <span className="muted">
            Showing the {columns.Dependency.length} most exposed dependencies{hidden.dependencies > 0 ? ` (${hidden.dependencies} more not drawn)` : ''}; the numbers count each dependency's advisories.
          </span>
        )}
      </div>
    </div>
  )
}
