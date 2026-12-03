import { Check, Clock, Loader2, Minus, TriangleAlert, X } from 'lucide-react'
import { humanize } from './StatusBadge.jsx'
import { useFeatures } from '../features.jsx'

export const STAGE_ORDER = ['repository', 'dependencies', 'vulnerabilities', 'usage', 'knowledge_graph', 'ai']
export const STAGE_LABELS = {
  repository: 'Repository',
  dependencies: 'Dependencies',
  vulnerabilities: 'Vulnerabilities',
  usage: 'Source usage',
  knowledge_graph: 'Knowledge graph',
  ai: 'AI agents',
}

// Tone + icon for a stage status (COMPLETED / OK, RUNNING, PENDING, PARTIAL / UNAVAILABLE, FAILED, SKIPPED).
export function stageTone(status) {
  const s = String(status || 'PENDING').toUpperCase()
  if (s === 'OK' || s === 'COMPLETED' || s === 'PASS') return 'ok'
  if (s === 'RUNNING') return 'running'
  if (s === 'FAILED' || s === 'FAIL') return 'danger'
  if (s === 'PARTIAL' || s === 'UNAVAILABLE') return 'warn'
  if (s === 'SKIPPED') return 'skipped'
  return 'pending'
}

export function StageIcon({ tone, size = 14 }) {
  if (tone === 'ok') return <Check size={size} strokeWidth={3} />
  if (tone === 'running') return <Loader2 size={size} className="spin-icon" />
  if (tone === 'danger') return <X size={size} strokeWidth={3} />
  if (tone === 'warn') return <TriangleAlert size={size} />
  if (tone === 'skipped') return <Minus size={size} />
  return <Clock size={size} />
}

// Ordered stage keys of analysis.stages; a build without the AI feature hides a stored "ai" stage.
export function stageKeys(stages, features) {
  const map = stages && typeof stages === 'object' ? stages : {}
  return [...STAGE_ORDER.filter((k) => k in map), ...Object.keys(map).filter((k) => !STAGE_ORDER.includes(k))]
    .filter((k) => k !== 'ai' || features.ai)
}

// Renders analysis.stages ({name: status}) as a connected horizontal stepper.
export default function StageTracker({ stages }) {
  const { features } = useFeatures()
  const map = stages && typeof stages === 'object' ? stages : {}
  const keys = stageKeys(map, features)
  if (keys.length === 0) return <p className="muted">No stage information yet.</p>
  return (
    <ol className="stages">
      {keys.map((k) => {
        const tone = stageTone(map[k])
        return (
          <li key={k} className="stage" data-tone={tone} title={`${STAGE_LABELS[k] || k}: ${map[k] || 'PENDING'}`}>
            <span className="stage-dot"><StageIcon tone={tone} /></span>
            <span className="stage-name">{STAGE_LABELS[k] || k}</span>
            {tone !== 'ok' && <span className="stage-status">{humanize(map[k] || 'PENDING')}</span>}
          </li>
        )
      })}
    </ol>
  )
}
