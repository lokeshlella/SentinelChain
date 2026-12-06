// Findings by risk level as a donut (SVG, no chart library). Colours follow the severity palette.
export const RISK_COLORS = {
  CRITICAL: 'var(--critical)',
  HIGH: 'var(--high)',
  MEDIUM: 'var(--medium)',
  LOW: 'var(--low)',
  NONE: 'var(--ok)',
  UNKNOWN: 'var(--faint)',
}
const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'UNKNOWN']
const LABELS = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', NONE: 'None', UNKNOWN: 'Unknown' }

export default function SeverityDonut({ counts, size = 168, thickness = 22 }) {
  const entries = ORDER.map((level) => [level, Number(counts?.[level] || 0)])
  const total = entries.reduce((sum, [, n]) => sum + n, 0)
  const r = (size - thickness) / 2
  const c = 2 * Math.PI * r
  let offset = 0
  return (
    <div className="donut-wrap">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`${total} findings by risk level`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--line)" strokeWidth={thickness} />
        {total > 0 && entries.filter(([, n]) => n > 0).map(([level, n]) => {
          const length = (n / total) * c
          const gap = entries.filter(([, v]) => v > 0).length > 1 ? 2 : 0
          const seg = (
            <circle
              key={level}
              cx={size / 2}
              cy={size / 2}
              r={r}
              fill="none"
              stroke={RISK_COLORS[level]}
              strokeWidth={thickness}
              strokeDasharray={`${Math.max(length - gap, 0)} ${c}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${size / 2} ${size / 2})`}
            />
          )
          offset += length
          return seg
        })}
        <text x="50%" y="48%" textAnchor="middle" className="donut-center-value">{total}</text>
        <text x="50%" y="62%" textAnchor="middle" className="donut-center-label">findings</text>
      </svg>
      <div className="legend">
        {entries.filter(([level, n]) => n > 0 || ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(level)).map(([level, n]) => (
          <span key={level}><i style={{ background: RISK_COLORS[level] }} />{LABELS[level]}<b>{n}</b></span>
        ))}
      </div>
    </div>
  )
}
