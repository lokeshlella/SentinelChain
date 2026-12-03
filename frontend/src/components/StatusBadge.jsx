// Maps any status / severity / risk / result string to a coloured badge.
// Severity and risk levels share one palette across the app (chips, donut, KPI icons).
const CLASS_BY_VALUE = {
  // success
  PASS: 'ok', OK: 'ok', COMPLETED: 'ok', SAFE: 'ok', VALIDATED: 'ok', MERGED: 'ok', PR_CREATED: 'ok', NONE: 'ok', READY: 'ok', USED: 'ok',
  // in progress
  RUNNING: 'running', INGESTING: 'running', VALIDATING: 'running',
  // not decided / informational
  PENDING: 'neutral', UNKNOWN: 'neutral', SKIPPED: 'neutral', UNCHECKED: 'neutral', CLOSED: 'neutral',
  PROPOSED: 'info', DRAFT: 'info', OPEN: 'info', IMPORT: 'info', REQUIRE: 'info',
  // needs attention
  PARTIAL: 'warn', PARTIALLY_VALIDATED: 'warn', UNAVAILABLE: 'warn', VALIDATION_FAILED: 'warn',
  // bad
  FAIL: 'danger', FAILED: 'danger', VULNERABLE: 'danger',
  // severity / risk levels
  CRITICAL: 'sev-critical', HIGH: 'sev-high', MEDIUM: 'sev-medium', LOW: 'sev-low',
}

export function badgeClass(value) {
  if (value === null || value === undefined || value === '') return 'neutral'
  return CLASS_BY_VALUE[String(value).toUpperCase()] || 'neutral'
}

// "PARTIALLY_VALIDATED" → "Partially validated"; short codes such as "OK" or "PR" stay as they are.
export function humanize(value) {
  const text = String(value)
  // lower-case keywords such as "used", "import" or "beyond-depth": capitalise, hyphens become spaces
  if (/^[a-z][a-z0-9-]*$/.test(text)) {
    const words = text.replace(/-/g, ' ')
    return words.charAt(0).toUpperCase() + words.slice(1)
  }
  if (!/^[A-Z0-9_]+$/.test(text) || text.length <= 2) return text
  const words = text.toLowerCase().split('_').filter(Boolean)
  const out = words.map((w) => (w === 'pr' || w === 'ai' || w === 'osv' ? w.toUpperCase() : w)).join(' ')
  return out.charAt(0).toUpperCase() + out.slice(1)
}

export default function StatusBadge({ value, fallback = '—', title, raw = false }) {
  const empty = value === null || value === undefined || value === ''
  const text = empty ? humanize(fallback) : raw ? String(value) : humanize(value)
  return (
    <span className={`badge ${badgeClass(value)}`} title={title || (empty ? undefined : String(value))}>
      {text}
    </span>
  )
}
