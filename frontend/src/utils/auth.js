// Client-side checks that mirror the backend's account rules (app/services/auth/service.py),
// so mistakes are shown next to the field before a request is sent.

export const MIN_PASSWORD = 8
export const MAX_PASSWORD = 128
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/

export function emailProblem(email) {
  const value = String(email || '').trim()
  if (!value) return 'Enter your email address.'
  if (value.length > 255 || !EMAIL_RE.test(value)) return 'Enter a valid email address.'
  return null
}

export function nameProblem(name) {
  const value = String(name || '').trim().replace(/\s+/g, ' ')
  if (value.length < 2) return 'Enter your full name.'
  if (value.length > 120) return 'Full name must be at most 120 characters.'
  return null
}

export function passwordProblem(password) {
  const value = String(password || '')
  if (value.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`
  if (value.length > MAX_PASSWORD) return `Use at most ${MAX_PASSWORD} characters.`
  if (!/[A-Za-z]/.test(value) || !/\d/.test(value)) return 'Include at least one letter and one number.'
  return null
}

// 0 (empty) … 4 (strong): length plus the variety of character classes.
export function passwordStrength(password) {
  const value = String(password || '')
  if (!value) return 0
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(value)).length
  if (passwordProblem(value)) return 1
  if (value.length >= 12 && classes >= 3) return 4
  if (value.length >= 10 || classes >= 3) return 3
  return 2
}

export const STRENGTH_LABELS = ['', 'Too weak', 'Fair', 'Good', 'Strong']

export function initials(name) {
  const parts = String(name || '').trim().split(/\s+/).filter(Boolean)
  if (parts.length === 0) return '?'
  const first = parts[0][0] || ''
  const last = parts.length > 1 ? parts[parts.length - 1][0] : ''
  return (first + last).toUpperCase()
}

// A stored session is usable only while its token has not expired.
export function sessionIsValid(session, now = Date.now()) {
  if (!session || typeof session !== 'object' || !session.token || !session.expires_at) return false
  const expires = new Date(session.expires_at).getTime()
  return !Number.isNaN(expires) && expires > now
}
