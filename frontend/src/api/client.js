// Minimal fetch wrapper for the Sentinel Chain API.
const BASE = import.meta.env.VITE_API_BASE || '/api'

// Bearer token of the signed-in user (set by the AuthProvider) and what to do when the API rejects it.
let accessToken = null
let unauthorizedHandler = null

export function setAccessToken(token) {
  accessToken = token || null
}

export function onUnauthorized(handler) {
  unauthorizedHandler = handler
}

// Turn a backend error body ({error, message, details} or FastAPI {detail}) into an Error.
function toError(response, data) {
  let message = data?.message || data?.detail || `${response.status} ${response.statusText}`
  if (Array.isArray(message)) message = message.map((d) => d?.msg || JSON.stringify(d)).join('; ')
  if (typeof message !== 'string') message = JSON.stringify(message)
  const error = new Error(message)
  error.status = response.status
  error.data = data
  error.name = data?.error || 'ApiError'
  return error
}

async function request(path, options = {}) {
  const { raw, headers, ...rest } = options
  let response
  try {
    response = await fetch(`${BASE}${path}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
        ...(headers || {}),
      },
      ...rest,
    })
  } catch (networkError) {
    const error = new Error(`Network error: ${networkError.message}`)
    error.status = 0
    throw error
  }
  // An expired or revoked session: sign out everywhere (sign-in attempts report their own 401).
  if (response.status === 401 && accessToken && !path.startsWith('/auth/login') && !path.startsWith('/auth/register')) {
    unauthorizedHandler?.()
  }
  const text = await response.text()
  if (raw) {
    if (!response.ok) {
      let data = null
      try { data = JSON.parse(text) } catch { data = { message: text } }
      throw toError(response, data)
    }
    return text
  }
  let data = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = { message: text }
  }
  if (!response.ok) throw toError(response, data)
  return data
}

export const api = {
  get: (path) => request(path),
  getText: (path) => request(path, { raw: true }),
  post: (path, body) => request(path, { method: 'POST', body: body ? JSON.stringify(body) : undefined }),
  delete: (path) => request(path, { method: 'DELETE' }),
}

// Opens an API document (e.g. a markdown report) in a new tab. A plain link cannot carry the bearer
// token, so the text is fetched here and shown from a blob URL.
export async function openApiDocument(path, type = 'text/plain') {
  const tab = window.open('', '_blank')
  try {
    const text = await request(path, { raw: true })
    const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }))
    if (tab) tab.location.href = url
    else window.location.href = url
  } catch (error) {
    tab?.close()
    throw error
  }
}

export default api
