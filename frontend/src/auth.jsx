import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { api, onUnauthorized, setAccessToken } from './api/client.js'
import Loading from './components/Loading.jsx'
import { sessionIsValid } from './utils/auth.js'

// The session (token, expiry, user) lives in localStorage when "Keep me signed in" is ticked,
// otherwise in sessionStorage (gone when the browser closes).
const STORAGE_KEY = 'sentinel.session'

function stores() {
  const out = []
  try { out.push(window.localStorage) } catch { /* storage blocked */ }
  try { out.push(window.sessionStorage) } catch { /* storage blocked */ }
  return out
}

function readSession() {
  for (const store of stores()) {
    try {
      const session = JSON.parse(store.getItem(STORAGE_KEY) || 'null')
      if (sessionIsValid(session)) return session
      store.removeItem(STORAGE_KEY)
    } catch { /* unreadable entry */ }
  }
  return null
}

function writeSession(session, remember) {
  for (const store of stores()) {
    try { store.removeItem(STORAGE_KEY) } catch { /* ignore */ }
  }
  if (!session) return
  try {
    const store = remember ? window.localStorage : window.sessionStorage
    store.setItem(STORAGE_KEY, JSON.stringify(session))
  } catch { /* the session still works until the tab closes */ }
}

const AuthContext = createContext({ status: 'loading', user: null, authRequired: true })

export function AuthProvider({ children }) {
  const [state, setState] = useState({ status: 'loading', user: null, authRequired: true })

  const signOut = useCallback(() => {
    writeSession(null)
    setAccessToken(null)
    setState((s) => ({ ...s, status: 'signed-out', user: null }))
  }, [])

  useEffect(() => {
    onUnauthorized(signOut)
    const stored = readSession()
    if (stored) setAccessToken(stored.token)
    let cancelled = false
    Promise.all([
      api.get('/auth/config').catch(() => ({ auth_required: true })),
      stored ? api.get('/auth/me').catch(() => null) : Promise.resolve(null),
    ]).then(([config, me]) => {
      if (cancelled) return
      const authRequired = config?.auth_required !== false
      if (me) {
        setState({ status: 'signed-in', user: me, authRequired })
      } else {
        if (stored) {
          writeSession(null)
          setAccessToken(null)
        }
        setState({ status: 'signed-out', user: null, authRequired })
      }
    })
    return () => {
      cancelled = true
      onUnauthorized(null)
    }
  }, [signOut])

  const establish = useCallback((response, remember) => {
    const session = { token: response.access_token, expires_at: response.expires_at, user: response.user }
    setAccessToken(session.token)
    writeSession(session, remember)
    setState((s) => ({ ...s, status: 'signed-in', user: response.user }))
    return response.user
  }, [])

  const signIn = useCallback(async (email, password, remember = true) => {
    const response = await api.post('/auth/login', { email: email.trim(), password })
    return establish(response, remember)
  }, [establish])

  const register = useCallback(async (fullName, email, password) => {
    const response = await api.post('/auth/register', { full_name: fullName.trim(), email: email.trim(), password })
    return establish(response, true)
  }, [establish])

  const value = useMemo(() => ({ ...state, signIn, register, signOut }), [state, signIn, register, signOut])
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  return useContext(AuthContext)
}

// Pages of the app: signed-in users only (unless the backend runs with AUTH_REQUIRED=false).
export function RequireAuth({ children }) {
  const { status, authRequired } = useAuth()
  const location = useLocation()
  if (status === 'loading') return <div className="auth-page"><Loading text="Checking your session…" /></div>
  if (authRequired && status !== 'signed-in') return <Navigate to="/login" replace state={{ from: location }} />
  return children
}
