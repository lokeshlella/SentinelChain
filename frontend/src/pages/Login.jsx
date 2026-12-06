import { useState } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Mail } from 'lucide-react'
import AuthLayout from '../components/AuthLayout.jsx'
import PasswordInput from '../components/PasswordInput.jsx'
import { useAuth } from '../auth.jsx'
import { emailProblem } from '../utils/auth.js'

export default function Login() {
  const { status, authRequired, signIn } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const next = location.state?.from?.pathname || '/dashboard'
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  if (status === 'signed-in' || (status === 'signed-out' && !authRequired)) return <Navigate to={next} replace />

  const emailError = touched ? emailProblem(email) : null
  const passwordError = touched && !password ? 'Enter your password.' : null

  async function submit(e) {
    e.preventDefault()
    setTouched(true)
    if (emailProblem(email) || !password) return
    setBusy(true)
    setError(null)
    try {
      await signIn(email, password, remember)
      navigate(next, { replace: true })
    } catch (err) {
      setError(err.status === 0 ? 'The server cannot be reached. Check that the backend is running.' : err.message)
      setBusy(false)
    }
  }

  return (
    <AuthLayout
      heading="Secure every dependency. Prove every fix."
      points={['See which vulnerable packages your code imports', 'Follow each finding from advisory to validated upgrade', 'Review draft pull requests before anything merges']}
    >
      <h1>Welcome back</h1>
      <p className="page-sub">Sign in to open your security dashboard.</p>
      <form onSubmit={submit} noValidate>
        <label className="field" htmlFor="login-email">
          Email
          <div className="input-icon">
            <Mail size={16} />
            <input
              id="login-email"
              className="input"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="you@example.com"
              aria-invalid={emailError ? 'true' : undefined}
              aria-describedby={emailError ? 'login-email-error' : undefined}
              autoFocus
            />
          </div>
          {emailError && <span className="field-error" id="login-email-error">{emailError}</span>}
        </label>
        <label className="field" htmlFor="login-password">
          Password
          <PasswordInput
            id="login-password"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            placeholder="Your password"
            invalid={!!passwordError}
            describedBy={passwordError ? 'login-password-error' : undefined}
          />
          {passwordError && <span className="field-error" id="login-password-error">{passwordError}</span>}
        </label>
        <div className="form-row-between">
          <label className="check">
            <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            Keep me signed in
          </label>
        </div>
        {error && <div className="alert error" role="alert">{error}</div>}
        <button type="submit" className="btn primary block" disabled={busy}>
          {busy ? <><span className="spinner light" />Signing in…</> : 'Sign in'}
        </button>
      </form>
      <p className="auth-switch">New to Sentinel Chain? <Link to="/register" state={location.state}>Create an account</Link></p>
    </AuthLayout>
  )
}
