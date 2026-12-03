import { useState } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Mail, User } from 'lucide-react'
import AuthLayout from '../components/AuthLayout.jsx'
import PasswordInput from '../components/PasswordInput.jsx'
import { useAuth } from '../auth.jsx'
import { STRENGTH_LABELS, emailProblem, nameProblem, passwordProblem, passwordStrength } from '../utils/auth.js'

export default function Register() {
  const { status, authRequired, register } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const next = location.state?.from?.pathname || '/dashboard'
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  if (status === 'signed-in' || (status === 'signed-out' && !authRequired)) return <Navigate to={next} replace />

  const problems = {
    name: nameProblem(name),
    email: emailProblem(email),
    password: passwordProblem(password),
    confirm: confirm !== password ? 'Passwords do not match.' : (!confirm ? 'Repeat your password.' : null),
  }
  const show = (key) => (touched ? problems[key] : null)
  const strength = passwordStrength(password)

  async function submit(e) {
    e.preventDefault()
    setTouched(true)
    if (Object.values(problems).some(Boolean)) return
    setBusy(true)
    setError(null)
    try {
      await register(name, email, password)
      navigate(next, { replace: true })
    } catch (err) {
      setError(err.status === 0 ? 'The server cannot be reached. Check that the backend is running.' : err.message)
      setBusy(false)
    }
  }

  return (
    <AuthLayout
      heading="Know which dependencies put your code at risk."
      points={['Analyse GitHub or local Python and JavaScript projects', 'See the files and lines that import each vulnerable package', 'Validate upgrades in a Docker sandbox before a draft PR']}
    >
      <h1>Create your account</h1>
      <p className="page-sub">It takes a minute. Your password is stored only as a salted hash.</p>
      <form onSubmit={submit} noValidate>
        <label className="field" htmlFor="reg-name">
          Full name
          <div className="input-icon">
            <User size={16} />
            <input id="reg-name" className="input" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" placeholder="Lokesh Lella" aria-invalid={show('name') ? 'true' : undefined} autoFocus />
          </div>
          {show('name') && <span className="field-error">{problems.name}</span>}
        </label>
        <label className="field" htmlFor="reg-email">
          Email
          <div className="input-icon">
            <Mail size={16} />
            <input id="reg-email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" placeholder="you@example.com" aria-invalid={show('email') ? 'true' : undefined} />
          </div>
          {show('email') && <span className="field-error">{problems.email}</span>}
        </label>
        <label className="field" htmlFor="reg-password">
          Password
          <PasswordInput id="reg-password" value={password} onChange={setPassword} autoComplete="new-password" placeholder="At least 8 characters" invalid={!!show('password')} describedBy="reg-password-hint" />
          <div className="strength" data-score={strength} aria-hidden="true"><i /><i /><i /><i /></div>
          <span className="field-hint" id="reg-password-hint">
            {password ? `${STRENGTH_LABELS[strength]}. ` : ''}Use 8 or more characters with at least one letter and one number.
          </span>
          {show('password') && <span className="field-error">{problems.password}</span>}
        </label>
        <label className="field" htmlFor="reg-confirm">
          Confirm password
          <PasswordInput id="reg-confirm" value={confirm} onChange={setConfirm} autoComplete="new-password" placeholder="Repeat your password" invalid={!!show('confirm')} />
          {show('confirm') && <span className="field-error">{problems.confirm}</span>}
        </label>
        {error && <div className="alert error" role="alert">{error}</div>}
        <button type="submit" className="btn primary block" disabled={busy}>
          {busy ? <><span className="spinner light" />Creating account…</> : 'Create account'}
        </button>
      </form>
      <p className="auth-switch">Already have an account? <Link to="/login" state={location.state}>Sign in</Link></p>
    </AuthLayout>
  )
}
