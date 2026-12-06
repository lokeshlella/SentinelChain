import { Routes, Route, Link } from 'react-router-dom'
import Landing from './pages/Landing.jsx'
import Login from './pages/Login.jsx'
import Register from './pages/Register.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Repositories from './pages/Repositories.jsx'
import Findings from './pages/Findings.jsx'
import Health from './pages/Health.jsx'
import Repository from './pages/Repository.jsx'
import Analysis from './pages/Analysis.jsx'
import Finding from './pages/Finding.jsx'
import Remediation from './pages/Remediation.jsx'
import Validation from './pages/Validation.jsx'
import PullRequest from './pages/PullRequest.jsx'
import PullRequests from './pages/PullRequests.jsx'
import AppShell from './components/AppShell.jsx'
import Loading from './components/Loading.jsx'
import { RequireAuth } from './auth.jsx'
import { useFeatures } from './features.jsx'

function NotFound() {
  return (
    <div>
      <h1>Page not found</h1>
      <p className="muted">There is nothing at this address. <Link to="/dashboard">Go to the dashboard</Link>.</p>
    </div>
  )
}

// A page of a feature this build does not expose is "not found"; until the build is known, wait.
function Gate({ feature, children }) {
  const { loaded, features } = useFeatures()
  if (!loaded) return <Loading text="Loading…" />
  return features[feature] ? children : <NotFound />
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route element={<RequireAuth><AppShell /></RequireAuth>}>
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/repositories" element={<Repositories />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/health" element={<Health />} />
        <Route path="/repositories/:id" element={<Repository />} />
        <Route path="/analyses/:id" element={<Analysis />} />
        <Route path="/findings/:id" element={<Finding />} />
        <Route path="/remediations/:id" element={<Gate feature="remediation"><Remediation /></Gate>} />
        <Route path="/validations/:id" element={<Gate feature="validation"><Validation /></Gate>} />
        <Route path="/pull-requests" element={<Gate feature="pull_requests"><PullRequests /></Gate>} />
        <Route path="/pull-requests/:id" element={<Gate feature="pull_requests"><PullRequest /></Gate>} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}
