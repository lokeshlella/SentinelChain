import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { Activity, Bug, FolderGit2, GitPullRequest, LayoutDashboard, LogOut } from 'lucide-react'
import Brand from './Brand.jsx'
import ErrorBoundary from './ErrorBoundary.jsx'
import { useAuth } from '../auth.jsx'
import { useFeatures } from '../features.jsx'
import { initials } from '../utils/auth.js'

// Signed-in layout: navy sidebar (navigation + account) and the page on the right.
export default function AppShell() {
  const { features, phase } = useFeatures()
  const { user, signOut } = useAuth()
  const navigate = useNavigate()

  function leave() {
    signOut()
    navigate('/login', { replace: true })
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <Brand to="/" sub={phase === 1 ? 'Phase-1 build' : 'Supply-chain security'} />
        <nav className="nav" aria-label="Main">
          <NavLink to="/dashboard"><LayoutDashboard size={18} />Dashboard</NavLink>
          <NavLink to="/repositories"><FolderGit2 size={18} />Repositories</NavLink>
          <NavLink to="/findings"><Bug size={18} />Findings</NavLink>
          {features.pull_requests && <NavLink to="/pull-requests"><GitPullRequest size={18} />Pull requests</NavLink>}
          <NavLink to="/health"><Activity size={18} />System health</NavLink>
        </nav>
        <div className="sidebar-foot">
          {user ? (
            <div className="user-card">
              <span className="avatar" aria-hidden="true">{initials(user.full_name)}</span>
              <div className="user-meta">
                <div className="user-name">{user.full_name}</div>
                <div className="user-email">{user.email}</div>
              </div>
              <button type="button" className="icon-btn" onClick={leave} title="Sign out" aria-label="Sign out">
                <LogOut size={17} />
              </button>
            </div>
          ) : (
            <p className="phase-note">Sign-in is turned off for this build (AUTH_REQUIRED=false).</p>
          )}
        </div>
      </aside>
      <div className="main">
        <main className="content">
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </main>
        <footer className="footer">
          {features.ai
            ? 'Findings are facts from OSV.dev and source scans. AI sections are model inferences and are labelled as such.'
            : 'Findings are facts from OSV.dev and deterministic source scans.'}
        </footer>
      </div>
    </div>
  )
}
