import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Bug, FileSearch, FolderGit2, GitPullRequest, Plus, ScanSearch } from 'lucide-react'
import { api } from '../api/client.js'
import Section from '../components/Section.jsx'
import Table from '../components/Table.jsx'
import StatusBadge from '../components/StatusBadge.jsx'
import Loading from '../components/Loading.jsx'
import ErrorBox from '../components/ErrorBox.jsx'
import SeverityDonut from '../components/SeverityDonut.jsx'
import { STAGE_LABELS, StageIcon, stageKeys, stageTone } from '../components/StageTracker.jsx'
import { useAuth } from '../auth.jsx'
import { useFeatures } from '../features.jsx'
import { countByRisk, currentFindings, fmtDate, fmtDuration, isActive, isImported } from '../utils/format.js'

function Kpi({ icon: Icon, color, value, label, note, to }) {
  const body = (
    <>
      <span className="kpi-icon" style={{ background: color }}><Icon size={20} /></span>
      <div>
        <div className="kpi-value">{value ?? '—'}</div>
        <div className="kpi-label">{label}</div>
        {note && <div className="kpi-note">{note}</div>}
      </div>
    </>
  )
  return to ? <Link className="kpi" to={to}>{body}</Link> : <div className="kpi">{body}</div>
}

export function AddRepositoryForm({ onCreated, autoFocus = false }) {
  const [sourceUrl, setSourceUrl] = useState('')
  const [branch, setBranch] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function submit(e) {
    e.preventDefault()
    if (!sourceUrl.trim()) {
      setError('Enter a GitHub URL or the path of a local project folder.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const payload = { source_url: sourceUrl.trim() }
      if (branch.trim()) payload.branch = branch.trim()
      const repo = await api.post('/repositories', payload)
      onCreated(repo)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <div className="add-repo">
        <input
          className="input"
          value={sourceUrl}
          onChange={(e) => setSourceUrl(e.target.value)}
          placeholder="https://github.com/owner/repo or /path/to/project"
          aria-label="Repository URL or local path"
          disabled={busy}
          autoFocus={autoFocus}
        />
        <input className="input branch" value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="Branch (optional)" aria-label="Branch" disabled={busy} />
        <button type="submit" className="btn primary" disabled={busy}>
          {busy ? <><span className="spinner light" />Adding…</> : <><Plus size={16} />Add repository</>}
        </button>
      </div>
      <p className="form-note mt">GitHub repositories are cloned and local folders are copied into Sentinel Chain's workspace. Your original is never modified.</p>
      {error && <ErrorBox error={error} title="Could not add the repository" />}
    </form>
  )
}

function LatestPipeline({ analysis }) {
  const { features } = useFeatures()
  if (!analysis) return <p className="muted">No analysis has run yet.</p>
  const keys = stageKeys(analysis.stages, features)
  return (
    <>
      <ul className="pipeline-list">
        {keys.map((k) => {
          const tone = stageTone(analysis.stages?.[k])
          return (
            <li key={k} data-tone={tone}>
              <span className="stage-dot"><StageIcon tone={tone} size={13} /></span>
              {STAGE_LABELS[k] || k}
              {tone !== 'ok' && <span className="stage-status"><StatusBadge value={analysis.stages?.[k]} /></span>}
            </li>
          )
        })}
      </ul>
      <p className="small muted mt">
        <Link to={`/analyses/${analysis.analysis_id}`}>Analysis #{analysis.analysis_id}</Link>
        {isActive(analysis.status) ? ' is running.' : `, finished in ${fmtDuration(analysis.started_at, analysis.completed_at) || '—'}.`}
      </p>
    </>
  )
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { features } = useFeatures()
  const { user } = useAuth()
  const [data, setData] = useState(null)
  const [repos, setRepos] = useState(null)
  const [findings, setFindings] = useState([])
  const [analyses, setAnalyses] = useState([])
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)

  function load() {
    setLoading(true)
    setError(null)
    Promise.all([api.get('/dashboard'), api.get('/repositories'), api.get('/findings?limit=1000'), api.get('/analyses?limit=500')])
      .then(([dash, list, allFindings, allAnalyses]) => {
        setData(dash)
        setRepos(Array.isArray(list) ? list : [])
        setFindings(Array.isArray(allFindings) ? allFindings : [])
        setAnalyses(Array.isArray(allAnalyses) ? allAnalyses : [])
      })
      .catch(setError)
      .finally(() => setLoading(false))
  }

  useEffect(load, [])

  const current = currentFindings(findings, analyses)
  const imported = current.filter(isImported)
  const top = current.slice(0, 5)
  const latest = analyses[0] || data?.recent_analyses?.[0] || null
  const noRepos = repos && repos.length === 0
  const firstName = user?.full_name?.split(' ')[0]

  return (
    <div>
      <div className="page-head">
        <div className="grow">
          <h1>Security overview</h1>
          <p className="page-sub">
            {firstName ? `Welcome back, ${firstName}. ` : ''}
            {latest && isActive(latest.status) && `Analysis #${latest.analysis_id} is running.`}
            {latest && !isActive(latest.status) && latest.completed_at && `Last analysis finished ${fmtDate(latest.completed_at)}.`}
            {!latest && (noRepos ? 'Add a repository to run the first analysis.' : 'Open a repository and start its first analysis.')}
          </p>
        </div>
        {!noRepos && (
          <button type="button" className="btn primary" onClick={() => setAdding((v) => !v)} aria-expanded={adding}>
            <Plus size={16} />{adding ? 'Close' : 'Add repository'}
          </button>
        )}
      </div>

      {(adding || noRepos) && (
        <Section title="Add a repository" subtitle="Register a GitHub repository or a local project, then start an analysis from its page.">
          <AddRepositoryForm autoFocus onCreated={(repo) => navigate(`/repositories/${repo.repository_id}`)} />
        </Section>
      )}

      {error && <ErrorBox error={error} title="Could not load the dashboard" onRetry={load} />}
      {loading && !data && <Loading />}

      {data && (
        <>
          <div className="kpis">
            <Kpi icon={FolderGit2} color="var(--signal-ink)" value={data.repositories} label="Repositories" note={`${data.analyses} ${data.analyses === 1 ? 'analysis' : 'analyses'} run`} to="/repositories" />
            <Kpi icon={Bug} color="var(--critical)" value={data.vulnerable_dependencies} label="Vulnerable dependencies" note={`of ${data.dependencies} dependencies`} />
            <Kpi icon={FileSearch} color="var(--high)" value={imported.length} label="Imported by your code" note={`of ${current.length} current findings`} to="/findings" />
            {features.pull_requests
              ? <Kpi icon={GitPullRequest} color="var(--ok)" value={data.pull_requests} label="Pull requests" note={`${data.validations} sandbox ${data.validations === 1 ? 'validation' : 'validations'}`} to="/pull-requests" />
              : <Kpi icon={ScanSearch} color="var(--ok)" value={data.analyses} label="Analyses" note="deterministic pipeline" />}
          </div>

          <div className="dash-row">
            <Section title="Risk by level" subtitle="Findings of each repository's latest completed analysis.">
              <SeverityDonut counts={countByRisk(current)} />
            </Section>
            <Section title="Top findings" actions={<Link className="btn small" to="/findings">View all</Link>}>
              <Table
                rows={top}
                rowKey={(f) => f.finding_id}
                empty="No findings yet. Run an analysis from a repository page."
                columns={[
                  { key: 'package', label: 'Package', render: (f) => <Link className="mono" to={`/findings/${f.finding_id}`}>{f.dependency?.package_name} {f.dependency?.version || ''}</Link> },
                  { key: 'vuln', label: 'Advisory', render: (f) => <span className="mono small nowrap">{f.vulnerability?.identifier}</span> },
                  { key: 'risk', label: 'Risk', render: (f) => <StatusBadge value={f.risk_level} fallback="Unknown" /> },
                  { key: 'usage', label: 'In your code', render: (f) => (isImported(f)
                    ? <span className="usage-yes"><FileSearch size={14} />Imported</span>
                    : <span className="usage-no">No direct import</span>) },
                ]}
              />
            </Section>
            <Section title="Latest pipeline">
              <LatestPipeline analysis={latest} />
            </Section>
          </div>

          <Section title="Repositories" actions={<Link className="btn small" to="/repositories">Manage</Link>}>
            <Table
              rows={repos || data.recent_repositories}
              rowKey={(r) => r.repository_id}
              empty="No repositories yet. Add one above."
              columns={[
                { key: 'name', label: 'Name', render: (r) => (
                  <span>
                    <Link to={`/repositories/${r.repository_id}`}>{r.name || `#${r.repository_id}`}</Link>
                    {r.status && r.status !== 'READY' && <> <StatusBadge value={r.status === 'PENDING' ? 'INGESTING' : r.status} /></>}
                  </span>
                ) },
                { key: 'source_type', label: 'Source', render: (r) => <span className="badge neutral">{r.source_type === 'github' ? 'GitHub' : 'Local'}</span> },
                { key: 'language', label: 'Language' },
                { key: 'dependencies_count', label: 'Dependencies', className: 'num' },
                { key: 'vulnerable_count', label: 'Vulnerable', className: 'num', render: (r) => <span className={r.vulnerable_count ? 'danger-text' : ''}>{r.vulnerable_count ?? 0}</span> },
                { key: 'latest', label: 'Latest analysis', render: (r) => r.latest_analysis ? (
                  <Link to={`/analyses/${r.latest_analysis.analysis_id}`}>#{r.latest_analysis.analysis_id} <StatusBadge value={r.latest_analysis.status} /></Link>
                ) : <span className="muted">Not analysed</span> },
                { key: 'risk', label: 'Overall risk', render: (r) => r.latest_analysis?.overall_risk ? <StatusBadge value={r.latest_analysis.overall_risk} /> : null },
              ]}
            />
          </Section>

          <Section title="Recent analyses">
            <Table
              rows={data.recent_analyses}
              rowKey={(a) => a.analysis_id}
              empty="No analyses yet."
              columns={[
                { key: 'analysis_id', label: 'Analysis', render: (a) => <Link to={`/analyses/${a.analysis_id}`}>#{a.analysis_id}</Link> },
                { key: 'repository_id', label: 'Repository', render: (a) => <Link to={`/repositories/${a.repository_id}`}>{repos?.find((r) => r.repository_id === a.repository_id)?.name || `#${a.repository_id}`}</Link> },
                { key: 'status', label: 'Status', render: (a) => <StatusBadge value={a.status} /> },
                { key: 'overall_risk', label: 'Overall risk', render: (a) => a.overall_risk ? <StatusBadge value={a.overall_risk} /> : null },
                { key: 'dependencies_count', label: 'Dependencies', className: 'num' },
                { key: 'findings_count', label: 'Findings', className: 'num' },
                { key: 'created_at', label: 'Started', render: (a) => fmtDate(a.started_at || a.created_at) },
                { key: 'duration', label: 'Duration', render: (a) => isActive(a.status) ? <span className="muted">running…</span> : fmtDuration(a.started_at, a.completed_at) },
              ]}
            />
          </Section>
        </>
      )}
    </div>
  )
}
