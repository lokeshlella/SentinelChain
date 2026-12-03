import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api/client.js'
import Section from '../components/Section.jsx'
import Table from '../components/Table.jsx'
import StatusBadge from '../components/StatusBadge.jsx'
import Loading from '../components/Loading.jsx'
import ErrorBox from '../components/ErrorBox.jsx'
import { AddRepositoryForm } from './Dashboard.jsx'
import { fmtDate } from '../utils/format.js'

export default function Repositories() {
  const navigate = useNavigate()
  const [repos, setRepos] = useState(null)
  const [error, setError] = useState(null)

  function load() {
    setError(null)
    api.get('/repositories').then((list) => setRepos(Array.isArray(list) ? list : [])).catch(setError)
  }
  useEffect(load, [])

  return (
    <div>
      <p className="crumbs"><Link to="/dashboard">Dashboard</Link><span>/</span><span>Repositories</span></p>
      <div className="page-head">
        <div className="grow">
          <h1>Repositories</h1>
          <p className="page-sub">Every project Sentinel Chain has ingested, with the result of its latest analysis.</p>
        </div>
      </div>

      <Section title="Add a repository" subtitle="A GitHub URL (https://github.com/owner/repo) or the absolute path of a local project folder.">
        <AddRepositoryForm onCreated={(repo) => navigate(`/repositories/${repo.repository_id}`)} />
      </Section>

      {error && <ErrorBox error={error} title="Could not load repositories" onRetry={load} />}
      {!repos && !error && <Loading />}
      {repos && (
        <Section title={`All repositories (${repos.length})`}>
          <Table
            rows={repos}
            rowKey={(r) => r.repository_id}
            empty="No repositories yet. Add one above."
            columns={[
              { key: 'name', label: 'Name', render: (r) => <Link to={`/repositories/${r.repository_id}`}>{r.name || `#${r.repository_id}`}</Link> },
              { key: 'source_url', label: 'Source', render: (r) => <span className="mono small">{r.source_url}</span> },
              { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status === 'PENDING' ? 'INGESTING' : r.status} /> },
              { key: 'language', label: 'Language' },
              { key: 'dependencies_count', label: 'Dependencies', className: 'num' },
              { key: 'vulnerable_count', label: 'Vulnerable', className: 'num', render: (r) => <span className={r.vulnerable_count ? 'danger-text' : ''}>{r.vulnerable_count ?? 0}</span> },
              { key: 'risk', label: 'Overall risk', render: (r) => r.latest_analysis?.overall_risk ? <StatusBadge value={r.latest_analysis.overall_risk} /> : <span className="muted">Not analysed</span> },
              { key: 'created_at', label: 'Added', render: (r) => fmtDate(r.created_at) },
            ]}
          />
        </Section>
      )}
    </div>
  )
}
