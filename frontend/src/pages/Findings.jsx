import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { FileSearch } from 'lucide-react'
import { api } from '../api/client.js'
import Section from '../components/Section.jsx'
import Table from '../components/Table.jsx'
import StatusBadge from '../components/StatusBadge.jsx'
import Loading from '../components/Loading.jsx'
import ErrorBox from '../components/ErrorBox.jsx'
import { useFeatures } from '../features.jsx'
import { currentFindings, isImported } from '../utils/format.js'

const RISKS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

// "." is the repository root component; long lists are shortened.
function componentList(components) {
  const names = components.map((c) => (c === '.' ? 'root' : c))
  return names.length > 3 ? `${names.slice(0, 3).join(', ')} +${names.length - 3} more` : names.join(', ')
}

export default function Findings() {
  const { features } = useFeatures()
  const [findings, setFindings] = useState(null)
  const [analyses, setAnalyses] = useState([])
  const [repos, setRepos] = useState([])
  const [error, setError] = useState(null)
  const [risk, setRisk] = useState('')
  const [onlyImported, setOnlyImported] = useState(false)

  function load() {
    setError(null)
    Promise.all([api.get('/findings?limit=1000'), api.get('/analyses?limit=500'), api.get('/repositories')])
      .then(([f, a, r]) => {
        setFindings(Array.isArray(f) ? f : [])
        setAnalyses(Array.isArray(a) ? a : [])
        setRepos(Array.isArray(r) ? r : [])
      })
      .catch(setError)
  }
  useEffect(load, [])

  const repoName = useMemo(() => {
    const byAnalysis = new Map(analyses.map((a) => [a.analysis_id, a.repository_id]))
    const names = new Map(repos.map((r) => [r.repository_id, r.name]))
    return (f) => names.get(byAnalysis.get(f.analysis_id)) || `#${f.dependency?.repository_id ?? '?'}`
  }, [analyses, repos])

  const current = currentFindings(findings, analyses)
  const rows = current
    .filter((f) => !risk || String(f.risk_level).toUpperCase() === risk)
    .filter((f) => !onlyImported || isImported(f))

  return (
    <div>
      <p className="crumbs"><Link to="/dashboard">Dashboard</Link><span>/</span><span>Findings</span></p>
      <div className="page-head">
        <div className="grow">
          <h1>Findings</h1>
          <p className="page-sub">Vulnerable dependencies found by each repository's latest completed analysis, most severe first.</p>
        </div>
      </div>
      {error && <ErrorBox error={error} title="Could not load findings" onRetry={load} />}
      {!findings && !error && <Loading />}
      {findings && (
        <Section
          title={`${rows.length} of ${current.length} findings`}
          actions={
            <>
              <label className="check"><input type="checkbox" checked={onlyImported} onChange={(e) => setOnlyImported(e.target.checked)} />Imported by code only</label>
              <label className="field inline">
                Risk
                <select value={risk} onChange={(e) => setRisk(e.target.value)}>
                  {RISKS.map((r) => <option key={r} value={r}>{r ? r.charAt(0) + r.slice(1).toLowerCase() : 'All levels'}</option>)}
                </select>
              </label>
            </>
          }
        >
          <Table
            rows={rows}
            rowKey={(f) => f.finding_id}
            empty={current.length ? 'No findings match these filters.' : 'No findings yet. Run an analysis from a repository page.'}
            columns={[
              { key: 'finding_id', label: 'Finding', render: (f) => <Link to={`/findings/${f.finding_id}`}>#{f.finding_id}</Link> },
              { key: 'package', label: 'Package', render: (f) => <span className="mono">{f.dependency?.package_name} {f.dependency?.version || f.dependency?.version_spec || ''}</span> },
              { key: 'repo', label: 'Repository', render: (f) => repoName(f) },
              { key: 'vuln', label: 'Advisory', render: (f) => <span className="mono small nowrap">{f.vulnerability?.identifier}</span> },
              { key: 'severity', label: 'Severity', render: (f) => <StatusBadge value={f.vulnerability?.severity} /> },
              { key: 'cvss', label: 'CVSS', className: 'num', render: (f) => f.vulnerability?.cvss_score },
              { key: 'risk', label: 'Risk', render: (f) => <StatusBadge value={f.risk_level} fallback="Unknown" /> },
              features.ai && { key: 'impact', label: 'Impact', render: (f) => f.impact_level ? <StatusBadge value={f.impact_level} /> : null },
              { key: 'usage', label: 'In your code', render: (f) => (isImported(f)
                ? <span className="usage-yes"><FileSearch size={14} />{componentList(f.affected_components)}</span>
                : <span className="usage-no">No direct import</span>) },
            ].filter(Boolean)}
          />
        </Section>
      )}
    </div>
  )
}
