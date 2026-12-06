import { Link } from 'react-router-dom'
import { Container, FileSearch, GitPullRequest, Network, Package, ShieldAlert, ShieldCheck, Sparkles, Wrench } from 'lucide-react'
import Brand from '../components/Brand.jsx'
import { useAuth } from '../auth.jsx'

const REPO_URL = 'https://github.com/lokeshlella/SentinelChain'

// One real finding of the bundled demo project (examples/demo-project), followed link by link.
const CHAIN = [
  { icon: Package, kicker: 'Declared in requirements.txt', value: <>requests <code>2.30.0</code></> },
  { icon: ShieldAlert, tone: 'medium', kicker: 'Advisory from OSV.dev', value: <><code>GHSA-j8r2-6x86-q33q</code> CVSS 6.1, medium</> },
  { icon: FileSearch, tone: 'danger', kicker: 'Imported by your code', value: <><code>services/weather.py</code> line 12</> },
  { icon: Wrench, tone: 'signal', kicker: 'First release without the advisories', value: <>requests <code>2.33.0</code></> },
  { icon: Container, tone: 'ok', kicker: 'Docker sandbox', value: 'Install, tests and OSV re-scan passed' },
  { icon: GitPullRequest, tone: 'ok', kicker: 'Draft pull request', value: 'Opened for developer review' },
]

const STEPS = [
  {
    title: 'Ingest and extract',
    text: 'Clones a GitHub repository or copies a local folder, profiles its components and lists every dependency with its version.',
    code: 'requirements.txt  package-lock.json',
  },
  {
    title: 'Detect and map',
    text: 'Checks each package against OSV.dev and writes components, dependencies and advisories to a Neo4j knowledge graph.',
    code: '(:Component)-[:USES]->(:Dependency)',
  },
  {
    title: 'Prove usage and impact',
    text: 'Finds the files and lines that import each vulnerable package. Local AI agents then reason about impact and risk from that evidence.',
    code: 'weather.py:12  import requests',
  },
  {
    title: 'Fix and validate',
    text: 'Picks a fixed version, applies it to a temporary copy, runs install, tests and an OSV re-scan in Docker, then opens a draft PR.',
    code: 'requests 2.30.0 → 2.33.0',
  },
]

const EVIDENCE = [
  { where: 'src/weather_notes/services/weather.py:12', pkg: 'requests 2.30.0', detail: <code>import requests</code> },
  { where: 'src/widget/format.js:6', pkg: 'lodash 4.17.15', detail: <code>{"const _ = require('lodash');"}</code> },
  { where: 'No direct import', pkg: 'Jinja2 3.1.5', detail: 'Pinned in requirements.txt, but no file imports it directly' },
]

function Actions({ variant = 'nav' }) {
  const { status, authRequired } = useAuth()
  const signedIn = status === 'signed-in' || !authRequired
  const ghost = variant === 'nav' ? 'btn ghost' : 'btn ghost'
  if (signedIn) return <Link className="btn accent" to="/dashboard">Open dashboard</Link>
  return (
    <>
      <Link className={variant === 'hero' ? 'btn accent' : ghost} to={variant === 'hero' ? '/register' : '/login'}>
        {variant === 'hero' ? 'Create an account' : 'Sign in'}
      </Link>
      <Link className={variant === 'hero' ? ghost : 'btn accent'} to={variant === 'hero' ? '/login' : '/register'}>
        {variant === 'hero' ? 'Sign in' : 'Create account'}
      </Link>
    </>
  )
}

export default function Landing() {
  return (
    <div className="lp">
      <header className="lp-nav">
        <Brand to="/" />
        <nav className="lp-links" aria-label="Page sections">
          <a href="#how">How it works</a>
          <a href="#evidence">Evidence</a>
          <a href={REPO_URL} target="_blank" rel="noreferrer">Source code</a>
        </nav>
        <div className="lp-actions"><Actions /></div>
      </header>

      <section className="lp-hero">
        <div>
          <h1>Fix risky dependencies with proof.</h1>
          <p className="lp-lede">
            Sentinel Chain checks every dependency of your repository against OSV.dev, shows exactly where your code
            imports the vulnerable ones, and validates the safer version in a Docker sandbox before it proposes a
            draft pull request.
          </p>
          <div className="lp-cta"><Actions variant="hero" /></div>
          <p className="lp-sources">
            Works with <strong>Python</strong> and <strong>JavaScript</strong> projects from GitHub or a local folder.
            The AI agents use a local model through Ollama, so source code is never sent to an external AI service.
          </p>
        </div>

        <figure className="chain" aria-label="Evidence chain for requests 2.30.0">
          <div className="chain-head">
            <div>
              <div className="chain-title">One finding, end to end</div>
              <div className="chain-sub">From the bundled demo project</div>
            </div>
            <span className="badge sev-medium">Medium</span>
          </div>
          <ol className="chain-links">
            {CHAIN.map(({ icon: Icon, tone, kicker, value }) => (
              <li key={kicker} className="chain-link" data-tone={tone}>
                <span className="chain-node"><Icon size={16} strokeWidth={2.2} /></span>
                <div>
                  <div className="chain-kicker">{kicker}</div>
                  <div className="chain-value">{value}</div>
                </div>
              </li>
            ))}
          </ol>
          <figcaption className="chain-foot">Each link is stored as evidence and exported in the finding's report.</figcaption>
        </figure>
      </section>

      <section className="lp-section" id="how">
        <h2>From repository to reviewed fix</h2>
        <p className="lp-intro">The same four-stage pipeline runs on every repository, and every stage keeps its results so you can check them later.</p>
        <ol className="steps">
          {STEPS.map((s) => (
            <li key={s.title}>
              <h3>{s.title}</h3>
              <p>{s.text}</p>
              <code>{s.code}</code>
            </li>
          ))}
        </ol>
      </section>

      <section className="lp-section" id="evidence" style={{ paddingTop: 8 }}>
        <div className="lp-split">
          <div>
            <h2>Facts first, inferences labelled</h2>
            <p className="lp-intro">A version number on a list is not the same as a vulnerable call in your code. Sentinel Chain separates what it observed from what the model concluded.</p>
            <ul className="lp-points">
              <li>
                <span className="kpi-icon" style={{ background: 'var(--signal-ink)' }}><Network size={19} /></span>
                <div><h3>Observed facts</h3><p>Advisories, CVSS scores and fixed versions come from OSV.dev. Files and lines come from scanning your source.</p></div>
              </li>
              <li>
                <span className="kpi-icon" style={{ background: 'var(--medium)' }}><Sparkles size={19} /></span>
                <div><h3>Inferences, marked as such</h3><p>Impact and risk reasoning from the AI agents is shown separately, and risk is never set below what the advisory's severity supports.</p></div>
              </li>
              <li>
                <span className="kpi-icon" style={{ background: 'var(--ok)' }}><ShieldCheck size={19} /></span>
                <div><h3>Nothing merges on its own</h3><p>Changes are made in a temporary copy, validated in Docker and proposed as a draft pull request for you to review.</p></div>
              </li>
            </ul>
          </div>
          <div className="lp-panel">
            <div className="lp-panel-head">
              <span>Source usage in the demo project</span>
              <span className="tag fact">Fact</span>
            </div>
            {EVIDENCE.map((e) => (
              <div key={e.pkg} className="evidence-row">
                <span className="mono">{e.where}</span>
                <span className="badge neutral">{e.pkg}</span>
                <span className="muted">{e.detail}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      <footer className="lp-foot">
        <span>Sentinel Chain: Agentic AI for Secure Software Supply Chains</span>
        <span>B.Tech major project, GRIET (Batch E4)</span>
      </footer>
    </div>
  )
}
