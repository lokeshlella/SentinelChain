import { CircleCheck } from 'lucide-react'
import Brand from './Brand.jsx'

// Split card used by the sign-in and registration pages: navy brand panel + form.
export default function AuthLayout({ heading, points, children }) {
  return (
    <div className="auth-page">
      <div className="auth-card">
        <aside className="auth-side">
          <Brand to="/" sub="Supply-chain security" />
          <h2>{heading}</h2>
          <ul className="auth-points">
            {points.map((p) => (
              <li key={p}><CircleCheck size={18} />{p}</li>
            ))}
          </ul>
          <svg className="chain-art" viewBox="0 0 240 70" width="100%" height="70" aria-hidden="true">
            {[0, 1, 2, 3].map((i) => (
              <g key={i}>
                <rect x={8 + i * 58} y={20} width={46} height={30} rx={15} fill="none" stroke={i === 2 ? '#06b6d4' : '#2f4a7a'} strokeWidth="5" />
                {i < 3 && <line x1={48 + i * 58} y1={35} x2={72 + i * 58} y2={35} stroke="#2f4a7a" strokeWidth="5" strokeLinecap="round" />}
              </g>
            ))}
          </svg>
        </aside>
        <section className="auth-form">{children}</section>
      </div>
    </div>
  )
}
