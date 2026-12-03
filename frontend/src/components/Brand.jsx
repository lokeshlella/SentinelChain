import { Link } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'

// Logo mark + name. `to` makes it a link (home page by default).
export default function Brand({ to = '/', sub }) {
  return (
    <Link to={to} className="brand" aria-label="Sentinel Chain home">
      <span className="brand-mark"><ShieldCheck size={19} strokeWidth={2.4} /></span>
      <span className="brand-name">
        Sentinel Chain
        {sub && <span className="brand-sub">{sub}</span>}
      </span>
    </Link>
  )
}
