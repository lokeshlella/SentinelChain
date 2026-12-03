import { useState } from 'react'
import { Eye, EyeOff, Lock } from 'lucide-react'

// Password field with a lock icon and a show / hide toggle.
export default function PasswordInput({ id, value, onChange, autoComplete, invalid, placeholder, describedBy }) {
  const [visible, setVisible] = useState(false)
  return (
    <div className="input-icon">
      <Lock size={16} />
      <input
        id={id}
        className="input"
        type={visible ? 'text' : 'password'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        placeholder={placeholder}
        aria-invalid={invalid ? 'true' : undefined}
        aria-describedby={describedBy}
      />
      <button type="button" className="reveal" onClick={() => setVisible((v) => !v)} aria-label={visible ? 'Hide password' : 'Show password'}>
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  )
}
