import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import '@fontsource-variable/instrument-sans/wdth.css'
import '@fontsource-variable/jetbrains-mono'
import App from './App.jsx'
import { AuthProvider } from './auth.jsx'
import { FeaturesProvider } from './features.jsx'
import './styles.css'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <FeaturesProvider>
        <AuthProvider>
          <App />
        </AuthProvider>
      </FeaturesProvider>
    </BrowserRouter>
  </React.StrictMode>,
)
