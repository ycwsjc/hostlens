import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './styles/liquid-glass.css'
import App from './App'

try {
  const saved = localStorage.getItem('hostlens-color-scheme')
  if (saved === 'light' || saved === 'dark') {
    const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
    if (meta) meta.content = saved
  }
} catch {
  // ignore storage errors
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)
