import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { App } from './App'
import { AuthProvider } from './core/AuthContext'
import { ApiProvider } from './core/ApiContext'
import { I18nProvider } from './shared/i18n'
import { ThemeProvider } from './shared/theme'
import './shared/styles.css'

createRoot(document.getElementById('authguard-root')!).render(
  <StrictMode><ThemeProvider><I18nProvider><AuthProvider><ApiProvider><BrowserRouter><App/></BrowserRouter></ApiProvider></AuthProvider></I18nProvider></ThemeProvider></StrictMode>,
)
