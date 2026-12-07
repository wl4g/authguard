import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { ProfilePage } from './account/ProfilePage'
import { SecurityPage } from './account/SecurityPage'
import { DashboardLayout } from './dashboard/DashboardLayout'
import { OverviewPage } from './dashboard/OverviewPage'
import { PolicyPage } from './dashboard/PolicyPage'
import { PrincipalPage } from './dashboard/PrincipalPage'
import { useAuth } from './core/AuthContext'
import { RegistrationPage } from './login/RegistrationPage'
import { LoginPage } from './login/LoginPage'
import { OidcCallback } from './login/oidc'

function Protected() {
  const { authentication, ready } = useAuth()
  if (!ready) return null
  return authentication ? <Outlet/> : <Navigate to="/login" replace/>
}

function HostedProtected() {
  const { authentication, ready } = useAuth()
  const location = useLocation()
  if (!ready) return null
  if (authentication) return <Outlet/>
  const destination = `${location.pathname}${location.search}`
  return <Navigate to={`/auth/login?return_to=${encodeURIComponent(destination)}`} replace/>
}

export function App() {
  return <Routes>
    <Route path="/auth/register" element={<RegistrationPage/>}/>
    <Route path="/auth/activate" element={<RegistrationPage/>}/>
    <Route path="/auth/login" element={<LoginPage/>}/>
    <Route path="/auth/oidc/callback" element={<OidcCallback/>}/>
    <Route element={<HostedProtected/>}><Route path="/auth/account/security" element={<SecurityPage/>}/><Route path="/auth/profile" element={<ProfilePage/>}/></Route>
    <Route path="/login" element={<LoginPage/>}/>
    <Route element={<Protected/>}><Route element={<DashboardLayout/>}>
      <Route index element={<OverviewPage/>}/>
      <Route path="policy" element={<PolicyPage/>}/>
      <Route path="principals" element={<PrincipalPage/>}/>
    </Route></Route>
    <Route path="*" element={<Navigate to="/" replace/>}/>
  </Routes>
}
