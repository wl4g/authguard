# React business UI integration

Default to completing the business React UI integration along with the Chart. Inspect the actual
package manager, React version, build tool, router, header dropdown, sidebar and session mechanism.
Do not stop at snippets: install dependencies, edit the real host configuration and mount the remote.
Use the pinned release's federation contract; a release without the remote entry must be upgraded
or reported as blocked, never silently replaced with an iframe.
Verify that the deployed release exposes each requested menu module as well; an older remote
entry with page exports alone cannot satisfy the menu contract. Upgrade or report the missing export.

Expose the Helm integration gate to the host through its existing public configuration mechanism.
When disabled, keep the host's original menu and routes, including direct navigation, and skip
remote registration, imports, preloads and session/API calls. For an image reused across
environments, conditionally register and load the remote through the host's federation runtime.
For environment-specific builds, conditionally configure the AuthGuard remote in the build.
Leave any unrelated federation remotes in place.

## Remote and routing contract

AuthGuard is an ESM Module Federation remote named `authguard`. Register it with explicit
`type: 'module'` and entry `/auth/assets/authguard-remoteEntry.js` on the **business Gateway origin**.
This path is already covered by the Web assets HTTPRoute; do not route the business catch-all to Web.
The stable entry must revalidate (`Cache-Control: no-cache`); hashed chunks can be immutable.
AuthGuard management calls use `/auth/management/api/*`, rewritten by the Chart to AuthZ `/api/*`.
Keep the host's own `/api/*` ownership. Enable AuthZ management API only when required and obtain
any management credential from the existing authorized server/session flow. Never put a shared
service API token in `VITE_*`, source files or a frontend bundle. An in-memory, short-lived token can
be passed as `authguard_api_token`; hiding menu items is not server-side authorization.

In shared IAM with a separate issuer origin, route `/auth/assets/*` through the business
Gateway to shared Web, preserving paths for dynamically loaded chunks. Route the embedded UI's
required AuthN paths (including `/auth/session`) and `/auth/management/api/*` to the approved
endpoints, using the correct Host, TLS trust and namespace permissions. For IAM in a different
cluster, use the operator-approved HTTPS proxy or backend instead of a cross-namespace Service
reference. Keep OIDC discovery
and redirects on the actual issuer. The business owns its RP callback and session and passes
the canonical USER token through `authguard_access_token` in memory where required. Use the
issuer's first-party cookies only on its own origin.

For a Vite host, install `@module-federation/vite` as a dev dependency with the host's package
manager, preserving its lockfile. Reuse an existing federation configuration. For a build with
the integration enabled, the static registration looks like this.

```ts
import { federation as authguard_federation } from '@module-federation/vite'
// Merge into the existing plugins array, retaining its framework plugin.
authguard_federation({
  name: 'authguard_business_host',
  shareStrategy: 'loaded-first',
  remotes: {
    authguard: { type: 'module', name: 'authguard', entry: '/auth/assets/authguard-remoteEntry.js' },
  },
  shared: {
    react: { singleton: true },
    'react-dom': { singleton: true },
    'react/jsx-runtime': { singleton: true },
  },
})
```

For Webpack/Rspack, use the corresponding Module Federation enhanced plugin with the same ESM
remote and singleton contract. Check the actual host/remote React compatibility; do not silently
force a second React copy. Copy/adapt [remote declarations](../assets/authguard-remotes.d.ts) into
the host's TypeScript include path. Retain the host's routing and authentication controls.

## Mount and navigation

- Add a left first-level `Access Management` / `访问管理` entry and a matching item in the existing
  top-right dropdown. Default to independently importing `LanguageMenuItem`, `ThemeMenuItem`
  and `AccessManagementMenuItem` into the host's existing dropdown; honor a requested subset and
  retain host-owned authentication, avatar, trigger and container. Inside that dropdown, use compact `EN / 中 / 繁 / 日語 / 한글 / DE / FR` language buttons and adjacent `Light / Dark`
  buttons with `aria-pressed` for direct selection; do not nest preference selects or submenus.
  Both navigation entries activate the **same** host route/state. Default to `/access-management/*`
  if the host has no convention. Remember the previous business route and preserve browser history.
- In that mode, replace the host body (sidebar + content) with `authguard/AccessManagement`; keep
  the business header mounted. The remote contains only its management sidebar and pages, never
  AuthGuard's standalone header/profile dropdown. Do not render both sidebars together.
- Pass `authguard_on_return` to restore the prior workspace route/sidebar, with a safe workspace
  fallback for direct deep links. The remote has a persistent lower-left return button for every
  selected page. Use client navigation, never a full-page reload for mode changes.
- Pass the host's current `authguard_locale` (`en_US`, `zh_CN`, `zh_TW`, `ja_JP`, `ko_KR`, `de_DE`, `fr_FR`) and `authguard_theme`
  (`light`/`dark`/`system`) as reactive props. Alternatively import `authguard/settings` and call
  `authguard_set_locale()` / `authguard_set_theme()`; these update mounted and future remotes.
  Controlled props take precedence over setters. Never change host HTML attributes from a remote.
- Default to all pages. Limit `authguard_modules` to `overview`, `policy`, `principals`,
  `accountSecurity` when explicitly requested. For a host-owned sidebar, import only the required
  `authguard/Overview`, `/Policy`, `/Principals`, `/AccountSecurity` modules. Each page accepts the
  same environment and return callback props and owns its providers; do not wrap host providers
  around it or import AuthGuard `main.tsx`.
- Lazy-load behind Suspense and an error boundary with a return action. The
  [host slot](../assets/authguard-access.tsx) is a starting point; adapt it to host styling and
  its error recovery convention. Preserve business state and header while loading or failing.

## Independently importable profile items

Each item is a separate default React export and contains its own Shadow DOM styles and
language/theme providers. Render only chosen imports inside the existing business dropdown;
never import AuthGuard's standalone profile trigger or nest another dropdown around an item.
`AccessManagementMenuItem` is a navigation button; `AccessManagement` is the sidebar/page UI.

| Remote | Additional props |
| --- | --- |
| `authguard/LanguageMenuItem` | `authguard_on_locale_change` for host synchronization |
| `authguard/ThemeMenuItem` | `authguard_on_theme_change` for host synchronization |
| `authguard/ProfileMenuItem` | Required `authguard_on_profile`; optional `authguard_disabled` |
| `authguard/AccessManagementMenuItem` | Required `authguard_on_access_management`; optional `authguard_disabled` |
| `authguard/ReturnToWorkspaceMenuItem` | Required `authguard_on_return` |
| `authguard/ApiTokenMenuItem` | Optional `authguard_api_token`; required `authguard_on_api_token_change` |
| `authguard/SignOutMenuItem` | Required `authguard_on_sign_out`; optional `authguard_after_sign_out` |

All accept `authguard_locale` and `authguard_theme`. Supply reactive host values **and** change
callbacks for two-way synchronization. Callbacks update the host's own locale/theme state and
therefore any controlled management pages. With no controlled values, menu changes synchronize
other mounted/future AuthGuard remotes and persist the existing AuthGuard preference keys;
the public `settings` setters also update uncontrolled items. Controlled props take precedence.
Language/theme items require no authentication provider, session fetch, host router or API token.
The host owns navigation and logout/session cleanup, including clearing its in-memory management
credential after successful sign-out; the credential item sends its value only to
the supplied callback and keeps no browser-storage copy. Do not add credential/sign-out items
unless the business UI needs them. Sign-out handles pending/error states and permits retry.

```tsx
const authguard_menu = {
  language: authguard_react.lazy(() => import('authguard/LanguageMenuItem')),
  theme: authguard_react.lazy(() => import('authguard/ThemeMenuItem')),
  access: authguard_react.lazy(() => import('authguard/AccessManagementMenuItem')),
}
// Inside the host dropdown's existing Suspense/error boundary:
<authguard_menu.language authguard_locale={authguard_locale} authguard_theme={authguard_theme}
  authguard_on_locale_change={authguard_set_locale}/>
<authguard_menu.theme authguard_locale={authguard_locale} authguard_theme={authguard_theme}
  authguard_on_theme_change={authguard_set_theme}/>
<authguard_menu.access authguard_locale={authguard_locale} authguard_theme={authguard_theme}
  authguard_on_access_management={() => authguard_navigate('/access-management')}/>
```

Create lazy imports outside render and mount them only when the host dropdown opens. Isolate
item load errors so the host and its remaining items stay usable. Reuse existing host styling
and recovery conventions. AuthGuard standalone access continues to compose the same item
implementations with its local router, API context and authenticated session.

## Isolation and acceptance

All AuthGuard CSS classes, variables, animations and new internal identifiers use `authguard-`
or `authguard_` prefixes. Remotes mount styles inside Shadow DOM, scope tokens to `.authguard-root`,
and own a MemoryRouter. Never copy global resets into the host or move remote dialogs to `body`.
Hosted Login Theme Packs target `.authguard-root[data-application-theme='<application-id>']` and
`data-authguard-theme`, with `--authguard-*` tokens.

Run the host's typecheck/build and real browser checks through the Gateway. Exercise both entry
points, every selected remote page, return from each page, repeated switches, back/forward,
refresh/deep link, locale/theme changes while mounted and unmounted, dark/system, narrow layouts,
remote load failure, session expiry and recovery. Assert exactly one sidebar and one host header,
no document-level preference/style changes, no host computed-style changes, no horizontal overflow,
no duplicate React errors and no remote entry requests before the first menu/page activation.
Repeat the ordinary host flow and a direct access-management link with integration disabled.
Assert zero requests for the remote entry, its chunks or AuthGuard APIs.
Verify each menu alone, the requested subset, empty/omitted selections, unselected-chunk laziness,
two-way settings changes, pending/failed sign-out and credential updates. Language/theme-only
menus must not fetch the session or management APIs. Test dropdown outside-click/Escape and
focus return across shadow boundaries, plus independent standalone settings. Report measured
switch latency and test evidence; never claim full backend E2E from mocked browser fixtures.

Use the repository standard runner (`runner.py --scenario 42`) for local production-bundle browser
acceptance. Preserve its round report/evidence paths; never write screenshots to a separate root.

## Employee Profile

Expose Profile in the host-owned top-right dropdown with `authguard/ProfileMenuItem` and mount `authguard/Profile` in a host route. It reuses the locale/theme/return props without importing AuthGuard's header. Use the first-party HttpOnly cookie, or supply the host's canonical USER token through `authguard_access_token` in memory. Profile never needs a management API token. Enable `authz.policy` and register projects and policy URNs through the management API. The Profile form uses each project's request rules. Delegated approvers review requests with their own USER sessions. Security/credential management remains available separately.
