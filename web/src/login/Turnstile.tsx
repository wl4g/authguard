import { useEffect, useRef } from 'react'
import type { RegistrationMetadata } from '../core/api'
import { useTheme } from '../shared/theme'
import { useI18n } from '../shared/i18n'

type TurnstileApi = {
  render(container: HTMLElement, options: Record<string, unknown>): string
  remove(id: string): void
}

export function Turnstile({ config, onToken, onError }: {
  config: RegistrationMetadata['public']; onToken: (token: string) => void; onError: () => void
}) {
  const container = useRef<HTMLDivElement>(null)
  const { locale } = useI18n()
  const language = locale.startsWith('zh_') ? locale.replace('_', '-') : locale.split('_')[0]
  const { authguard_resolved_theme: theme } = useTheme()
  useEffect(() => {
    let disposed = false
    let frame: number | undefined
    let widget: string | undefined
    let size: 'compact' | 'flexible' | undefined
    const api = () => (window as Window & { turnstile?: TurnstileApi }).turnstile
    function render() {
      if (disposed || !container.current || !api()) return
      const nextSize = container.current.clientWidth < 300 ? 'compact' : 'flexible'
      if (widget && size === nextSize) return
      if (widget) api()!.remove(widget)
      onToken('')
      widget = api()!.render(container.current, {
        sitekey: config.siteKey, size: nextSize, theme, language,
        ...(config.action ? { action: config.action } : {}),
        callback: (token: string) => { if (!disposed) onToken(token) },
        'expired-callback': () => { if (!disposed) onToken('') },
        'error-callback': () => { if (!disposed) { onToken(''); onError() } },
      })
      size = nextSize
    }
    function scheduleRender() {
      if (frame !== undefined) cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => { frame = undefined; render() })
    }
    const observer = new ResizeObserver(scheduleRender)
    observer.observe(container.current!)
    let script = document.querySelector<HTMLScriptElement>('script[data-authguard-turnstile]')
    if (api()) scheduleRender()
    else {
      if (!script) {
        script = document.createElement('script')
        script.src = config.widgetScript; script.async = true; script.defer = true
        script.dataset.authguardTurnstile = 'true'
        document.head.appendChild(script)
      }
      script.addEventListener('load', scheduleRender)
      script.addEventListener('error', onError)
    }
    return () => {
      disposed = true; observer.disconnect()
      if (frame !== undefined) cancelAnimationFrame(frame)
      script?.removeEventListener('load', scheduleRender); script?.removeEventListener('error', onError)
      if (widget) api()?.remove(widget)
    }
  }, [config.siteKey, config.action, config.widgetScript, theme, language, onToken, onError])
  return <div ref={container} className="authguard-turnstile" data-testid="registration-turnstile"/>
}
