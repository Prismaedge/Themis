import { useCallback, useEffect, useState } from 'react'
import { normalizeTheme, resolvedColorScheme, themeStorageKey, type ThemePreference } from './theme'

export function useThemisTheme() {
  const [preference, setPreference] = useState<ThemePreference>(() => normalizeTheme(window.localStorage.getItem(themeStorageKey)))

  useEffect(() => {
    const root = document.documentElement
    const system = window.matchMedia('(prefers-color-scheme: dark)')
    const apply = () => { root.style.colorScheme = resolvedColorScheme(preference, system.matches) }
    root.dataset.theme = preference
    window.localStorage.setItem(themeStorageKey, preference)
    apply()
    system.addEventListener('change', apply)
    return () => { system.removeEventListener('change', apply) }
  }, [preference])

  const changePreference = useCallback((next: ThemePreference) => setPreference(normalizeTheme(next)), [])
  return { preference, changePreference }
}
