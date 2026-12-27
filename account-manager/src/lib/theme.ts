export type ThemePreference = 'system' | 'light' | 'dark'

export const THEME_STORAGE_KEY = 'mars-desktop-theme'
export const THEME_PREFERENCES: readonly ThemePreference[] = [
  'system',
  'light',
  'dark',
]

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark'
}

/** Read the persisted preference; storage may be missing or restricted. */
export function readThemePreference(): ThemePreference {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY)
    return isThemePreference(stored) ? stored : 'system'
  } catch {
    return 'system'
  }
}

/**
 * Reflect a preference on `<html data-theme>`. `system` removes the attribute
 * so the `prefers-color-scheme` media query decides.
 */
export function applyTheme(preference: ThemePreference): void {
  const root = document.documentElement
  if (preference === 'system') {
    root.removeAttribute('data-theme')
  } else {
    root.setAttribute('data-theme', preference)
  }
}

/** Persist (best effort) and apply a preference. */
export function setThemePreference(preference: ThemePreference): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, preference)
  } catch {
    // Restricted storage: the preference still applies for this window.
  }
  applyTheme(preference)
}

/** Apply the persisted preference at startup and return it. */
export function initTheme(): ThemePreference {
  const preference = readThemePreference()
  applyTheme(preference)
  return preference
}
