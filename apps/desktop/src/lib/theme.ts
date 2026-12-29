import { useSyncExternalStore } from 'react'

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

const listeners = new Set<() => void>()
/** Last preference set in this window; used when storage is restricted. */
let memoryPreference: ThemePreference = 'system'

function notifyTheme(): void {
  listeners.forEach((listener) => listener())
}

/** Read the persisted preference; storage may be missing or restricted. */
export function readThemePreference(): ThemePreference {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY)
    return isThemePreference(stored) ? stored : 'system'
  } catch {
    return memoryPreference
  }
}

export const getThemePreference = readThemePreference

/**
 * Subscribe to preference changes (this window and other windows via the
 * `storage` event). Returns an unsubscribe function.
 */
export function subscribeTheme(listener: () => void): () => void {
  listeners.add(listener)
  const onStorage = (event: StorageEvent) => {
    if (event.key === null || event.key === THEME_STORAGE_KEY) {
      applyTheme(readThemePreference())
      listener()
    }
  }
  window.addEventListener('storage', onStorage)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', onStorage)
  }
}

/** Live theme preference shared by every consumer. */
export function useThemePreference(): ThemePreference {
  return useSyncExternalStore(
    subscribeTheme,
    readThemePreference,
    () => 'system',
  )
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
  memoryPreference = preference
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, preference)
  } catch {
    // Restricted storage: the preference still applies for this window.
  }
  applyTheme(preference)
  notifyTheme()
}

/** Apply the persisted preference at startup and return it. */
export function initTheme(): ThemePreference {
  const preference = readThemePreference()
  memoryPreference = preference
  applyTheme(preference)
  notifyTheme()
  return preference
}
