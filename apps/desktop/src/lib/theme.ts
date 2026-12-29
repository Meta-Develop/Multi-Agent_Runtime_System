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
/** Last known preference; used when storage is restricted. */
let memoryPreference: ThemePreference = 'system'
let hasUnpersistedPreference = false

function notifyTheme(): void {
  listeners.forEach((listener) => listener())
}

function readStoredThemePreference(event?: StorageEvent): ThemePreference {
  try {
    const storage = window.localStorage
    if (event?.storageArea && event.storageArea !== storage) {
      return memoryPreference
    }
    const stored = storage.getItem(THEME_STORAGE_KEY)
    memoryPreference = isThemePreference(stored) ? stored : 'system'
    hasUnpersistedPreference = false
  } catch {
    // Keep the last known preference when storage cannot be read.
  }
  return memoryPreference
}

/** Read the active preference, including any change that could not be saved. */
export function readThemePreference(): ThemePreference {
  return hasUnpersistedPreference
    ? memoryPreference
    : readStoredThemePreference()
}

export const getThemePreference = readThemePreference

function handleStorage(event: StorageEvent): void {
  if (event.key === null || event.key === THEME_STORAGE_KEY) {
    applyTheme(readStoredThemePreference(event))
    notifyTheme()
  }
}

/**
 * Subscribe to preference changes (this window and other windows via the
 * `storage` event). Returns an unsubscribe function.
 */
export function subscribeTheme(listener: () => void): () => void {
  listeners.add(listener)
  window.addEventListener('storage', handleStorage)
  return () => {
    listeners.delete(listener)
    if (listeners.size === 0) {
      window.removeEventListener('storage', handleStorage)
    }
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
    hasUnpersistedPreference = false
  } catch {
    hasUnpersistedPreference = true
  }
  applyTheme(preference)
  notifyTheme()
}

/** Apply the persisted preference at startup and return it. */
export function initTheme(): ThemePreference {
  const preference = readThemePreference()
  applyTheme(preference)
  notifyTheme()
  return preference
}
