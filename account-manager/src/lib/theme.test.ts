import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  THEME_STORAGE_KEY,
  applyTheme,
  initTheme,
  readThemePreference,
  setThemePreference,
} from '@/lib/theme'

describe('theme preference', () => {
  beforeEach(() => {
    window.localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
    initTheme()
  })
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('defaults to system and leaves data-theme unset', () => {
    expect(readThemePreference()).toBe('system')
    expect(initTheme()).toBe('system')
    expect(document.documentElement).not.toHaveAttribute('data-theme')
  })

  it('persists and applies explicit light and dark preferences', () => {
    setThemePreference('dark')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')

    setThemePreference('light')
    expect(document.documentElement).toHaveAttribute('data-theme', 'light')

    setThemePreference('system')
    expect(document.documentElement).not.toHaveAttribute('data-theme')
    expect(readThemePreference()).toBe('system')
  })

  it('restores a stored preference on init', () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    expect(initTheme()).toBe('dark')
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')
  })

  it('ignores unknown stored values', () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'sepia')
    expect(readThemePreference()).toBe('system')
  })

  it('survives restricted storage', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('denied')
    })
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('denied')
    })
    expect(readThemePreference()).toBe('system')
    expect(() => setThemePreference('dark')).not.toThrow()
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')
    applyTheme('system')
    expect(document.documentElement).not.toHaveAttribute('data-theme')
  })
})
