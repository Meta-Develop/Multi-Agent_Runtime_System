/// <reference types="vite/client" />
import { FileText, HardDrive, Palette } from 'lucide-react'
import { useState } from 'react'
import AccountAuthorityNotice from '@/components/AccountAuthorityNotice'
import PageHeader from '@/components/PageHeader'
import NotImplemented from '@/components/NotImplemented'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ThemeToggle,
} from '@/components/ui'
import { readThemePreference, type ThemePreference } from '@/lib/theme'
import thirdPartyNotice from '../../NOTICE?raw'

const THEME_DESCRIPTION: Record<ThemePreference, string> = {
  system: 'Following your operating system appearance.',
  light: 'Light theme is always used.',
  dark: 'Dark theme is always used.',
}

export default function Settings() {
  const [theme, setTheme] = useState<ThemePreference>(readThemePreference)
  return (
    <>
      <PageHeader
        title="Settings"
        description="Credential storage backend, backup retention, relay binding, and diagnostics."
      />
      <div className="grid gap-5">
        <Card role="region" aria-labelledby="appearance-heading">
          <CardHeader>
            <CardTitle id="appearance-heading">
              <Palette aria-hidden="true" className="size-4 text-ink-subtle" />
              Appearance
            </CardTitle>
            <CardDescription>
              Choose how MARS Desktop looks on this device.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <ThemeToggle showLabels onChange={setTheme} />
            <p className="text-sm text-ink-muted" role="status">
              {THEME_DESCRIPTION[theme]}
            </p>
          </CardContent>
        </Card>

        <div className="grid gap-4">
          <AccountAuthorityNotice />
          <Card role="region" aria-labelledby="storage-heading">
            <CardHeader>
              <CardTitle id="storage-heading">
                <HardDrive
                  aria-hidden="true"
                  className="size-4 text-ink-subtle"
                />
                Storage &amp; diagnostics
              </CardTitle>
              <CardDescription>
                Credential storage backend and backup behavior.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <NotImplemented requirement="FR-3">
                Storage backend selection appears once the keychain and
                encrypted-file stores are implemented.
              </NotImplemented>
            </CardContent>
          </Card>
        </div>

        <Card role="region" aria-labelledby="third-party-notices-heading">
          <CardHeader>
            <CardTitle id="third-party-notices-heading">
              <FileText aria-hidden="true" className="size-4 text-ink-subtle" />
              Third-party notices
            </CardTitle>
            <CardDescription>
              Open-source licenses bundled with this application.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre className="max-h-96 overflow-auto rounded-control border border-border-subtle bg-surface-raised p-4 font-mono text-xs leading-5 break-words whitespace-pre-wrap text-ink-muted">
              {thirdPartyNotice}
            </pre>
          </CardContent>
        </Card>
      </div>
    </>
  )
}
