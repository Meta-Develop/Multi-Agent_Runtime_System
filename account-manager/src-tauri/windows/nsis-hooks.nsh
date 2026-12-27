; MARS Desktop suite installer hooks (Tauri v2 NSIS `installerHooks`).
;
; The suite installer is per-user (`installMode: currentUser`), so the bundled
; `mars.exe` directory ($INSTDIR) is added to / removed from the *current user's*
; PATH (HKCU\Environment\Path).
;
; Safety notes:
;  * $INSTDIR is never interpolated into the PowerShell command line. It travels
;    in the MARS_INSTALL_DIR environment variable, so no path can inject commands.
;  * PowerShell edits the raw (unexpanded) registry value, so other entries and
;    %VARIABLE% references are preserved and nothing is truncated to NSIS's
;    1024-character string limit (the old `ReadRegStr`/`WriteRegExpandStr` approach).
;  * Path is written as REG_EXPAND_SZ *first*. `[Environment]::SetEnvironmentVariable('Path', ...)`
;    is never used: it writes REG_SZ and broadcasts synchronously, so Explorer would cache an
;    unexpanded %USERPROFILE% PATH until sign-out. The WM_SETTINGCHANGE broadcast is instead
;    triggered afterwards by setting and clearing the throwaway user variable MARS_PATH_SYNC.
;  * powershell.exe is addressed through $SYSDIR, never by bare name (no planted binaries).
;  * Each expanded nsExec command line must stay below 1024 characters (checked by a test).
;  * Failures are logged but never abort the install or uninstall.
;  * Each script contains only single quotes and no backticks so it can sit inside
;    a backtick-quoted NSIS string and a double-quoted -Command argument. `$` is
;    written `$$` for NSIS.

!define MARS_PS_PREFIX `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "`

; Shared prologue: load the target dir ($n), the raw PATH entries ($p) and registry key ($k).
!define MARS_PS_LOAD "$$d=$$env:MARS_INSTALL_DIR;if(!$$d){exit 0};$$n=$$d.TrimEnd('\');$$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$$true);if(!$$k){exit 0};$$o=[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames;$$c=[string]$$k.GetValue('Path','',$$o);$$p=@($$c.Split(';')|Where-Object{$$_.Trim()});"

; Broadcast WM_SETTINGCHANGE without touching Path: setting then clearing a throwaway
; user variable makes Explorer re-read the (already written, REG_EXPAND_SZ) environment.
!define MARS_PS_BROADCAST "[Environment]::SetEnvironmentVariable('MARS_PATH_SYNC','1','User');[Environment]::SetEnvironmentVariable('MARS_PATH_SYNC',$$null,'User')"

; Add: skip when already present (case-insensitive, trailing-backslash-insensitive).
!define MARS_PS_ADD "${MARS_PS_LOAD}if($$p|Where-Object{$$_.Trim().TrimEnd('\') -ieq $$n}){exit 0};$$u=($$p+$$n) -join ';';$$k.SetValue('Path',$$u,'ExpandString');$$k.Close();${MARS_PS_BROADCAST}"

; Remove: drop every matching entry, keep all others untouched.
!define MARS_PS_REMOVE "${MARS_PS_LOAD}$$q=@($$p|Where-Object{$$_.Trim().TrimEnd('\') -ine $$n});if($$q.Count -eq $$p.Count){exit 0};$$u=$$q -join ';';if($$u){$$k.SetValue('Path',$$u,'ExpandString')}else{$$k.DeleteValue('Path',$$false)};$$k.Close();${MARS_PS_BROADCAST}"

!macro NSIS_HOOK_POSTINSTALL
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", t "$INSTDIR")'
  Push $0
  nsExec::ExecToLog `${MARS_PS_PREFIX}${MARS_PS_ADD}"`
  Pop $0
  Pop $0
  ; A PATH warning must never fail the install; the CLI is still usable by full path.
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", p 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", t "$INSTDIR")'
  Push $0
  nsExec::ExecToLog `${MARS_PS_PREFIX}${MARS_PS_REMOVE}"`
  Pop $0
  Pop $0
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", p 0)'
!macroend
