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
;  * `[Environment]::SetEnvironmentVariable(..., 'User')` broadcasts the change.
;  * Failures are logged but never abort the install or uninstall.
;  * Each script contains only single quotes and no backticks so it can sit inside
;    a backtick-quoted NSIS string and a double-quoted -Command argument. `$` is
;    written `$$` for NSIS.

!define MARS_PS_PREFIX `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "`

; Shared prologue: load the target dir ($n), the raw PATH entries ($p) and registry key ($k).
!define MARS_PS_LOAD "$$d=$$env:MARS_INSTALL_DIR;if(!$$d){exit 0};$$n=$$d.TrimEnd('\');$$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$$true);if(!$$k){exit 0};$$o=[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames;$$c=[string]$$k.GetValue('Path','',$$o);$$p=@($$c.Split(';')|Where-Object{$$_.Trim()});"

; Add: skip when already present (case-insensitive, trailing-backslash-insensitive).
!define MARS_PS_ADD "${MARS_PS_LOAD}if($$p|Where-Object{$$_.Trim().TrimEnd('\') -ieq $$n}){exit 0};$$u=($$p+$$n) -join ';';[Environment]::SetEnvironmentVariable('Path',$$u,'User');$$k.SetValue('Path',$$u,'ExpandString');$$k.Close()"

; Remove: drop every matching entry, keep all others untouched.
!define MARS_PS_REMOVE "${MARS_PS_LOAD}$$q=@($$p|Where-Object{$$_.Trim().TrimEnd('\') -ine $$n});if($$q.Count -eq $$p.Count){exit 0};$$u=$$q -join ';';[Environment]::SetEnvironmentVariable('Path',$$u,'User');if($$u){$$k.SetValue('Path',$$u,'ExpandString')};$$k.Close()"

!macro NSIS_HOOK_POSTINSTALL
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", t "$INSTDIR")'
  nsExec::ExecToLog `${MARS_PS_PREFIX}${MARS_PS_ADD}"`
  Pop $0
  ; A PATH warning must never fail the install; the CLI is still usable by full path.
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", p 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", t "$INSTDIR")'
  nsExec::ExecToLog `${MARS_PS_PREFIX}${MARS_PS_REMOVE}"`
  Pop $0
  System::Call 'Kernel32::SetEnvironmentVariable(t "MARS_INSTALL_DIR", p 0)'
!macroend
