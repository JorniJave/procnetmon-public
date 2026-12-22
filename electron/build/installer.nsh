; ProcNetMon NSIS extras — official publisher metadata
!include LogicLib.nsh

!macro customHeader
  !define MUI_FINISHPAGE_LINK "Official site: https://procnetmon.xyz"
  !define MUI_FINISHPAGE_LINK_LOCATION "https://procnetmon.xyz"
!macroend

!macro customInstall
  DetailPrint "ProcNetMon: official build from https://procnetmon.xyz"
  DetailPrint "ProcNetMon: checking Npcap…"
  IfFileExists "$SYSDIR\Npcap\wpcap.dll" npcap_ok
  IfFileExists "$SYSDIR\wpcap.dll" npcap_ok

  IfFileExists "$INSTDIR\resources\tools\npcap\install_npcap.cmd" 0 npcap_missing
    ; Free Npcap has no silent (/S) mode — interactive wizard (OEM-only for /S)
    DetailPrint "ProcNetMon: launching Npcap setup (interactive)…"
    nsExec::ExecToLog '"$INSTDIR\resources\tools\npcap\install_npcap.cmd"'
    Pop $0
    DetailPrint "Npcap installer exit code: $0"
    Goto npcap_done

  npcap_missing:
    DetailPrint "WARNING: Npcap installer not bundled"
    Goto npcap_done

  npcap_ok:
    DetailPrint "Npcap already present"
  npcap_done:

  ; Drop redundant uninstallerIcon.ico; use ProcNetMon.exe as DisplayIcon
  Delete "$INSTDIR\uninstallerIcon.ico"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "DisplayIcon" "$INSTDIR\ProcNetMon.exe"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "Publisher" "ProcNetMon"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "URLInfoAbout" "https://procnetmon.xyz"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "HelpLink" "https://procnetmon.xyz"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "URLUpdateInfo" "https://procnetmon.xyz/api/v1/dl/setup"
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "DisplayVersion" "2.0.3"

  ; Make %ProgramData%\ProcNetMon writable for Users (fixes EPERM after elevated installs)
  nsExec::ExecToLog 'cmd /c mkdir "%ProgramData%\ProcNetMon" 2>nul & icacls "%ProgramData%\ProcNetMon" /grant *S-1-5-32-545:(OI)(CI)M /T /C /Q'
  Pop $0
!macroend
