; NSIS installer for MultiNet Local (build on Windows: makensis installer.nsi)
; Per-user install: no administrator rights needed, nothing touches the firewall.
!define APPNAME "MultiNet Local"
!define VERSION "@VERSION@"
Name "${APPNAME}"
OutFile "multinet-local-setup-${VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\MultiNetLocal"
RequestExecutionLevel user
SetCompressor /SOLID lzma

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  SetOutPath $INSTDIR
  File /oname=multinetd.exe "..\..\target\release\multinetd.exe"
  File /oname=multinetctl.exe "..\..\target\release\multinetctl.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal" "Publisher" "MultiNet Local contributors"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal" "DisplayIcon" "$INSTDIR\multinetd.exe"
  ; Start at login (current user only, removable from Task Manager > Startup).
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MultiNetLocal" "$INSTDIR\multinetd.exe"
  CreateShortCut "$SMPROGRAMS\MultiNet Local.lnk" "$INSTDIR\multinetctl.exe" "open" "$INSTDIR\multinetd.exe"
  WriteUninstaller $INSTDIR\uninstall.exe
  ; Start the daemon now and open the dashboard.
  ExecWait '"$INSTDIR\multinetctl.exe" daemon'
  ExecShell "open" 'http://127.0.0.1:17923/'
SectionEnd

Section "Uninstall"
  ExecWait '"$INSTDIR\multinetctl.exe" daemon --stop'
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MultiNetLocal"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MultiNetLocal"
  Delete "$SMPROGRAMS\MultiNet Local.lnk"
  Delete $INSTDIR\multinetd.exe
  Delete $INSTDIR\multinetctl.exe
  Delete $INSTDIR\uninstall.exe
  RMDir $INSTDIR
  ; Downloads, config (%APPDATA%\multinet-local) and logs are left in place on purpose.
SectionEnd
