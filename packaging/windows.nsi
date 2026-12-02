Unicode True
!include "MUI2.nsh"
!include "FileFunc.nsh"
Name "TFK Manager Native"
OutFile "..\target\release\TFK-Manager-Setup.exe"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\TFK Manager Native"
SetCompressor /SOLID lzma
!define MUI_ICON "..\assets\icon.ico"
!define MUI_UNICON "..\assets\icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\tfk-manager-native.exe"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
Section
  SetOutPath "$INSTDIR"
  File "..\target\release\tfk-manager-native.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\TFK Manager Native.lnk" "$INSTDIR\tfk-manager-native.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\TFKManagerNative" "DisplayName" "TFK Manager Native"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\TFKManagerNative" "UninstallString" '"$INSTDIR\uninstall.exe"'
SectionEnd
Section "Uninstall"
  Delete "$SMPROGRAMS\TFK Manager Native.lnk"
  Delete "$INSTDIR\tfk-manager-native.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\TFKManagerNative"
SectionEnd

Function .onInstSuccess
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/R" $1
  IfErrors done
  Exec '"$INSTDIR\tfk-manager-native.exe"'
  done:
FunctionEnd
