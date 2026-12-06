[Setup]
AppName=SMG Native Inno Fixture
AppVersion=1.0
DefaultDirName={autopf}\SMGNativeFixture
OutputDir=out
OutputBaseFilename=setup
PrivilegesRequired=lowest

[Files]
Source: "game.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "payload.txt"; DestDir: "{app}\data"; Flags: ignoreversion

[Run]
Filename: "{app}\bin\game.exe"; Flags: postinstall skipifsilent
