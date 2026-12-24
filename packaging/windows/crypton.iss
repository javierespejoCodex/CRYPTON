; Instalador de CRYPTON para Windows x86-64 (Inno Setup 6).
;
;   iscc /DAppVersion=1.1.1 /DBinDir=..\..\target\release packaging\windows\crypton.iss
;
; Instala por usuario (sin administrador) la aplicación de escritorio y la CLI.
; Desinstalar NO borra el almacén de claves (%APPDATA%\CRYPTON): contiene tus
; identidades y solo tú decides si se borra.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif

[Setup]
AppId={{CA4CCE5F-37B5-4D91-94C4-061CDA99D39C}
AppName=CRYPTON
AppVersion={#AppVersion}
AppVerName=CRYPTON {#AppVersion}
AppPublisher=Javier Espejo Sánchez (proyecto personal)
AppComments=Cifrado de archivos sin conexión. No es un producto homologado ni certificado.
DefaultDirName={autopf}\CRYPTON
DefaultGroupName=CRYPTON
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\..\LICENSE
OutputDir=..\..\target\installer
OutputBaseFilename=CRYPTON-{#AppVersion}-windows-x86_64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
UninstallDisplayIcon={app}\crypton-desktop.exe
UninstallDisplayName=CRYPTON {#AppVersion}

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
spanish.KeepData=Tu almacén de claves no se ha borrado. Está en %APPDATA%\CRYPTON; bórralo tú solo si ya no lo necesitas.
spanish.Associate=Abrir los contenedores .crp con CRYPTON al hacer doble clic
english.Associate=Open .crp containers with CRYPTON on double-click
spanish.FileType=Contenedor cifrado de CRYPTON
english.FileType=CRYPTON encrypted container
english.KeepData=Your key store was not deleted. It is in %APPDATA%\CRYPTON; delete it yourself only if you no longer need it.

[Tasks]
Name: "associate"; Description: "{cm:Associate}"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BinDir}\crypton-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\crypton.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\user-guide\*.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\AVISOS-DE-TERCEROS.txt"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; HKA: por usuario o por equipo, según el tipo de instalación. El tipo propio
; se borra al desinstalar; el valor por defecto de .crp solo se escribe si no
; lo usa otro programa y solo se borra si sigue siendo el nuestro (ver [Code]).
Root: HKA; Subkey: "Software\Classes\CRYPTON.Container"; ValueType: string; ValueData: "{cm:FileType}"; Flags: uninsdeletekey; Tasks: associate
Root: HKA; Subkey: "Software\Classes\CRYPTON.Container\DefaultIcon"; ValueType: string; ValueData: "{app}\crypton-desktop.exe,0"; Tasks: associate
Root: HKA; Subkey: "Software\Classes\CRYPTON.Container\shell\open\command"; ValueType: string; ValueData: """{app}\crypton-desktop.exe"" ""%1"""; Tasks: associate
Root: HKA; Subkey: "Software\Classes\.crp\OpenWithProgids"; ValueType: string; ValueName: "CRYPTON.Container"; ValueData: ""; Flags: uninsdeletevalue; Tasks: associate
Root: HKA; Subkey: "Software\Classes\.crp"; ValueType: string; ValueData: "CRYPTON.Container"; Tasks: associate; Check: ExtensionIsFree

[Icons]
Name: "{group}\CRYPTON"; Filename: "{app}\crypton-desktop.exe"
Name: "{group}\Guía de usuario"; Filename: "{app}\docs\README.md"
Name: "{group}\{cm:UninstallProgram,CRYPTON}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CRYPTON"; Filename: "{app}\crypton-desktop.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\crypton-desktop.exe"; Description: "{cm:LaunchProgram,CRYPTON}"; Flags: nowait postinstall skipifsilent

[Code]
function CrpOwner(): String;
begin
  Result := '';
  RegQueryStringValue(HKA, 'Software\Classes\.crp', '', Result);
end;

function ExtensionIsFree(): Boolean;
begin
  Result := (CrpOwner() = '') or (CrpOwner() = 'CRYPTON.Container');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (CrpOwner() = 'CRYPTON.Container') then
  begin
    RegDeleteValue(HKA, 'Software\Classes\.crp', '');
    RegDeleteKeyIfEmpty(HKA, 'Software\Classes\.crp\OpenWithProgids');
    RegDeleteKeyIfEmpty(HKA, 'Software\Classes\.crp');
  end;
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    MsgBox(CustomMessage('KeepData'), mbInformation, MB_OK);
end;
