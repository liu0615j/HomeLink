; 家链 HomeLink Windows 安装程序（Inno Setup 6）
; per-user 安装：免管理员，装到 %LOCALAPPDATA%\Programs\HomeLink，
; 桌面 + 开始菜单建「家链」快捷方式，设置/控制面板可卸载。
; 账户数据在 %LOCALAPPDATA%\HomeLink\link（与安装目录分离），
; 升级覆盖与卸载都不删账户数据，升级不用重新注册账户。
; 本文件须以 UTF-8 BOM 保存，否则 ISCC 读中文会乱码。
; CI 构建：ISCC /DAppVersion=v10 installer\HomeLink.iss
;   （先在仓库根目录构建出 家链.exe，产物 HomeLink-Windows-<版本>-Setup.exe）

#ifndef AppVersion
  #define AppVersion "v10"
#endif
#ifndef SourceExe
  #define SourceExe "..\家链.exe"
#endif

[Setup]
AppId={{B0DBA2E2-F55C-44D2-B217-B458B1858676}}
AppName=家链 HomeLink
AppVersion={#AppVersion}
AppVerName=家链 HomeLink {#AppVersion}
AppPublisher=HomeLink
DefaultDirName={localappdata}\Programs\HomeLink
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=..
OutputBaseFilename=HomeLink-Windows-{#AppVersion}-Setup
SetupIconFile=..\cmd\homelink\HomeLink.ico
UninstallDisplayIcon={app}\家链.exe
UninstallDisplayName=家链 HomeLink
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; 家链正在运行时不强杀（强杀会留下系统代理残留、断网）：
; AppMutex 检测到运行中就提示用户先正常退出（退出时程序会恢复网络），
; CloseApplications=no 表示安装器不自动关闭/重启任何程序。
AppMutex=Local\HomeLink-Panel
CloseApplications=no
RestartApplications=no

[Messages]
SetupAppRunningError=家链正在运行，安装程序不能直接覆盖它。%n%n请先退出家链：点家链窗口右上角的关闭按钮，在弹出的询问里选「是」退出程序（这样会先恢复网络，不会断网）；或在面板里点「退出」。%n%n退出后，再重新运行这个安装程序。
UninstallAppRunningError=家链正在运行，不能直接卸载。%n%n请先退出家链：点家链窗口右上角的关闭按钮，在弹出的询问里选「是」退出程序（这样会先恢复网络，不会断网）；或在面板里点「退出」。%n%n退出后，再重新卸载。

[Tasks]
Name: "desktopicon"; Description: "在桌面创建「家链」快捷方式"; GroupDescription: "快捷方式："

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "家链.exe"; Flags: ignoreversion

[Icons]
Name: "{autodesktop}\家链"; Filename: "{app}\家链.exe"; WorkingDir: "{app}"; IconFilename: "{app}\家链.exe"; Tasks: desktopicon
Name: "{autoprograms}\家链"; Filename: "{app}\家链.exe"; WorkingDir: "{app}"; IconFilename: "{app}\家链.exe"
Name: "{autoprograms}\卸载家链"; Filename: "{uninstallexe}"; IconFilename: "{app}\家链.exe"

[Run]
Filename: "{app}\家链.exe"; Description: "立即打开家链"; Flags: nowait postinstall skipifsilent
