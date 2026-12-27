#ifndef AppVersion
  #define AppVersion "1.0.5"
#endif

[Setup]
AppId={{D3F8B41A-7C2E-4E9B-8A15-6F3C92D14E80}}
AppName=HFUT WebVPN Clash · 校园内网助手
AppVersion={#AppVersion}
AppVerName=HFUT WebVPN Clash {#AppVersion}
AppPublisher=HFUT-WebVPN-Clash
AppPublisherURL=https://github.com/xiaozhangwangxue/hfut-webvpn-clash
AppSupportURL=https://github.com/xiaozhangwangxue/hfut-webvpn-clash/issues
DefaultDirName={localappdata}\Programs\HFUT-WebVPN-Clash
DefaultGroupName=HFUT WebVPN Clash
DisableProgramGroupPage=yes
DisableDirPage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist_installer
OutputBaseFilename=HFUT-WebVPN-Clash-Setup-x64
SetupIconFile=assets\app.ico
UninstallDisplayIcon={app}\HFUT-WebVPN-Clash.exe
UninstallDisplayName=HFUT WebVPN Clash · 校园内网助手
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Messages]
SetupWindowTitle=安装 - %1
WelcomeLabel1=欢迎使用 [name] 安装向导
WelcomeLabel2=本程序无需提前安装 Python 或浏览器，安装完成后即可一键获取合工大 WebVPN Cookie、生成 FlClash/Clash 订阅并提供本机 AI 直连代理。%n%n建议在继续之前先关闭正在运行的旧版本。
ButtonNext=下一步(&N)
ButtonBack=上一步(&B)
ButtonCancel=取消(&C)
ButtonInstall=立即安装(&I)
ButtonFinish=完成(&F)
ButtonYes=是(&Y)
ButtonNo=否(&N)
SelectDirLabel3=安装程序将把程序文件安装到以下文件夹（默认无需管理员权限）。
SelectTasksLabel2=请选择要执行的附加任务：
ReadyLabel1=安装程序已准备好将 [name] 安装到您的计算机。
InstallingLabel=正在安装 [name]，请稍候…
FinishedHeadingLabel=[name] 安装完成
FinishedLabel=安装程序已成功完成安装。点击「完成」后即可启动软件并登录使用。
UninstallAppTitle=卸载 %1
UninstallAppFullTitle=卸载 %1
ConfirmUninstall=确定要从您的计算机中卸载 %1 吗？

[CustomMessages]
LaunchAfterInstall=立即启动 HFUT WebVPN Clash
CreateDesktopIcon=创建桌面快捷方式
EnableAutoStart=开机自动启动（最小化到系统托盘）
RemoveUserDataPrompt=是否同时删除本地配置、凭据与根证书数据？%n（路径：%1）%n%n提示：保留配置可方便日后重新安装或升级。

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: checkedonce
Name: "autostart"; Description: "{cm:EnableAutoStart}"; Flags: unchecked

[Files]
Source: "dist\HFUT-WebVPN-Clash\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\HFUT WebVPN Clash"; Filename: "{app}\HFUT-WebVPN-Clash.exe"; IconFilename: "{app}\HFUT-WebVPN-Clash.exe"
Name: "{autodesktop}\HFUT WebVPN Clash"; Filename: "{app}\HFUT-WebVPN-Clash.exe"; IconFilename: "{app}\HFUT-WebVPN-Clash.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "HFUT-WebVPN-Clash"; ValueData: """{app}\HFUT-WebVPN-Clash.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\HFUT-WebVPN-Clash.exe"; Description: "{cm:LaunchAfterInstall}"; Flags: nowait postinstall skipifsilent

[Code]
procedure StopRunningApp();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM HFUT-WebVPN-Clash.exe /T /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningApp();
  Sleep(400);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningApp();
    Sleep(300);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'HFUT-WebVPN-Clash');
    DataDir := ExpandConstant('{localappdata}\HFUT-WebVPN-Clash');
    if DirExists(DataDir) then
    begin
      if MsgBox(FmtMessage(CustomMessage('RemoveUserDataPrompt'), [DataDir]), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
