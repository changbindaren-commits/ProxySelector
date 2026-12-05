@echo off
cd /d "%~dp0"
set FW=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319
set OUT=%~1
if "%OUT%"=="" set OUT=..\DirectApp.exe
"%FW%\csc.exe" /nologo /codepage:65001 /optimize+ /platform:x64 /target:winexe /win32manifest:app.manifest /win32icon:app.ico /resource:Main.xaml,Main.xaml /lib:"%FW%\WPF" /out:"%OUT%" /r:PresentationFramework.dll /r:PresentationCore.dll /r:WindowsBase.dll /r:"%FW%\System.Xaml.dll" /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Xml.dll Engine.cs Apps.cs IpCheck.cs Traffic.cs MainWindow.cs Program.cs
