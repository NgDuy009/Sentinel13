@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
set "PHP=php"
if exist "C:\xampp\php\php.exe" set "PHP=C:\xampp\php\php.exe"
if exist "%~dp0..\..\php\php.exe" set "PHP=%~dp0..\..\php\php.exe"
echo Tao mot tai khoan MySQL rieng cho Sentinel tren localhost sau khi da cai dat.
echo Khong sua tai khoan SQL da co. Nen sao luu truoc khi thuc hien.
choice /C YN /N /M "Tiep tuc? [Y/N] "
if not "%errorlevel%"=="1" exit /b
"%PHP%" tools\provision.php --apply
pause
