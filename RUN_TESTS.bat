@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
set "PHP=php"
if exist "C:\xampp\php\php.exe" set "PHP=C:\xampp\php\php.exe"
if exist "%~dp0..\..\php\php.exe" set "PHP=%~dp0..\..\php\php.exe"
for %%T in (security_unit v8_unit v9_unit v10_unit v11_unit check) do (
  "%PHP%" "tests\%%T.php"
  if errorlevel 1 goto failed
)
echo Hoan tat. Tat ca kiem thu deu dat.
pause
exit /b 0
:failed
echo Co loi hoac chua chay duoc kiem thu. Xem dong phia tren.
pause
exit /b 1
