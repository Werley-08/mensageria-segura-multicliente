@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
  echo Uso: scripts\executar.bat Classe [argumentos]
  exit /b 1
)
java -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -cp "out;out/*" %*
exit /b %errorlevel%
