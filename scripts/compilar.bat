@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
if not exist out mkdir out
if not exist out\gson-2.13.2.jar (
  curl.exe -fLsS https://repo.maven.apache.org/maven2/com/google/code/gson/gson/2.13.2/gson-2.13.2.jar -o out\gson-2.13.2.jar.tmp
  if errorlevel 1 exit /b 1
  move /y out\gson-2.13.2.jar.tmp out\gson-2.13.2.jar >nul
  if errorlevel 1 exit /b 1
)
rem Remove apenas classes geradas para nao manter classes de fontes excluidos.
del /q "out\*.class" >nul 2>&1
javac --release 21 -encoding UTF-8 -cp out\gson-2.13.2.jar -d out src\*.java
if errorlevel 1 exit /b 1
echo Compilacao concluida.
