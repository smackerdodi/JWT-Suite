@echo off
rem Builds jwt-suite.jar from src\ with the JDK that ships with Open Suite.
rem No other toolchain is needed: the suite's classes are Java 25 and its
rem runtime includes javac and jar. A JDK older than 25 cannot compile
rem against them, so use the bundled one.
rem
rem Usage:
rem   build.bat "C:\path\to\OpenSuite"
rem or set OSROOT first and run build.bat with no argument.

setlocal
if not "%~1"=="" set "OSROOT=%~1"
if not defined OSROOT (
    echo Usage: build.bat ^<path to your Open Suite folder^>
    echo    or: set OSROOT=^<path to your Open Suite folder^> then run build.bat
    exit /b 1
)
if not exist "%OSROOT%\app" (
    echo "%OSROOT%" does not look like an Open Suite folder: no "app" directory in it.
    exit /b 1
)
if exist build rmdir /s /q build
"%OSROOT%\runtime\bin\javac.exe" -cp "%OSROOT%\app\*" -d build src\jwtsuite\JwtSuite.java || exit /b 1
mkdir build\META-INF\services
echo jwtsuite.JwtSuite> build\META-INF\services\opensuite.core.ToolModule
"%OSROOT%\runtime\bin\jar.exe" --create --file jwt-suite.jar -C build .
echo Built jwt-suite.jar
