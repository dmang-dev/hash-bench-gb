@echo off
REM Build wrapper for hash-bench-gb (GBDK-2020).
REM
REM Single 32 KB ROM-only cartridge, 18 algorithms:
REM   hash-bench-gb.gb     DMG
REM   hash-bench-gbc.gbc   CGB-compat (same set, runs on Game Boy Color)
REM
REM Five heavyweight crypto algorithms (RIPEMD-160, SHA-256, BLAKE2s,
REM HMAC-SHA256, AES-CBC-MAC) are GB-omitted. We tried:
REM   - Banked multi-cart build: SDCC's GB banked-call ABI proved
REM     unreliable for these algos (every cross-bank entry reset the
REM     cartridge — same behaviour across banks 2, 3, and 4).
REM   - Splitting them across multiple 32 KB ROM-only cartridges:
REM     each one of those five algos compiled standalone exceeds 32 KB
REM     on SM83 (~34 KB just for SHA-256 alone), because SDCC's runtime
REM     helpers for uint32_t arithmetic blow up dramatically when an
REM     algorithm has ~10 live 32-bit locals + an unrolled 64-round
REM     compress function. The 23-algo build only ever fit because the
REM     runtime was amortised across all algos via banking.
REM Those five run on the GBA / NDS / DSi / 3DS variants instead, where
REM banking isn't required.

setlocal

if "%GBDK_DIR%"=="" set GBDK_DIR=%~dp0..\totp-gb\gbdk

if not exist "%GBDK_DIR%\bin\lcc.exe" (
    echo ERROR: GBDK-2020 not found at "%GBDK_DIR%".
    echo Set GBDK_DIR=path-to-gbdk in your environment or copy a build alongside.
    exit /b 1
)

set CFLAGS=-Wf-MMD
set LFLAGS=-Wl-yt0x00 -Wl-yo2

set SRCS=src\main.c src\crc8.c src\crc16.c src\crc32.c src\adler32.c src\fletcher.c src\tiny_hashes.c src\djb2.c src\fnv1a.c src\pearson.c src\murmur3.c src\xxhash32.c src\md4.c src\md5.c src\sha1.c

set TARGET=%1
if "%TARGET%"=="" set TARGET=both

if not exist "%~dp0artifacts" mkdir "%~dp0artifacts"

if "%TARGET%"=="dmg" goto build_dmg
if "%TARGET%"=="gbc" goto build_gbc

:build_dmg
echo [DMG] Building hash-bench-gb.gb ...
"%GBDK_DIR%\bin\lcc.exe" %CFLAGS% %LFLAGS% -o hash-bench-gb.gb %SRCS%
if errorlevel 1 goto fail
copy /Y hash-bench-gb.gb "%~dp0artifacts\hash-bench-gb.gb" >nul
if "%TARGET%"=="dmg" goto ok

:build_gbc
echo [GBC] Building hash-bench-gbc.gbc ...
"%GBDK_DIR%\bin\lcc.exe" %CFLAGS% %LFLAGS% -Wm-yc -Wf-DGBC_BUILD -o hash-bench-gbc.gbc %SRCS%
if errorlevel 1 goto fail
copy /Y hash-bench-gbc.gbc "%~dp0artifacts\hash-bench-gbc.gbc" >nul

:ok
echo.
echo Build OK. ROMs in artifacts\
endlocal
exit /b 0

:fail
echo.
echo Build FAILED.
endlocal
exit /b 1
