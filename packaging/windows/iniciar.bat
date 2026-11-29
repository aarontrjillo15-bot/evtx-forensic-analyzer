@echo off
rem ===========================================================================
rem  EVTX Forensic Analyzer - lanzador de la aplicacion portable (Windows)
rem
rem  Elimina la marca de la web (Mark of the Web: flujo de datos alternativo
rem  NTFS "Zone.Identifier") que Windows agrega a los archivos descargados de
rem  Internet, en esta carpeta y sus subcarpetas, y abre la aplicacion.
rem  Unblock-File solo borra ese flujo alternativo: no modifica el contenido de
rem  ningun archivo, por lo que los hashes de SHA256SUMS.txt no cambian.
rem ===========================================================================
title EVTX Forensic Analyzer
cd /d "%~dp0"

:: Elimina la marca de la web (Zone.Identifier) de la carpeta y subcarpetas si existe
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File" 2>nul

:: Inicia el ejecutable portable
start "" "%~dp0EVTX-Forensic-Analyzer.exe"
exit
