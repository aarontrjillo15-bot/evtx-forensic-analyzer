EVTX Forensic Analyzer - aplicacion portable para Windows 10/11 (64 bits)
=========================================================================

Herramienta de codigo abierto para el analisis forense de registros de eventos
de Windows (.evtx), con cadena de custodia, verificacion criptografica e
informe pericial (UNE 197010) en HTML, PDF, JSON y CSV.

Autor: Aaron Alcides Trujillo Villalobos - Licencia MIT (ver LICENSE.txt)
Codigo fuente y documentacion completa:
  https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer
Manual de usuario:
  https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer/blob/main/docs/USER_GUIDE.md


CONTENIDO DE LA CARPETA
-----------------------
  iniciar.bat                  Lanzador recomendado (ver "Uso rapido").
  EVTX-Forensic-Analyzer.exe   Ejecutable principal.
  _internal\                   Dependencias (Python, bibliotecas, Tcl/Tk, plantillas).
                               No separe el .exe de esta carpeta.
  README.txt                   Este archivo.
  LICENSE.txt                  Licencia MIT.
  SHA256SUMS.txt               SHA-256 de cada archivo de la carpeta.


USO RAPIDO
----------
  1. Verifique el SHA-256 del .zip descargado con el publicado en la Release:
       Get-FileHash -Algorithm SHA256 .\EVTX-Forensic-Analyzer-<version>-windows-x64.zip
  2. Extraiga el .zip en una carpeta local (Documentos, Escritorio...).
  3. Haga doble clic en iniciar.bat.
  4. Cree un caso, agregue la evidencia .evtx, analice y genere el informe.
     Los casos se guardan en la carpeta cases\ junto al lugar de ejecucion.

  Modo consola (opcional):  EVTX-Forensic-Analyzer.exe --help


AVISO DE INTEGRIDAD FORENSE
---------------------------
  * Antes de usar la herramienta en un peritaje, compruebe que los archivos no
    han sido alterados. Cada linea de SHA256SUMS.txt tiene el formato
    "<sha256>  <ruta relativa>". En PowerShell, por ejemplo:
       Get-FileHash -Algorithm SHA256 .\EVTX-Forensic-Analyzer.exe
    Anote el SHA-256 del ejecutable en la documentacion del caso para
    identificar la version exacta de la herramienta utilizada.

  * iniciar.bat ejecuta Unblock-File de PowerShell sobre esta carpeta: elimina
    la marca de la web (flujo de datos alternativo NTFS "Zone.Identifier") que
    Windows anade a los archivos descargados. La herramienta no tiene
    certificado de firma de codigo Authenticode, y SmartScreen o Smart App
    Control pueden bloquearla por esa marca. Unblock-File NO modifica el
    contenido de ningun archivo: los hashes de SHA256SUMS.txt no cambian.

  * Limitacion: con Smart App Control en modo de aplicacion (enforcement),
    Windows puede seguir bloqueando binarios sin firma aunque no tengan la
    marca. En ese caso use la instalacion desde el codigo fuente con Python.

  * La evidencia .evtx se abre en modo de solo lectura y se calculan sus
    hashes MD5, SHA-1 y SHA-256 antes y despues del analisis. Trabaje siempre
    sobre una copia forense, nunca sobre el original.
