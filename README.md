NCTL — Nessus Control Toolkit
==============================
An interactive, menu-driven toolkit for working with a Nessus Professional
/ Manager instance: exporting and consolidating scan results, launching,
scheduling, and copying scans, and cross-referencing results against a
Versa Maestro portal export. No CLI flags — everything is driven from the
in-terminal menu. Login happens once at startup, before the main menu ever
appears, and stays alive for the whole session (no re-prompting between
menu options, no logout until you actually choose Exit).
 
Main Menu
---------
  1. Export Pipeline   — submenu covering the phases below
  2. Single Folder     — pick one scan folder, then pick specific scans in
                         it, and run the export pipeline on just those
  3. Scan Launcher     — find scans (browse/list-all/search), launch now
  4. Scan Scheduler    — find scans, set a native recurring Nessus schedule
  5. Scan Copier       — find scans, copy them (+ only the latest run's
                         results, not the full history) into another folder
  6. Settings          — export format, PDF chapters, output dir, etc.
  7. Exit              — logs out of Nessus and quits
 
Export Pipeline submenu
------------------------
  Phase 1  Export      : Download every completed scan as xlsx and/or pdf,
                         mirroring the folder structure.
                         
  Phase 2  Consolidate : Merge all per-scan xlsx/pdf files per folder into
                         one consolidated xlsx (Summary + Breakdown +
                         Findings) and one merged pdf per folder. Optionally
                         cross-references a portal export file:
                         
                           • .xlsx (Versa Maestro export) — matches devices
                             by IP across every sheet in the file (any
                             number of sheets) and injects OssPack Version /
                             SPack Version / SPack Release Date next to each
                             matched Host in the Findings sheet.
                             
                           • .txt (pasted Versa portal summary) — populates
                             Director/OSSPack versions and a vuln-name table.
                             
  Phase 3  Sort/Clean  : Copy all consolidated xlsx → flat xls/ folder,
                         pdf → flat pdf/ folder (no subfolders). Then for
                         every xlsx: deduplicate findings and write a
                         severity count table into Summary.
Internal->
  Maestro Lookup       : Re-runs the Phase 2 IP-matching pass against VA
                         report xlsx files that already exist on disk — no
                         export/consolidate needed, just point it at any
                         folder plus a Maestro portal export.
<-Internal
 
Other features
--------------
  • creds.mfp           — drop a creds.mfp file next to this script
                          (ip="", port="", username="", password="") to
                          skip the login prompt entirely; on a failed
                          auto-login you're offered a retry or manual entry.
                          
  • Session logging     — every run's full console output (including
                          progress bars and tracebacks) is mirrored to
                          <output-dir>/logs/session_<timestamp>.log.
                          
  • Back navigation     — the multi-step wizards (Scan Launcher/Scheduler/
                          Copier, Single Folder) accept 'b'/'back' at every
                          prompt instead of forcing a restart.
                          
 
Output layout:

  nessus_report_<YYYYMMDD>_<HHMMSS>/    ← default output dir (timestamped per run)
  ├── logs/
  │   └── session_<timestamp>.log
  ├── <Folder A>/                       ← per-scan files (phase 1)
  │   ├── ScanA_20250511.xlsx
  │   └── ScanA_20250511.pdf
  ├── consolidated_reports/             ← phase 2 output
  │   ├── <Folder A>/
  │   │   ├── Folder A_consolidated.xlsx
  │   │   └── Folder A_consolidated.pdf
  ├── xls/                              ← phase 3: flat, all xlsx here
  │   ├── Folder A_consolidated.xlsx
  │   └── Folder B_consolidated.xlsx
  └── pdf/                              ← phase 3: flat, all pdf here
      ├── Folder A_consolidated.pdf
      └── Folder B_consolidated.pdf
