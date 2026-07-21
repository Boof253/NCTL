# nessus_cli_improved
A nessus cli tool that runs export, cleanup and schedule pipeline

Nessus Pipeline — All-in-One
==============================
Phase 1  Export      : Login to Nessus, download every completed scan as
                       xlsx and/or pdf, mirroring the folder structure.
                       
Phase 2  Consolidate : Merge all per-scan xlsx/pdf files per folder into
                       one consolidated xlsx (Summary + Findings) and one
                       merged pdf per folder.
                       
Phase 3  Sort/Clean  : Copy all consolidated xlsx → flat xls/ folder,
                       pdf → flat pdf/ folder (no subfolders).
                       Then for every xlsx: remove None-risk rows,
                       remove duplicate findings, and write a severity
                       count table + post-processing stats into Summary.

Interactive menu — no CLI flags required.

Output layout:
  <output-dir>/
  
  ├── <Folder A>/                   ← per-scan files (phase 1)
  
  │   ├── ScanA_20250511.xlsx
  
  │   └── ScanA_20250511.pdf
  
  ├── consolidated_reports/         ← phase 2 output
  
  │   ├── <Folder A>/
  
  │   │   ├── Folder A_consolidated.xlsx
  
  │   │   └── Folder A_consolidated.pdf
  
  ├── xls/                          ← phase 3: flat, all xlsx here
  
  │   ├── Folder A_consolidated.xlsx
  
  │   └── Folder B_consolidated.xlsx
  
  └── pdf/                          ← phase 3: flat, all pdf here
  
      ├── Folder A_consolidated.pdf
      
      └── Folder B_consolidated.pdf


Main Menu - Overview

════════════════════════════════════════════════════════════════
  Nessus Pipeline — Export · Consolidate · Clean
  2026-07-21 09:49:22
════════════════════════════════════════════════════════════════

────────────────────────────────────────────────────────────────
  Main Menu
────────────────────────────────────────────────────────────────
  1. Full Pipeline     — Export → Consolidate → Sort/Clean/Dedup
  2. Phase 1 only      — Export scans from Nessus
  3. Phase 2 only      — Consolidate existing per-scan reports
  4. Phase 3 only      — Sort flat + Clean + Deduplicate xlsx
  5. Phase 2 + 3       — Consolidate then Sort/Clean/Dedup
  6. Single Folder     — Pick one scan folder, run full pipeline on it
  7. Scan Launcher     — Pick a folder + scans, launch them now
  8. Scan Scheduler    — Pick a folder + scans, set a recurring schedule
  9. Settings          — Format, PDF chapters, output dir …
 10. Exit
────────────────────────────────────────────────────────────────

  
