1. Start a preview: `~/oc-integrator-scratch/s2/vm-preview.sh up <commit|worktree> <tag> http://127.0.0.1:<port>` (baseline: tag `lnhome`, port 4791).
2. Shoot: `node ~/openCompliance-work/linear-home/shoot.cjs http://127.0.0.1:<port> ~/openCompliance-work/linear-home/<folder>` (e.g. `before`, `after`).
3. Options: `--widths 1440,360`, `--schemes light,dark`, `--only home,my-work,inbox,activity` (`my-work-peek` shoots only the peek), `--locale tr-TR` (browser language; adds `-tr` to names).
4. Files: `<screen>-<width>-<theme>.png` and `<screen>-peek-<width>-<theme>.png`; `shoot-report.txt` lists each shot's URL, heading, alerts and empty states.
5. Playwright comes from `WEB_PACKAGE_JSON` (default: ~/openCompliance/apps/web/package.json, whose Playwright matches the Chromium on disk).
