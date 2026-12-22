---
name: before-after-screenshots
description: Use for every frontend pull request (any change under apps/web that can change what a screen shows) to capture before and after screenshots of the real app with the approval example data at 1440 and 360 px, pair them side by side and put them in the PR body.
---

# Before and after screenshots

Project rule: every frontend PR shows before (main) and after (the branch) for each changed screen, at 1440 px and at
360 px, side by side, in light mode (and dark mode where colour changed). Scripts: `capture.mjs` and `pair.py` here.

## 1. Database and API (once per machine)

```sh
docker run -d --name pg -p 5432:5432 -e POSTGRES_USER=portable -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=portable postgres:17
docker exec pg psql -U portable -c 'CREATE DATABASE shots'
cargo build -p open-compliance-api            # from the repo root
DATABASE_URL=postgres://portable:pw@127.0.0.1:5432/shots APPROVAL_EXAMPLE=true APP_ORIGIN=http://127.0.0.1:3000 \
  ./target/debug/open-compliance-api           # serves 127.0.0.1:3000; keep it running (background)
```

`pw` is a throwaway local password; never reuse a real one. `APPROVAL_EXAMPLE=true` loads the example workspace and its
sign-in roster (docs/approval-example.md). One API serves both front ends; the data is identical for before and after.

## 2. Two vite servers, one per worktree

`git worktree add ../wt-main origin/main` gives the before tree; run `pnpm install` in its `apps/web`, or, when the
lockfile is unchanged, symlink its `apps/web/node_modules` to this tree's. Each server gets a
config file outside the repo with its own `cacheDir` (two servers sharing one cache serve each other's modules) and a
proxy that rewrites `Origin` to `APP_ORIGIN`, or the API refuses the sign-in:

```js
// /tmp/vite/before.config.mjs (after.config.mjs: root = this worktree's apps/web, cacheDir cache-after)
import react from "<this repo>/apps/web/node_modules/@vitejs/plugin-react/dist/index.js";
import { defineConfig } from "<this repo>/apps/web/node_modules/vite/dist/node/index.js";
export default defineConfig({ root: "<wt-main>/apps/web", cacheDir: "/tmp/vite/cache-before", plugins: [react()],
  server: { proxy: { "/api": { target: "http://127.0.0.1:3000", changeOrigin: true,
    configure: (p) => p.on("proxyReq", (r) => { if (r.getHeader("origin")) r.setHeader("origin", "http://127.0.0.1:3000"); }) } } } });
```

```sh
cd apps/web
node ./node_modules/.bin/vite --config /tmp/vite/before.config.mjs --host 127.0.0.1 --port 5173   # background
node ./node_modules/.bin/vite --config /tmp/vite/after.config.mjs  --host 127.0.0.1 --port 5174   # background
```

## 3. Capture and pair

Sign-in is automatic: `capture.mjs` opens `/controls` and clicks the roster's `ilker` button (the operator).

```sh
cd apps/web   # Playwright comes from here; `pnpm exec playwright install chromium` once if it is missing
S=../../.claude/skills/before-after-screenshots
node $S/capture.mjs --base http://127.0.0.1:5173 --out /tmp/shots --label before --paths /controls,/controls/12 --widths 1440,360
node $S/capture.mjs --base http://127.0.0.1:5174 --out /tmp/shots --label after  --paths /controls,/controls/12 --widths 1440,360
python3 $S/pair.py /tmp/shots /tmp/pairs     # pair-<page>-<width>.png, before left, after right
```

Viewports: width x 1000 (x 780 below 600), `deviceScaleFactor: 2`.

- `--full` takes the whole page, not only the first window. It grows the window to the page's own scroller.
- `--click "<exact name>"` presses one button, link, tab or menu item first. When a change lives in a drawer, menu, dialog
  or tab, shoot the page at rest and again with it open, into another `--out` folder: a still of the closed page proves nothing.

Open every pair before you use it. Take it again when:

- it shows the sign-in page, a spinner, a skeleton or a fallback font (too early, or the proxy is wrong);
- a toast, tooltip or hover fill that is not part of the change covers something;
- before and after differ in data, scroll position, open groups or role, so the pair compares two things at once;
- the script printed a page error, or the picture does not show what its caption says.

## 4. Into the pull request (two commits)

1. Copy the pairs to `.pr-shots/` and commit them alone: `PR screenshots (removed in the next commit)`.
2. `git rm -r .pr-shots` and commit `Remove PR screenshots from the tree`. Push both.
3. Link each image by the first commit's full SHA, so it survives the removal:

```md
Before on the left, after on the right.

#### Controls register
![Controls register at 1440, before left, after right](https://github.com/<owner>/<repo>/blob/<sha>/.pr-shots/pair-controls-1440.png?raw=true)
<img alt="Controls register at 360, before left, after right" src="https://github.com/<owner>/<repo>/blob/<sha>/.pr-shots/pair-controls-360.png?raw=true" width="600">
```

Never leave `.pr-shots/` in the tree at the PR head. Stop the vite servers and the API when you are done.
