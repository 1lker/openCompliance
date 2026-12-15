# Connectors and Tests screenshots: how they are made

Everything builds and runs on `dev-build-2`. The Mac builds nothing: it forwards one loopback port to the preview server on dev-build-2 and runs only the headless Chromium that takes the shots (Mac fonts).

## Preview servers

The preview helper (`vm-preview.sh`, kept outside the repository with the other dev-build-2 tooling) builds a commit in a heavy slot on dev-build-2 (API debug binary and the web `dist`, cached by commit), starts the API with `APPROVAL_EXAMPLE=true`, a fresh `vp_<tag>` database and `APP_ORIGIN` set to the URL below, and forwards a Mac loopback port to it over IAP.

| Side | Tag | URL the browser opens | Commit |
|---|---|---|---|
| before | `ctests-before` | `http://127.0.0.1:4701` | `66be0cbc` (main) |
| after | `ctests-after` | `http://127.0.0.1:4702` | `9c916682` (round 1) |

```
vm-preview.sh up <sha> ctests-after http://127.0.0.1:4702   # build (about 2 min cold, 7 s cached) and start; prints UP
vm-preview.sh reset ctests-after                            # fresh example workspace, same build (about 5 s)
vm-preview.sh down ctests-after                             # stop, drop its database, close the forward
vm-preview.sh status                                        # every instance: commit, forward=ok, server=ok
```

Open exactly the URL passed to `up` (`127.0.0.1`, not `localhost`): sign-in checks the `Origin` header against it.

## Shots

`shoot.cjs` (next to this file) signs in as the example operator (widest access: Administrator and Compliance manager) through the roster on the sign-in page, light theme, `deviceScaleFactor: 1`, and shoots every page at 1728×1000, 2560×1440, 1440×900 and 360×800 into `<page>-<width>.png`. The app scrolls inside its own panes, so the script grows the viewport height until no pane scrolls and then takes the shot: the image is the whole page at the stated width.

```
node shoot.cjs http://127.0.0.1:4701 before
node shoot.cjs http://127.0.0.1:4702 after
node shoot.cjs http://127.0.0.1:4702 after tests,test-peek   # only some pages
```

Pages: `/connectors`, `/connectors/coverage`, `/connectors/prowler-scans`, `/github`, `/google-workspace`, `/tests`, `/tests?show=all`, the peek of the first row of `/tests?show=all` (at 360 px the click opens the record), `/tests?rule=github.change-approval` (Runs tab), `/tests?rule=google-workspace.alert-center-alerts-triaged&tab=settings` (the Settings tab shows only on a test with parameters; Change approval has none), `/tests?tab=custom`, and the evidence check for pull request #712 (the example's "Exception noted" review).

Extra pages, 1728 and 360 px only, shot only when named: `connectors-peek-aws` (on `/connectors`, the AWS row's "78 tests" link opens the connector's peek; a click elsewhere on the row opens `/aws`), `test-record-mappings` (`/tests?rule=github.change-approval&tab=mappings`), `test-record-settings-hover` (the Settings tab with the mouse on its first row) `reference-risks` (`/risk-register`, after side only, a reference for row-title alignment) and `isms-clauses` (1728 only: the ISO/IEC 27001 framework's Clauses 4–10 table; the example has no Clause 6.2 objectives):

```
node shoot.cjs http://127.0.0.1:4701 before connectors-peek-aws,test-record-mappings,test-record-settings-hover
node shoot.cjs http://127.0.0.1:4702 after connectors-peek-aws,test-record-mappings,test-record-settings-hover,reference-risks
```

What the example workspace has, which limits the shots:

- No connector is enabled or connected. Email domains and People joins read "Not connected", the other 39 "Not enabled". No connector page has collected data, so `/google-workspace` shows the not-enabled state.
- Every built-in test is disabled (0 of 437 can run). `/tests` shows the empty state; `/tests?show=all` lists them.
- No custom rule, no check exception record and no check draft (drafting is not configured). The nearest to an exception is check #712, whose independent review is "Exception noted".

## Playwright specs

Specs run on dev-build-2 too, never on the Mac, through the build machine's check runner in targeted mode, for example:

```
vm-check.sh --commit <sha> ctests-pw1 --only 'pw:tests/connectors.spec.ts,tests/test-catalog.spec.ts@chromium-1440,chromium-360'
```

It runs in a light slot with `--trace off` and prints the result and the log tail.
