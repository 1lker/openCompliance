# Peek column screenshots

Before is `a4eb2964` (the parent of `b71506ae`), after is `b71506ae`. Both were built and served on dev-build-2 by the preview helper (`vm-preview.sh up <sha> <tag> <url>`, see `previews/connectors-tests/HOWTO.md`): `peek-before` at `http://127.0.0.1:4701`, `peek-after` at `http://127.0.0.1:4702`.

`peek.cjs` signs in as the example operator, light theme, `deviceScaleFactor: 1`, and shoots the viewport only (not the full page) with a side peek open, at 2560×1440, 1728×1000, 1440×900 and 1024×768:

```
node peek.cjs http://127.0.0.1:4701 before before
node peek.cjs http://127.0.0.1:4702 after after
```

- `tests-peek`: `/tests?show=all`, a click on the first row's title (Change approval).
- `risks-peek`: `/risk-register`, a click on the first risk's title.
- `connectors-peek`: `/connectors`, a click on the AWS row's "78 tests" link.
- `controls-peek`: `/controls`, a click on the first control's title.
- After only, 1728: `tests-peek-closed-again` (open the peek, close it with its Close button).
- After only, 1728 and 2560: `reference-evidence-split` (`/evidence`, first check selected: the list beside its detail).

The mouse is moved to the bottom-left corner before each shot, so no row shows a hover state.
