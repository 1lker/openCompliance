<!-- Thank you! Keep this short and in plain words. Remove sections that do not apply. -->

## Summary

<!-- What changes for the person using Open Compliance, and why. Link the issue: "Closes #123". -->

## How it was tested

<!-- Commands you ran and what you checked by hand. -->

- [ ] `cargo fmt`, `cargo clippy` and `cargo test --workspace` pass
- [ ] `pnpm --dir apps/web lint` and `pnpm --dir apps/web test` pass (web changes)
- [ ] `node scripts/test-budget.mjs` passes, and any ceiling it says to lower is lowered
- [ ] `scripts/test-database.sh` passes (route, access check or query changes)
- [ ] `apps/web/openapi.json` and `src/generated` are regenerated (API contract changes)

## Tests added

<!-- One line each, why (TESTING.md): "Test added: <name> - guards <what>". Write "None" if you added none. -->

- Tests added (one line each, why):

## Design

<!-- Interface changes: the DESIGN.md pattern you used, and screenshots at 1440 and 360 px, light and dark. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`), see [CONTRIBUTING.md](../CONTRIBUTING.md#developer-certificate-of-origin)
- [ ] No secrets, customer data or personal data in code, fixtures, screenshots or this description
