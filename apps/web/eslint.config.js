import tsParser from "@typescript-eslint/parser";
import { posix } from "node:path";

// Design-language guardrails. Run with `pnpm --dir apps/web lint`; no workflow runs it.
//
// Open Compliance has one design language built on Astryx (DESIGN.md, "Design language"). Components
// come from Astryx or from a wrapper in src/ui, and CSS lives in the shared layer. These rules freeze
// the module CSS and inline styles that exist today so that nothing new arrives while each family
// moves to the shared layer.
//
// What it stops, in every script file under src (js, jsx, mjs, cjs, ts, tsx, mts, cts; nothing under
// src is ignored) except src/ui and src/main.tsx:
//   - importing a stylesheet (css, pcss, postcss, sss, scss, sass, less, styl, stylus, with or without a
//     query) other than the allowlisted pairs below, by import, export-from, `import x = require()`,
//     import() or import.meta.glob;
//   - a `style` JSX attribute, a `style` property in an object literal (so `{...{ style }}`, a props
//     object and createElement are seen), and a `style` passed to createElement or cloneElement;
//   - importing from @astryxdesign/core/Toast, or useToast, Toast or ToastViewport from @astryxdesign/core,
//     including with import().
//     A screen confirms an action with useActionToast from src/ui/feedback.ts, and LayerProvider in App.tsx
//     mounts the one toast viewport;
//   - importing Astryx's Drawer (`@astryxdesign/core/Drawer`, or Drawer and DrawerHeader from
//     `@astryxdesign/core`, including with import() and export-from) anywhere but src/ui/overlay. A form drawer is
//     FormDrawer (DESIGN.md 1.6), which builds the one footer, and a read-only side panel is InfoDrawer, both in
//     src/ui/overlay. It is an import rule, so an alias, a constant, a computed prop or a spread cannot get past it;
//     a form in a Dialog is not a drawer and is not covered;
//   - role="alert" on any element but a `Banner` (a bare error paragraph), as an attribute in any spelling
//     or as a `role` property in an object literal, and status="success" on any element (a success banner).
//     A failed field shows the input's `status`, a failed form or page an error `Banner`, and a success a
//     toast. tests/lint-rules.spec.ts runs ESLint over tests/lint-fixtures to keep these selectors honest.
//
// What it does not stop. A reviewer has to read the diff for these:
//   - growth of the allowlist below or of eslint-suppressions.json. Both are plain files in the diff,
//     and `eslint --suppress-rule` can add to the second. A reviewer refuses any diff that adds to them;
//     a swap (one `style` removed, another added in the same file) hides in the same count.
//   - editing an allowlisted CSS file. "Frozen" means the set of files and of their importers, not their
//     content. tests/design-language.spec.ts rejects an `@import` inside any CSS file under src.
//   - a toast hook re-exported from a file in src/ui and imported by a screen: src/ui is not linted, and nor is a
//     Drawer re-exported from a file in src/ui/overlay.
//   - another Astryx surface (BottomSheet, Dialog, Popover) used as a form container of the screen's own.
//   - a `role` or `status` that reaches an element through an object the rule cannot see written out, as
//     for `style` below.
//   - a `style` that reaches an element through an object the rule cannot see written out (`<div {...props} />`
//     where `props` is a parameter or comes from a call), `<style>{css}</style>`, `element.style.x = ...`,
//     an import path computed at run time, a stylesheet linked from index.html, and `import.meta.glob` of a
//     pattern that names no stylesheet extension.

/**
 * Module CSS that exists today, and the only files that may import it. Delete a line when its family
 * moves to the shared layer. Do not add a line to make a new import pass; use an Astryx component or
 * a wrapper in src/ui instead. Nothing here stops an added line, so a diff that adds one is refused.
 */
const moduleCss = {
  "src/assignment-members/assignment-members.css": ["src/assignment-members/AssignmentMemberSelector.tsx"],
  "src/audit-engagements/audit-engagements.css": ["src/AuditEngagements.tsx"],
  "src/auditor-review/auditor-review.css": ["src/auditor-review/AuditorReview.tsx"],
  "src/check-drafts/check-drafts.css": ["src/check-drafts/FollowUpDraft.tsx"],
  "src/check-exceptions/check-exceptions.css": ["src/check-exceptions/ExceptionGovernance.tsx"],
  "src/controls/prowler-evidence.css": ["src/controls/ControlProwlerEvidence.tsx"],
  "src/evidence-documents/evidence-documents.css": [
    "src/evidence-documents/DigestValue.tsx",
    "src/evidence-documents/EvidenceDocuments.tsx",
  ],
  "src/external-findings/external-findings.css": ["src/ExternalFindings.tsx"],
  "src/framework-packs/framework-packs.css": [
    "src/framework-packs/FrameworkPacks.tsx",
    "src/framework-packs/GapView.tsx",
  ],
  "src/google-workspace/google-workspace.css": ["src/google-workspace/GoogleWorkspaceConnector.tsx"],
  "src/login.css": ["src/WorkspaceFeedback.tsx", "src/WorkspaceSignIn.tsx"],
  "src/members/members.css": ["src/members/MembersView.tsx"],
  "src/my-work/my-work.css": ["src/my-work/MyWork.tsx"],
  "src/needs-attention/needs-attention.css": ["src/needs-attention/NeedsAttention.tsx"],
  "src/notifications/notifications.css": ["src/notifications/NotificationsView.tsx"],
  "src/policies/policies.css": ["src/policies/PolicyLibrary.tsx"],
  "src/program-scope/program-scope.css": ["src/program-scope/ProgramScope.tsx"],
  "src/remediation/remediation.css": [
    "src/remediation/EvidenceRemediationWorkflow.tsx",
    "src/remediation/OverviewRemediationSection.tsx",
  ],
  "src/setup-check/setup-check.css": ["src/setup-check/SetupCheck.tsx"],
  "src/starter-controls/starter-controls.css": ["src/starter-controls/StarterControlsDrawer.tsx"],
  "src/test-catalog/test-catalog.css": ["src/test-catalog/TestCatalog.tsx"],
  "src/ui/ui.css": ["src/overview-workflow/OperatorOverviewWorkflow.tsx"],
  "src/workspace-feedback.css": ["src/WorkspaceFeedback.tsx"],
  "src/workspace-overview.css": ["src/WorkspaceOverview.tsx"],
  "src/workspace-shell.css": ["src/WorkspaceShell.tsx"],
};

// Every extension Vite compiles as a stylesheet without a further dependency, plus the preprocessor ones.
const stylesheetExtensions = ["css", "pcss", "postcss", "sss", "scss", "sass", "less", "styl", "stylus"];
const stylesheetGroups = stylesheetExtensions.flatMap((extension) => [`**/*.${extension}`, `**/*.${extension}?*`]);
const stylesheetPath = `\\.(${stylesheetExtensions.join("|")})(\\?.*)?$`;
// A glob pattern names a stylesheet by an extension that ends it, ends a query or sits in a brace list.
const stylesheetGlob = `(^|[.{,])(${stylesheetExtensions.join("|")})($|[?,}])`;

const cssMessage = "Module CSS is frozen. Build from an Astryx component or a wrapper in src/ui; CSS belongs "
  + "to the shared layer in src/ui. The existing files are allowlisted in eslint.config.js: do not add to that "
  + "list, a reviewer refuses a diff that does.";

const styleMessage = "No inline styles in new code. Use an Astryx prop, an Astryx component or a wrapper in src/ui. "
  + "Existing uses are recorded in eslint-suppressions.json: do not add to it, a reviewer refuses a diff that "
  + "does. After removing a use, run eslint --prune-suppressions.";

const toastMessage = "Report the outcome of an action with useActionToast from src/ui/feedback.ts, not with a toast "
  + "of your own. LayerProvider in App.tsx mounts the one toast viewport.";

const feedbackMessage = "No bare alert paragraph and no success banner. A failed field shows the input's `status`, a "
  + "failed form or page an error Banner, and a success a toast from useActionToast (src/ui/feedback.ts).";

const drawerMessage = "Astryx's Drawer is imported only under src/ui/overlay. Open a form drawer with FormDrawer "
  + "(src/ui/overlay/FormDrawer.tsx, DESIGN.md 1.6), which builds the one footer, and a read-only side panel with "
  + "InfoDrawer (src/ui/overlay/InfoDrawer.tsx).";

const drawerImports = [
  { name: "@astryxdesign/core/Drawer", message: drawerMessage },
  { name: "@astryxdesign/core", importNames: ["Drawer", "DrawerHeader"], message: drawerMessage },
];

// no-restricted-imports does not see import(). The root package is refused outright for a screen (the toast rule
// below); a file in src/ui also loses it, because it could take Drawer from the namespace.
const lazyDrawerImport = "ImportExpression[source.value=/^@astryxdesign\\/core\\/Drawer$/]";
const lazyDrawerOrRootImport = "ImportExpression[source.value=/^@astryxdesign\\/core(\\/Drawer)?$/]";

function cssImports(allowed = []) {
  return {
    paths: [
      { name: "@astryxdesign/core/Toast", message: toastMessage },
      { name: "@astryxdesign/core", importNames: ["useToast", "Toast", "ToastViewport"], message: toastMessage },
      ...drawerImports,
    ],
    patterns: [{ group: [...stylesheetGroups, ...allowed.map((path) => `!${path}`)], message: cssMessage }],
  };
}

function importSpecifier(importer, css) {
  const relative = posix.relative(posix.dirname(importer), css);
  return relative.startsWith(".") ? relative : `./${relative}`;
}

const allowedByImporter = new Map();
for (const [css, importers] of Object.entries(moduleCss)) {
  for (const importer of importers) {
    allowedByImporter.set(importer, [...(allowedByImporter.get(importer) ?? []), importSpecifier(importer, css)]);
  }
}

const scriptFiles = ["src/**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}"];

export default [
  { ignores: ["dist/**"] },
  {
    files: scriptFiles,
    languageOptions: { parser: tsParser },
    linterOptions: { noInlineConfig: true },
  },
  {
    // Only the drawers in src/ui/overlay may import Astryx's Drawer. The block below repeats this for the screens.
    files: scriptFiles,
    ignores: ["src/ui/overlay/**"],
    rules: {
      "no-restricted-imports": ["error", { paths: drawerImports }],
      "no-restricted-syntax": ["error", { selector: lazyDrawerOrRootImport, message: drawerMessage }],
    },
  },
  {
    // The shared layer (src/ui) owns CSS, and src/main.tsx loads the theme and the global stylesheet.
    files: scriptFiles,
    ignores: ["src/ui/**", "src/main.tsx"],
    rules: {
      "no-restricted-imports": ["error", cssImports()],
      "no-restricted-syntax": [
        "error",
        { selector: "JSXAttribute[name.name='style']", message: styleMessage },
        // A style handed over in an object literal: a spread, a props object or createElement.
        { selector: "ObjectExpression > Property[key.name='style'], ObjectExpression > Property[key.value='style']", message: styleMessage },
        // A bare alert paragraph under any element name (an aliased Text too), written as a string, an
        // expression or a template literal, or handed over in an object (a spread, a props object, createElement).
        {
          selector: "JSXOpeningElement:not([name.name='Banner']) > JSXAttribute[name.name='role']"
            + ":matches([value.value='alert'], [value.expression.value='alert'], [value.expression.quasis.0.value.cooked='alert'])",
          message: feedbackMessage,
        },
        { selector: "ObjectExpression > Property[key.name='role']:matches([value.value='alert'], [value.expression.value='alert'])", message: feedbackMessage },
        // A success banner under any element name (an aliased Banner too).
        { selector: "JSXAttribute[name.name='status']:matches([value.value='success'], [value.expression.value='success'])", message: feedbackMessage },
        // no-restricted-imports does not see import(); a lazy toast import is still a toast of its own.
        { selector: "ImportExpression[source.value=/^@astryxdesign\\/core(\\/Toast)?$/]", message: toastMessage },
        // Astryx's Drawer by import() is still a Drawer of the screen's own.
        { selector: lazyDrawerImport, message: drawerMessage },
        // no-restricted-imports does not see import(); a lazy stylesheet import is still a stylesheet import.
        { selector: `ImportExpression[source.value=/${stylesheetPath}/]`, message: cssMessage },
        { selector: `ImportExpression > TemplateLiteral > TemplateElement[value.raw=/${stylesheetPath}/]`, message: cssMessage },
        // import.meta.glob loads whatever it matches; a pattern that names a stylesheet loads stylesheets.
        {
          selector: "CallExpression[callee.object.type='MetaProperty'][callee.property.name=/^glob(Eager)?$/]"
            + `:has(Literal[value=/${stylesheetGlob}/], TemplateElement[value.raw=/${stylesheetGlob}/])`,
          message: cssMessage,
        },
      ],
    },
  },
  ...[...allowedByImporter].map(([importer, allowed]) => ({
    files: [importer],
    rules: { "no-restricted-imports": ["error", cssImports(allowed)] },
  })),
];
