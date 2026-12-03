import tsParser from "@typescript-eslint/parser";
import { posix } from "node:path";

// Design-language guardrails. Run with `pnpm --dir apps/web lint`; no workflow runs it.
//
// Open Compliance has one design language built on Astryx (DESIGN.md, "Design language"). Components
// come from Astryx or from a wrapper in src/ui, and CSS lives in the shared layer. These rules freeze
// the module CSS and inline styles that exist today so that nothing new arrives while each family
// moves to the shared layer.

/**
 * Module CSS that exists today, and the only files that may import it. This list may only shrink:
 * delete a line when its family moves to the shared layer. Do not add a line to make a new import
 * pass; use an Astryx component or a wrapper in src/ui instead.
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
  "src/github-schedule/schedule-drawer.css": ["src/github-schedule/ScheduleDrawer.tsx"],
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
  "src/ui/ui.css": [
    "src/collection-coverage/CollectionCoverageText.tsx",
    "src/overview-workflow/OperatorOverviewWorkflow.tsx",
  ],
  "src/workspace-feedback.css": ["src/WorkspaceFeedback.tsx"],
  "src/workspace-overview.css": ["src/WorkspaceOverview.tsx"],
  "src/workspace-shell.css": ["src/WorkspaceShell.tsx"],
};

const cssMessage = "Module CSS is frozen. Build from an Astryx component or a wrapper in src/ui; CSS belongs "
  + "to the shared layer in src/ui. The existing files are allowlisted in eslint.config.js and that list only shrinks.";

const styleMessage = "No inline styles in new code. Use an Astryx prop, an Astryx component or a wrapper in src/ui. "
  + "Existing uses are recorded in eslint-suppressions.json, which only shrinks (eslint --prune-suppressions).";

function cssImports(allowed = []) {
  return { patterns: [{ group: ["**/*.css", "**/*.css?*", ...allowed.map((path) => `!${path}`)], message: cssMessage }] };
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

export default [
  { ignores: ["dist/**", "src/generated/**"] },
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { parser: tsParser },
    linterOptions: { noInlineConfig: true },
  },
  {
    // The shared layer (src/ui) owns CSS, and src/main.tsx loads the theme and the global stylesheet.
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/ui/**", "src/main.tsx"],
    rules: {
      "no-restricted-imports": ["error", cssImports()],
      "no-restricted-syntax": [
        "error",
        { selector: "JSXAttribute[name.name='style']", message: styleMessage },
        // no-restricted-imports does not see import(); a lazy CSS import is still a CSS import.
        { selector: "ImportExpression[source.value=/\\.css(\\?.*)?$/]", message: cssMessage },
      ],
    },
  },
  ...[...allowedByImporter].map(([importer, allowed]) => ({
    files: [importer],
    rules: { "no-restricted-imports": ["error", cssImports(allowed)] },
  })),
];
