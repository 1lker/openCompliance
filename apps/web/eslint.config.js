import tsParser from "@typescript-eslint/parser";
import { posix } from "node:path";

// Design-language and layout guardrails (DESIGN.md §0, LAYOUT-SPEC §7).
//
// Open Compliance has one design language built on Astryx. Every page frame, spacing step,
// container, dialog, drawer and stylesheet lives in src/ui. Screens compose wrappers from
// src/ui/layout and src/ui/overlay and own no layout of their own.
//
// `oc-layout/screen-owns-no-layout` runs in its own namespace so eslint-suppressions.json
// cannot hide violations under `no-restricted-syntax`. `tests/layout-guard.spec.ts` asserts
// zero violations across `src`, zero `oc-layout/*` suppressions, and zero CSS files outside
// `src/ui`.

/**
 * Legacy module CSS allowlist. Entries are deleted as each feature folder moves to src/ui
 * wrappers; by the end of IAN-473 this object is empty.
 */
const moduleCss = {
  "src/audit-engagements/audit-engagements.css": ["src/AuditEngagements.tsx"],
  "src/auditor-review/auditor-review.css": ["src/auditor-review/AuditorReview.tsx"],
  "src/check-drafts/check-drafts.css": ["src/check-drafts/FollowUpDraft.tsx"],
  "src/check-exceptions/check-exceptions.css": ["src/check-exceptions/ExceptionGovernance.tsx"],
  "src/framework-packs/framework-packs.css": [
    "src/framework-packs/FrameworkPacks.tsx",
    "src/framework-packs/GapView.tsx",
  ],
  "src/google-workspace/google-workspace.css": ["src/google-workspace/GoogleWorkspaceConnector.tsx"],
  "src/members/members.css": ["src/members/MembersView.tsx"],
  "src/my-work/my-work.css": ["src/my-work/MyWork.tsx"],
  "src/notifications/notifications.css": ["src/notifications/NotificationsView.tsx"],
  "src/policies/policies.css": ["src/policies/PolicyLibrary.tsx"],
  "src/remediation/remediation.css": [
    "src/remediation/EvidenceRemediationWorkflow.tsx",
    "src/remediation/OverviewRemediationSection.tsx",
  ],
  "src/setup-check/setup-check.css": ["src/setup-check/SetupCheck.tsx"],
  "src/starter-controls/starter-controls.css": ["src/starter-controls/StarterControlsDrawer.tsx"],
  "src/test-catalog/test-catalog.css": ["src/test-catalog/TestCatalog.tsx"],
  "src/workspace-overview.css": ["src/WorkspaceOverview.tsx"],
};

const stylesheetExtensions = ["css", "pcss", "postcss", "sss", "scss", "sass", "less", "styl", "stylus"];
const stylesheetGroups = stylesheetExtensions.flatMap((extension) => [`**/*.${extension}`, `**/*.${extension}?*`]);
const stylesheetPath = `\\.(${stylesheetExtensions.join("|")})(\\?.*)?$`;
const stylesheetGlob = `(^|[.{,])(${stylesheetExtensions.join("|")})($|[?,}])`;

const cssMessage = "Module CSS is forbidden outside src/ui (LAYOUT-SPEC §7). Build from an Astryx component or a wrapper in src/ui.";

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

const lazyDrawerImport = "ImportExpression[source.value=/^@astryxdesign\\/core\\/Drawer$/]";
const lazyDrawerOrRootImport = "ImportExpression[source.value=/^@astryxdesign\\/core(\\/Drawer)?$/]";

// LAYOUT-SPEC §7: oc-layout/screen-owns-no-layout
const LAYOUT_PROP_PATTERN = /^(gap|columnGap|rowGap|padding|paddingInline|paddingInlineStart|paddingInlineEnd|paddingBlock|paddingBlockStart|paddingBlockEnd|margin\w*|width|minWidth|maxWidth|height|contentWidth|density|className|xstyle)$/;

const RAW_LAYOUT_ELEMENTS = new Set([
  "div", "span", "section", "header", "footer", "main", "aside", "nav", "article",
  "ul", "ol", "li", "dl", "dt", "dd", "p",
  "table", "thead", "tbody", "tr", "td", "th",
  "br", "hr",
  "h1", "h2", "h3", "h4", "h5", "h6",
]);

const FORBIDDEN_LAYOUT_IMPORTS = new Set([
  "VStack", "HStack", "Stack", "StackItem",
  "Grid", "GridSpan", "Center",
  "Section", "Card",
  "Layout", "LayoutHeader", "LayoutContent", "LayoutFooter", "LayoutPanel",
  "Toolbar", "Dialog", "AlertDialog",
]);

const FORBIDDEN_LAYOUT_SUBPATHS = new Set([
  "@astryxdesign/core/VStack",
  "@astryxdesign/core/HStack",
  "@astryxdesign/core/Stack",
  "@astryxdesign/core/Grid",
  "@astryxdesign/core/Center",
  "@astryxdesign/core/Section",
  "@astryxdesign/core/Card",
  "@astryxdesign/core/Layout",
  "@astryxdesign/core/Toolbar",
  "@astryxdesign/core/Dialog",
  "@astryxdesign/core/AlertDialog",
]);

function stringLiteralValue(node) {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "JSXExpressionContainer") {
    const expr = node.expression;
    if (expr.type === "Literal" && typeof expr.value === "string") return expr.value;
    if (expr.type === "TemplateLiteral" && expr.expressions.length === 0 && expr.quasis.length === 1) {
      return expr.quasis[0].value.cooked ?? null;
    }
  }
  return null;
}

function isAstryxCoreSource(source) {
  return source === "@astryxdesign/core" || source.startsWith("@astryxdesign/core/");
}

const ocLayoutPlugin = {
  rules: {
    "screen-owns-no-layout": {
      meta: {
        type: "problem",
        docs: {
          description: "Forbids screen-level layout props, raw layout elements, layout imports and Text size props outside src/ui (LAYOUT-SPEC §7).",
        },
        schema: [],
      },
      create(context) {
        const textNames = new Set(["Text"]);

        function checkSourceAndSpecifiers(node, source, specifiers) {
          if (typeof source !== "string" || !isAstryxCoreSource(source)) return;
          if (!specifiers || specifiers.length === 0) {
            if (FORBIDDEN_LAYOUT_SUBPATHS.has(source) || source === "@astryxdesign/core") {
              context.report({
                node,
                message: `Do not import layout component from '${source}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
              });
            }
            return;
          }
          for (const spec of specifiers) {
            if (spec.type === "ImportSpecifier") {
              const importedName = spec.imported?.name;
              if (importedName === "Text" && spec.local?.name) {
                textNames.add(spec.local.name);
              }
              if (importedName && FORBIDDEN_LAYOUT_IMPORTS.has(importedName)) {
                context.report({
                  node: spec,
                  message: `Do not import '${importedName}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
                });
              }
            } else if (spec.type === "ExportSpecifier") {
              const exportedName = spec.local?.name ?? spec.exported?.name;
              if (exportedName && FORBIDDEN_LAYOUT_IMPORTS.has(exportedName)) {
                context.report({
                  node: spec,
                  message: `Do not re-export '${exportedName}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
                });
              }
            } else if (spec.type === "ImportNamespaceSpecifier" || spec.type === "ImportDefaultSpecifier") {
              if (source === "@astryxdesign/core" || FORBIDDEN_LAYOUT_SUBPATHS.has(source)) {
                context.report({
                  node: spec,
                  message: `Do not import layout namespace from '${source}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
                });
              }
            }
          }
        }

        return {
          ImportDeclaration(node) {
            checkSourceAndSpecifiers(node, node.source?.value, node.specifiers);
          },
          ExportNamedDeclaration(node) {
            if (node.source) checkSourceAndSpecifiers(node, node.source.value, node.specifiers);
          },
          ExportAllDeclaration(node) {
            if (node.source && (node.source.value === "@astryxdesign/core" || FORBIDDEN_LAYOUT_SUBPATHS.has(node.source.value))) {
              context.report({
                node,
                message: `Do not re-export layout module '${node.source.value}' outside src/ui.`,
              });
            }
          },
          ImportExpression(node) {
            const source = stringLiteralValue(node.source);
            if (source && (source === "@astryxdesign/core" || FORBIDDEN_LAYOUT_SUBPATHS.has(source))) {
              context.report({
                node,
                message: `Do not dynamically import layout module '${source}' outside src/ui.`,
              });
            }
          },
          JSXAttribute(node) {
            if (node.name?.type === "JSXIdentifier" && LAYOUT_PROP_PATTERN.test(node.name.name)) {
              context.report({
                node,
                message: `Screens own no layout: remove '${node.name.name}' prop and use a wrapper in src/ui/layout.`,
              });
            }
          },
          JSXOpeningElement(node) {
            if (node.name?.type !== "JSXIdentifier") return;
            const tagName = node.name.name;
            if (RAW_LAYOUT_ELEMENTS.has(tagName)) {
              context.report({
                node: node.name,
                message: `Do not render raw layout element <${tagName}> outside src/ui; use an Astryx component or src/ui/layout wrapper.`,
              });
              return;
            }
            if (textNames.has(tagName)) {
              for (const attr of node.attributes) {
                if (attr.type !== "JSXAttribute" || attr.name?.type !== "JSXIdentifier") continue;
                if (attr.name.name === "size") {
                  context.report({
                    node: attr,
                    message: "Do not pass 'size' to Text (LAYOUT-SPEC §4); use plain <Text>, color=\"secondary\", or type=\"supporting\" for metadata.",
                  });
                } else if (attr.name.name === "type" && stringLiteralValue(attr.value) === "body") {
                  context.report({
                    node: attr,
                    message: "Do not pass type=\"body\" to Text (LAYOUT-SPEC §4); body text is plain <Text> with no type prop.",
                  });
                }
              }
            }
          },
        };
      },
    },
  },
};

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
    // The shared layer (src/ui) owns CSS and layout, and src/main.tsx loads the theme and the global stylesheet.
    files: scriptFiles,
    ignores: ["src/ui/**", "src/main.tsx"],
    plugins: {
      "oc-layout": ocLayoutPlugin,
    },
    rules: {
      "oc-layout/screen-owns-no-layout": "error",
      "no-restricted-imports": ["error", cssImports()],
      "no-restricted-syntax": [
        "error",
        { selector: "JSXAttribute[name.name='style']", message: styleMessage },
        { selector: "ObjectExpression > Property[key.name='style'], ObjectExpression > Property[key.value='style']", message: styleMessage },
        {
          selector: "JSXOpeningElement:not([name.name='Banner']) > JSXAttribute[name.name='role']"
            + ":matches([value.value='alert'], [value.expression.value='alert'], [value.expression.quasis.0.value.cooked='alert'])",
          message: feedbackMessage,
        },
        { selector: "ObjectExpression > Property[key.name='role']:matches([value.value='alert'], [value.expression.value='alert'])", message: feedbackMessage },
        { selector: "JSXAttribute[name.name='status']:matches([value.value='success'], [value.expression.value='success'])", message: feedbackMessage },
        { selector: "ImportExpression[source.value=/^@astryxdesign\\/core(\\/Toast)?$/]", message: toastMessage },
        { selector: lazyDrawerImport, message: drawerMessage },
        { selector: `ImportExpression[source.value=/${stylesheetPath}/]`, message: cssMessage },
        { selector: `ImportExpression > TemplateLiteral > TemplateElement[value.raw=/${stylesheetPath}/]`, message: cssMessage },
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
