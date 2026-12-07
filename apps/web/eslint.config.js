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

/** Module CSS allowlist: empty as of IAN-473 — zero stylesheets exist outside src/ui. */
const moduleCss = {};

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
  if (node.type === "TemplateLiteral" && node.expressions.length === 0 && node.quasis.length === 1) {
    return node.quasis[0].value.cooked ?? null;
  }
  if (node.type === "JSXExpressionContainer") {
    return stringLiteralValue(node.expression);
  }
  return null;
}

function moduleExportName(node) {
  if (!node) return null;
  if (node.type === "Identifier") return node.name;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  return null;
}

function unwrapExpression(node) {
  let current = node;
  while (
    current && (
      current.type === "TSAsExpression"
      || current.type === "TSSatisfiesExpression"
      || current.type === "TSTypeAssertion"
      || current.type === "TSNonNullExpression"
      || current.type === "ParenthesizedExpression"
    )
  ) {
    current = current.expression;
  }
  return current;
}

function propertyKeyName(prop) {
  if (!prop || prop.type !== "Property") return null;
  if (prop.computed) return stringLiteralValue(unwrapExpression(prop.key));
  if (prop.key?.type === "Identifier") return prop.key.name;
  if (prop.key?.type === "Literal" && typeof prop.key.value === "string") return prop.key.value;
  return null;
}

function isAstryxCoreSource(source) {
  return source === "@astryxdesign/core" || source.startsWith("@astryxdesign/core/");
}

function isForbiddenDynamicLayoutSource(sourceNode) {
  const unwrapped = unwrapExpression(sourceNode);
  const staticValue = stringLiteralValue(unwrapped);
  if (staticValue) {
    return staticValue === "@astryxdesign/core" || FORBIDDEN_LAYOUT_SUBPATHS.has(staticValue) ? staticValue : null;
  }
  if (unwrapped?.type === "TemplateLiteral") {
    const lead = unwrapped.quasis[0]?.value?.cooked ?? "";
    if (lead === "@astryxdesign/core" || lead.startsWith("@astryxdesign/core/")) {
      return lead;
    }
  }
  if (unwrapped?.type === "BinaryExpression" && unwrapped.operator === "+") {
    const left = stringLiteralValue(unwrapExpression(unwrapped.left));
    if (left && (left === "@astryxdesign/core" || left.startsWith("@astryxdesign/core/"))) {
      return left;
    }
  }
  return null;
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
        const textNamespaces = new Set();
        const reactNamespaces = new Set(["React"]);
        const createElementNames = new Set();
        const jsxRuntimeNames = new Set();
        const localObjects = new Map();
        const deferredPropsChecks = [];

        function recordLocalObject(name, init) {
          if (!name || !init) return;
          const list = localObjects.get(name) ?? [];
          list.push(init);
          localObjects.set(name, list);
        }

        function collectObjects(expr, seen = new Set()) {
          const node = unwrapExpression(expr);
          if (!node || seen.has(node)) return [];
          seen.add(node);
          if (node.type === "ObjectExpression") {
            const results = [node];
            for (const prop of node.properties) {
              if (prop.type === "SpreadElement") {
                results.push(...collectObjects(prop.argument, seen));
              }
            }
            return results;
          }
          if (node.type === "ConditionalExpression") {
            return [...collectObjects(node.consequent, seen), ...collectObjects(node.alternate, seen)];
          }
          if (node.type === "LogicalExpression") {
            return [...collectObjects(node.left, seen), ...collectObjects(node.right, seen)];
          }
          if (node.type === "Identifier" && localObjects.has(node.name)) {
            const results = [];
            for (const init of localObjects.get(node.name)) {
              results.push(...collectObjects(init, seen));
            }
            return results;
          }
          return [];
        }

        function checkPropsExpression(reportNode, expr, isText) {
          for (const obj of collectObjects(expr)) {
            for (const prop of obj.properties) {
              if (prop.type !== "Property") continue;
              const propName = propertyKeyName(prop);
              if (!propName) continue;
              if (LAYOUT_PROP_PATTERN.test(propName)) {
                context.report({
                  node: reportNode,
                  message: `Screens own no layout: remove '${propName}' prop and use a wrapper in src/ui/layout.`,
                });
              } else if (isText) {
                if (propName === "size") {
                  context.report({
                    node: reportNode,
                    message: "Do not pass 'size' to Text (LAYOUT-SPEC §4); use plain <Text>, color=\"secondary\", or type=\"supporting\" for metadata.",
                  });
                } else if (propName === "type" && stringLiteralValue(unwrapExpression(prop.value)) === "body") {
                  context.report({
                    node: reportNode,
                    message: "Do not pass type=\"body\" to Text (LAYOUT-SPEC §4); body text is plain <Text> with no type prop.",
                  });
                }
              }
            }
          }
        }

        function isTextJsxName(nameNode) {
          if (!nameNode) return false;
          if (nameNode.type === "JSXIdentifier") return textNames.has(nameNode.name);
          if (nameNode.type === "JSXMemberExpression" && nameNode.property?.type === "JSXIdentifier") {
            if (nameNode.property.name === "Text") return true;
            if (nameNode.object?.type === "JSXIdentifier" && textNamespaces.has(nameNode.object.name)) {
              return nameNode.property.name === "Text";
            }
          }
          return false;
        }

        function isTextExpression(expr) {
          const node = unwrapExpression(expr);
          if (!node) return false;
          if (node.type === "Identifier") return textNames.has(node.name);
          if (node.type === "MemberExpression" && !node.computed && node.property?.type === "Identifier") {
            return node.property.name === "Text";
          }
          return false;
        }

        function checkSourceAndSpecifiers(node, source, specifiers) {
          if (typeof source !== "string") return;
          if (source === "react") {
            for (const spec of specifiers ?? []) {
              if ((spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") && spec.local?.name) {
                reactNamespaces.add(spec.local.name);
              } else if (spec.type === "ImportSpecifier" && moduleExportName(spec.imported) === "createElement" && spec.local?.name) {
                createElementNames.add(spec.local.name);
              }
            }
            return;
          }
          if (source === "react/jsx-runtime" || source === "react/jsx-dev-runtime") {
            for (const spec of specifiers ?? []) {
              const imported = spec.type === "ImportSpecifier" ? moduleExportName(spec.imported) : null;
              if ((imported === "jsx" || imported === "jsxs" || imported === "jsxDEV") && spec.local?.name) {
                jsxRuntimeNames.add(spec.local.name);
              }
            }
            return;
          }
          if (!isAstryxCoreSource(source)) return;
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
              const importedName = moduleExportName(spec.imported);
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
              const exportedName = moduleExportName(spec.local) ?? moduleExportName(spec.exported);
              if (exportedName && FORBIDDEN_LAYOUT_IMPORTS.has(exportedName)) {
                context.report({
                  node: spec,
                  message: `Do not re-export '${exportedName}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
                });
              }
            } else if (spec.type === "ImportNamespaceSpecifier" || spec.type === "ImportDefaultSpecifier") {
              if (source === "@astryxdesign/core/Text" && spec.local?.name) {
                textNamespaces.add(spec.local.name);
              }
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
            const source = isForbiddenDynamicLayoutSource(node.source);
            if (source) {
              context.report({
                node,
                message: `Do not dynamically import layout module '${source}' outside src/ui.`,
              });
            }
          },
          VariableDeclarator(node) {
            if (node.id?.type === "Identifier" && node.init) {
              recordLocalObject(node.id.name, node.init);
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
            if (node.name?.type === "JSXIdentifier") {
              const tagName = node.name.name;
              if (RAW_LAYOUT_ELEMENTS.has(tagName)) {
                context.report({
                  node: node.name,
                  message: `Do not render raw layout element <${tagName}> outside src/ui; use an Astryx component or src/ui/layout wrapper.`,
                });
                return;
              }
            } else if (
              node.name?.type === "JSXMemberExpression"
              && node.name.property?.type === "JSXIdentifier"
              && FORBIDDEN_LAYOUT_IMPORTS.has(node.name.property.name)
            ) {
              context.report({
                node: node.name,
                message: `Do not render layout component '${node.name.property.name}' outside src/ui; compose wrappers from src/ui/layout or src/ui/overlay.`,
              });
              return;
            }

            const isText = isTextJsxName(node.name);
            for (const attr of node.attributes) {
              if (attr.type === "JSXSpreadAttribute") {
                deferredPropsChecks.push({ reportNode: attr, expr: attr.argument, isText });
                continue;
              }
              if (!isText || attr.type !== "JSXAttribute" || attr.name?.type !== "JSXIdentifier") continue;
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
          },
          CallExpression(node) {
            const callee = unwrapExpression(node.callee);
            let isElementFactory = false;
            if (callee?.type === "Identifier" && (createElementNames.has(callee.name) || jsxRuntimeNames.has(callee.name))) {
              isElementFactory = true;
            } else if (
              callee?.type === "MemberExpression"
              && !callee.computed
              && callee.property?.type === "Identifier"
              && callee.property.name === "createElement"
              && callee.object?.type === "Identifier"
              && reactNamespaces.has(callee.object.name)
            ) {
              isElementFactory = true;
            }
            if (!isElementFactory || node.arguments.length === 0) return;
            const [tagArg, propsArg] = node.arguments;
            const tagName = stringLiteralValue(unwrapExpression(tagArg));
            if (tagName && RAW_LAYOUT_ELEMENTS.has(tagName)) {
              context.report({
                node: tagArg,
                message: `Do not render raw layout element <${tagName}> outside src/ui; use an Astryx component or src/ui/layout wrapper.`,
              });
            }
            if (propsArg) {
              deferredPropsChecks.push({
                reportNode: propsArg,
                expr: propsArg,
                isText: isTextExpression(tagArg),
              });
            }
          },
          "Program:exit"() {
            for (const check of deferredPropsChecks) {
              checkPropsExpression(check.reportNode, check.expr, check.isText);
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
