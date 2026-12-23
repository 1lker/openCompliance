import tsParser from "@typescript-eslint/parser";
import reactHooks from "eslint-plugin-react-hooks";
import { posix } from "node:path";

// Design-language and layout guardrails (DESIGN.md §0, LAYOUT-SPEC §7).
//
// Open Compliance has one design language built on Astryx. Every page frame, spacing step,
// container, dialog, drawer and stylesheet lives in src/ui. Screens compose wrappers from
// src/ui/layout and src/ui/overlay and own no layout of their own.
//
// `oc-layout/screen-owns-no-layout` runs in its own namespace so eslint-suppressions.json
// cannot hide violations under `no-restricted-syntax`. Do not add `oc-layout/*` suppressions or
// CSS files outside `src/ui`.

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

// Design-system rules (DESIGN.md "Component rules", docs/design/component-map.md). Each selector had no match in
// src when it was added; a rule that still has matches in screens waits in the component map's follow-ups.
const statusMessage = "Astryx's Badge and StatusDot are drawn only by StatusMark in src/ui/status. Show a state "
  + "through its family (LifecycleText, CheckResultBadge, DueText, …), DESIGN.md 2.1 and 2.6.";

const statusImports = [
  { name: "@astryxdesign/core/Badge", message: statusMessage },
  { name: "@astryxdesign/core/StatusDot", message: statusMessage },
  { name: "@astryxdesign/core", importNames: ["Badge", "StatusDot"], message: statusMessage },
];

const lazyStatusImport = { selector: "ImportExpression[source.value=/^@astryxdesign\\/core\\/(Badge|StatusDot)$/]", message: statusMessage };

const underlineMessage = "No link is underlined, at rest or on hover (DESIGN.md 4.10). Words in a sentence or a fact "
  + "are a TextLink; a step that stands on its own is an ActionLink; a card or a row that opens is a target as a whole "
  + "(src/ui/layout). Stylesheets are checked by scripts/no-underline-check.mjs.";

const noTreeList = {
  selector: [
    ":matches(ImportDeclaration, ImportExpression, ExportNamedDeclaration, ExportAllDeclaration)[source.value='@astryxdesign/core/TreeList']",
    "ImportDeclaration[source.value='@astryxdesign/core'] > :matches(ImportSpecifier[imported.name='TreeList'], ImportNamespaceSpecifier)",
    "ExportNamedDeclaration[source.value='@astryxdesign/core'] > ExportSpecifier[local.name='TreeList']",
    "CallExpression[callee.name='require'][arguments.0.value='@astryxdesign/core/TreeList']",
  ].join(", "),
  message: "Use RequirementOutline from src/ui/layout for framework requirements instead of Astryx TreeList (DESIGN.md pattern 14).",
};

// Everywhere under src, the shared layer included.
const designEverywhere = [
  noTreeList,
  // Any `hasUnderline` but an explicit false, on any element (an aliased Link included), and any underline set in a
  // style object.
  { selector: "JSXAttribute[name.name='hasUnderline']:not([value.expression.value=false])", message: underlineMessage },
  {
    selector: "Property[key.name=/^textDecoration(Line)?$/]:matches([value.value=/underline/], [value.quasis.0.value.raw=/underline/])",
    message: underlineMessage,
  },
  {
    selector: "JSXOpeningElement[name.name='Breadcrumbs'] > JSXAttribute[name.name='separator']",
    message: "Breadcrumbs keep the theme's `›` separator (DESIGN.md 4.4, wayfinding line).",
  },
  {
    selector: "JSXAttribute[name.name='weight']:matches([value.value='bold'], [value.expression.value='bold'])",
    message: "Weight 700 is not used: headings are semibold from the theme, a lead is medium (DESIGN.md 4.2).",
  },
  {
    selector: "JSXAttribute[name.name='color']:matches([value.value=/^(#|rgb|hsl|oklch)/i], [value.expression.value=/^(#|rgb|hsl|oklch)/i])",
    message: "No colour literal: use the ink tokens through a component's `color` (primary, secondary) (DESIGN.md 4.2 Foundations).",
  },
  {
    selector: "JSXOpeningElement[name.name=/^(div|span|ul|ol|nav)$/] > JSXAttribute[name.name='role'][value.value='tablist']",
    message: "Tabs come from TabList, AreaNav or ViewTabs, the one tab style (DESIGN.md \"Areas with section tabs\").",
  },
  {
    selector: "JSXOpeningElement[name.name='Stepper'] > JSXAttribute[name.name='orientation'][value.value='vertical']",
    message: "A Stepper is horizontal; below 40rem it reads `Step 2 of 4 · <name>` (DESIGN.md 4.9 Steppers).",
  },
  {
    selector: "JSXOpeningElement[name.name='ProgressBar']:not(:has(JSXAttribute[name.name='max']))",
    message: "A ProgressBar shows a ratio of a real maximum: pass `max` (DESIGN.md 4.9 Bars).",
  },
  {
    selector: "JSXOpeningElement[name.name='SeverityGrid']:not(:has(JSXAttribute[name.name='columnAxis']))",
    message: "A severity grid names both axes: pass `columnAxis` (DESIGN.md \"Severity colour\").",
  },
  {
    selector: "JSXOpeningElement[name.name='SegmentedBar'] > JSXAttribute[name.name='segments'] > JSXExpressionContainer > ArrayExpression[elements.length>4]",
    message: "A part-to-whole bar has at most four parts (DESIGN.md 4.9 Bars).",
  },
  {
    selector: "JSXOpeningElement[name.name='Button']:has(JSXAttribute[name.name='isIconOnly']):not(:has(JSXAttribute[name.name='label']))",
    message: "An icon-only button keeps its `label`: it is the accessible name and the tooltip (DESIGN.md 4.4).",
  },
  {
    selector: "JSXOpeningElement[name.name='TextLink'] > JSXAttribute[name.name=/^(hasUnderline|weight)$/]",
    message: "TextLink sets its own weight, and no link is underlined (DESIGN.md 4.10).",
  },
];

const overlayChromeRule = {
  selector: "JSXOpeningElement[name.name=/^(DialogHeader|DrawerHeader|LayoutHeader|LayoutFooter)$/] > JSXAttribute[name.name='hasDivider']:not([value.expression.value=false])",
  message: "Overlays draw no header or footer rule; useScrollEdges shows a hairline only while content scrolls under it (DESIGN.md 1.6 Chrome).",
};

const screenPrimitiveMessage = (what, use) => `${what} is used only inside src/ui. ${use} (docs/design/component-map.md).`;

// Screens only (outside src/ui and src/main.tsx).
const designScreens = [
  {
    selector: "JSXOpeningElement[name.name='Button'] > JSXAttribute[name.name='variant']:matches([value.value='destructive'], [value.expression.value='destructive'])",
    message: "Destructive is only the confirm button of a ConfirmDialog; a destructive action is the last MoreMenu item (DESIGN.md 1.8, 4.4).",
  },
  {
    selector: "JSXOpeningElement[name.name='Button']:has(JSXAttribute[name.name='variant'][value.value='ghost']):has(JSXAttribute[name.name='href'])",
    message: "A step that goes somewhere is an ActionLink (src/ui/layout/ActionLink.tsx), not a ghost Button with href (DESIGN.md 4.4).",
  },
  {
    selector: "JSXOpeningElement[name.name='Text'] > JSXAttribute[name.name='as'][value.value=/^h[1-3]$/]",
    message: "Headings come from PageHeader, Region, PeekBlock or Heading level (DESIGN.md 4.2), not Text as h1-h3.",
  },
  {
    selector: "JSXOpeningElement[name.name='Heading'] > JSXAttribute[name.name=/^(weight|size|type)$/]",
    message: "Headings take their size and weight from the theme (DESIGN.md 4.2).",
  },
  {
    selector: "JSXOpeningElement[name.name='PageHeaderMenu'] > JSXAttribute[name.name='variant']",
    message: "The header's ⋯ is always the one outlined PageHeaderMenu (DESIGN.md 4.4).",
  },
  {
    selector: "JSXOpeningElement[name.name=/^(SortMenu|ActionLink)$/] > JSXAttribute[name.name='variant']",
    message: "SortMenu and ActionLink draw their own variant (DESIGN.md 4.3, 4.4).",
  },
  {
    selector: "JSXAttribute[name.name='cancelAction'] JSXOpeningElement[name.name='Button'] > JSXAttribute[name.name='variant'][value.value='ghost']",
    message: "Cancel is the outlined secondary button (DESIGN.md 1.6 Footer).",
  },
  {
    selector: "JSXOpeningElement[name.name='Token']:not(:has(JSXAttribute[name.name='onRemove']))",
    message: "A Token is a selection the reader can remove: pass onRemove; a state is a status family (DESIGN.md 2.2).",
  },
  {
    selector: "ImportDeclaration[source.value=/^@astryxdesign\\/core(\\/Table)?$/] > ImportSpecifier[imported.name='Table']",
    message: screenPrimitiveMessage("Astryx's Table", "Use RegisterTable"),
  },
  {
    selector: "ImportDeclaration[source.value=/^@astryxdesign\\/core(\\/Pagination)?$/] > ImportSpecifier[imported.name='Pagination']",
    message: screenPrimitiveMessage("Astryx's Pagination", "Use Pager or RecordPages"),
  },
  {
    selector: "ImportDeclaration[source.value=/^@astryxdesign\\/core(\\/Skeleton)?$/] > ImportSpecifier[imported.name='Skeleton']",
    message: screenPrimitiveMessage("Astryx's Skeleton", "Use PageSkeleton and its companions in src/ui/states"),
  },
  {
    selector: "ImportDeclaration[source.value=/^@astryxdesign\\/core(\\/MetadataList)?$/] > ImportSpecifier[imported.name='MetadataList']",
    message: screenPrimitiveMessage("Astryx's MetadataList", "Use Facts"),
  },
  {
    selector: "ImportDeclaration[source.value=/^@astryxdesign\\/core(\\/ResizeHandle|\\/useResizable)?$/] > ImportSpecifier[imported.name=/^(ResizeHandle|useResizable)$/]",
    message: screenPrimitiveMessage("A resizable split", "Use SplitView"),
  },
  {
    selector: "ImportDeclaration[source.value=/\\/RingStatCard$/]",
    message: screenPrimitiveMessage("RingStatCard (legacy)", "A single ratio is a StatTile with progress"),
  },
];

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

const SMALL_BUTTON_ASTRYX_IMPORTS = new Set([
  "Button",
  "IconButton",
  "MoreMenu",
  "DropdownMenu",
  "ToggleButton",
  "ButtonGroup",
]);

const SMALL_BUTTON_ASTRYX_SUBPATHS = new Map([
  ["@astryxdesign/core/Button", "Button"],
  ["@astryxdesign/core/IconButton", "IconButton"],
  ["@astryxdesign/core/MoreMenu", "MoreMenu"],
  ["@astryxdesign/core/DropdownMenu", "DropdownMenu"],
  ["@astryxdesign/core/ToggleButton", "ToggleButton"],
  ["@astryxdesign/core/ButtonGroup", "ButtonGroup"],
]);

function stringLiteralValue(node) {
  if (!node) return null;
  const expr = node.type === "JSXExpressionContainer" ? unwrapExpression(node.expression) : unwrapExpression(node);
  if (!expr) return null;
  if (expr.type === "Literal" && typeof expr.value === "string") return expr.value;
  if (expr.type === "TemplateLiteral" && expr.expressions.length === 0 && expr.quasis.length === 1) {
    return expr.quasis[0].value.cooked ?? null;
  }
  return null;
}

function isUiLayerSource(source) {
  return /^(?:\.\.?\/)+ui(?:\/|$)/.test(source);
}

function resolveVariableInits(context, identifierNode) {
  let scope = null;
  try {
    scope = context.sourceCode.getScope(identifierNode);
  } catch {
    return [];
  }
  while (scope) {
    const variable = scope.set.get(identifierNode.name);
    if (variable) {
      const inits = [];
      for (const def of variable.defs) {
        if (def.type === "Variable" && def.node?.init) {
          inits.push(def.node.init);
        }
      }
      return inits;
    }
    scope = scope.upper;
  }
  return [];
}

function collectScopedObjects(context, expr, seen = new Set()) {
  const node = unwrapExpression(expr);
  if (!node || seen.has(node)) return [];
  seen.add(node);
  if (node.type === "ObjectExpression") {
    const results = [node];
    for (const prop of node.properties) {
      if (prop.type === "SpreadElement") {
        results.push(...collectScopedObjects(context, prop.argument, seen));
      }
    }
    return results;
  }
  if (node.type === "ConditionalExpression") {
    return [
      ...collectScopedObjects(context, node.consequent, seen),
      ...collectScopedObjects(context, node.alternate, seen),
    ];
  }
  if (node.type === "LogicalExpression") {
    return [
      ...collectScopedObjects(context, node.left, seen),
      ...collectScopedObjects(context, node.right, seen),
    ];
  }
  if (node.type === "Identifier") {
    const results = [];
    for (const init of resolveVariableInits(context, node)) {
      results.push(...collectScopedObjects(context, init, seen));
    }
    return results;
  }
  return [];
}

function createElementFactoryTracker() {
  const reactNamespaces = new Set(["React"]);
  const createElementNames = new Set();
  const jsxRuntimeNames = new Set();
  const jsxRuntimeNamespaces = new Set();

  return {
    trackImport(source, specifiers) {
      if (source === "react") {
        for (const spec of specifiers ?? []) {
          if ((spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") && spec.local?.name) {
            reactNamespaces.add(spec.local.name);
          } else if (spec.type === "ImportSpecifier" && moduleExportName(spec.imported) === "createElement" && spec.local?.name) {
            createElementNames.add(spec.local.name);
          }
        }
      } else if (source === "react/jsx-runtime" || source === "react/jsx-dev-runtime") {
        for (const spec of specifiers ?? []) {
          if ((spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") && spec.local?.name) {
            jsxRuntimeNamespaces.add(spec.local.name);
          } else if (spec.type === "ImportSpecifier" && spec.local?.name) {
            const imported = moduleExportName(spec.imported);
            if (imported === "jsx" || imported === "jsxs" || imported === "jsxDEV") {
              jsxRuntimeNames.add(spec.local.name);
            }
          }
        }
      }
    },
    isFactoryCall(node) {
      const callee = unwrapExpression(node.callee);
      if (callee?.type === "Identifier") {
        return createElementNames.has(callee.name) || jsxRuntimeNames.has(callee.name);
      }
      if (callee?.type === "MemberExpression" && callee.object?.type === "Identifier") {
        const propName = callee.computed
          ? stringLiteralValue(callee.property)
          : callee.property?.type === "Identifier"
            ? callee.property.name
            : null;
        if (propName === "createElement" && reactNamespaces.has(callee.object.name)) {
          return true;
        }
        if (
          (propName === "jsx" || propName === "jsxs" || propName === "jsxDEV")
          && jsxRuntimeNamespaces.has(callee.object.name)
        ) {
          return true;
        }
      }
      return false;
    },
  };
}

function findDeepHeadingLevel(context, node, seen = new Set()) {
  if (!node) return null;
  if (node.type === "JSXExpressionContainer") {
    return findDeepHeadingLevel(context, node.expression, seen);
  }
  const expr = unwrapExpression(node);
  if (!expr || seen.has(expr)) return null;
  seen.add(expr);
  if (expr.type === "Literal") {
    if (typeof expr.value === "number" && Number.isFinite(expr.value) && expr.value >= 4) {
      return expr.value;
    }
    if (typeof expr.value === "string") {
      const trimmed = expr.value.trim();
      if (/^[0-9]+$/.test(trimmed) && Number(trimmed) >= 4) {
        return Number(trimmed);
      }
    }
    return null;
  }
  if (expr.type === "TemplateLiteral" && expr.expressions.length === 0 && expr.quasis.length === 1) {
    const trimmed = (expr.quasis[0].value.cooked ?? "").trim();
    if (/^[0-9]+$/.test(trimmed) && Number(trimmed) >= 4) {
      return Number(trimmed);
    }
    return null;
  }
  if (expr.type === "UnaryExpression" && expr.operator === "+") {
    return findDeepHeadingLevel(context, expr.argument, seen);
  }
  if (expr.type === "ConditionalExpression") {
    return findDeepHeadingLevel(context, expr.consequent, seen)
      ?? findDeepHeadingLevel(context, expr.alternate, seen);
  }
  if (expr.type === "LogicalExpression") {
    return findDeepHeadingLevel(context, expr.left, seen)
      ?? findDeepHeadingLevel(context, expr.right, seen);
  }
  if (expr.type === "Identifier") {
    for (const init of resolveVariableInits(context, expr)) {
      const found = findDeepHeadingLevel(context, init, seen);
      if (found !== null) return found;
    }
  }
  return null;
}

function hasSmallSizeValue(context, node, seen = new Set()) {
  if (!node) return false;
  if (node.type === "JSXExpressionContainer") {
    return hasSmallSizeValue(context, node.expression, seen);
  }
  const expr = unwrapExpression(node);
  if (!expr || seen.has(expr)) return false;
  seen.add(expr);
  if (stringLiteralValue(expr) === "sm") return true;
  if (expr.type === "ConditionalExpression") {
    return hasSmallSizeValue(context, expr.consequent, seen)
      || hasSmallSizeValue(context, expr.alternate, seen);
  }
  if (expr.type === "LogicalExpression") {
    return hasSmallSizeValue(context, expr.left, seen)
      || hasSmallSizeValue(context, expr.right, seen);
  }
  if (expr.type === "Identifier") {
    for (const init of resolveVariableInits(context, expr)) {
      if (hasSmallSizeValue(context, init, seen)) return true;
    }
  }
  return false;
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
            return nameNode.property.name === "Text";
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
    "no-deep-heading": {
      meta: {
        type: "problem",
        docs: {
          description: "Forbids Astryx Heading level 4, 5, or 6 across src; keep headings at levels 1-3 and use <Text type=\"label\"> below level 3.",
        },
        schema: [],
      },
      create(context) {
        const headingNames = new Set();
        const headingSubpathNamespaces = new Set();
        const coreNamespaces = new Set();
        const factories = createElementFactoryTracker();
        const pendingJsx = [];
        const pendingCalls = [];

        function isHeadingExpression(expr, seen = new Set()) {
          const node = unwrapExpression(expr);
          if (!node || seen.has(node)) return false;
          seen.add(node);
          if (node.type === "Identifier") {
            if (headingNames.has(node.name)) return true;
            for (const init of resolveVariableInits(context, node)) {
              if (isHeadingExpression(init, seen)) return true;
            }
            return false;
          }
          if (node.type === "MemberExpression" && node.object?.type === "Identifier") {
            const propName = node.computed
              ? stringLiteralValue(node.property)
              : node.property?.type === "Identifier"
                ? node.property.name
                : null;
            if (!propName) return false;
            if (coreNamespaces.has(node.object.name) && propName === "Heading") return true;
            if (headingSubpathNamespaces.has(node.object.name) && (propName === "Heading" || propName === "default")) {
              return true;
            }
          }
          return false;
        }

        function isHeadingJsxName(nameNode) {
          if (!nameNode) return false;
          if (nameNode.type === "JSXIdentifier") {
            if (headingNames.has(nameNode.name)) return true;
            for (const init of resolveVariableInits(context, nameNode)) {
              if (isHeadingExpression(init)) return true;
            }
            return false;
          }
          if (
            nameNode.type === "JSXMemberExpression"
            && nameNode.object?.type === "JSXIdentifier"
            && nameNode.property?.type === "JSXIdentifier"
          ) {
            const obj = nameNode.object.name;
            const prop = nameNode.property.name;
            if (coreNamespaces.has(obj) && prop === "Heading") return true;
            if (headingSubpathNamespaces.has(obj) && (prop === "Heading" || prop === "default")) return true;
          }
          return false;
        }

        function reportDeepLevel(node, level) {
          context.report({
            node,
            message: `Do not use Heading level={${level}}; headings stay at level 1, 2, or 3 (use <Text type="label"> below level 3).`,
          });
        }

        function checkPropsExpression(reportNode, expr) {
          for (const obj of collectScopedObjects(context, expr)) {
            for (const prop of obj.properties) {
              if (prop.type !== "Property" || propertyKeyName(prop) !== "level") continue;
              const deepLevel = findDeepHeadingLevel(context, prop.value);
              if (deepLevel !== null) {
                reportDeepLevel(reportNode, deepLevel);
                return;
              }
            }
          }
        }

        return {
          ImportDeclaration(node) {
            const source = node.source?.value;
            if (typeof source !== "string") return;
            factories.trackImport(source, node.specifiers);
            if (source === "@astryxdesign/core/Heading") {
              for (const spec of node.specifiers ?? []) {
                if (spec.type === "ImportDefaultSpecifier" && spec.local?.name) {
                  headingNames.add(spec.local.name);
                } else if (spec.type === "ImportNamespaceSpecifier" && spec.local?.name) {
                  headingSubpathNamespaces.add(spec.local.name);
                } else if (spec.type === "ImportSpecifier" && spec.local?.name) {
                  const imported = moduleExportName(spec.imported);
                  if (imported === "Heading" || imported === "default") {
                    headingNames.add(spec.local.name);
                  }
                }
              }
            } else if (source === "@astryxdesign/core") {
              for (const spec of node.specifiers ?? []) {
                if ((spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") && spec.local?.name) {
                  coreNamespaces.add(spec.local.name);
                } else if (spec.type === "ImportSpecifier" && spec.local?.name) {
                  if (moduleExportName(spec.imported) === "Heading") {
                    headingNames.add(spec.local.name);
                  }
                }
              }
            }
          },
          JSXOpeningElement(node) {
            pendingJsx.push(node);
          },
          CallExpression(node) {
            pendingCalls.push(node);
          },
          "Program:exit"() {
            for (const node of pendingJsx) {
              if (!isHeadingJsxName(node.name)) continue;
              for (const attr of node.attributes) {
                if (attr.type === "JSXSpreadAttribute") {
                  checkPropsExpression(attr, attr.argument);
                  continue;
                }
                if (attr.type !== "JSXAttribute" || attr.name?.type !== "JSXIdentifier" || attr.name.name !== "level") {
                  continue;
                }
                const deepLevel = findDeepHeadingLevel(context, attr.value);
                if (deepLevel !== null) {
                  reportDeepLevel(attr, deepLevel);
                }
              }
            }
            for (const node of pendingCalls) {
              if (!factories.isFactoryCall(node) || node.arguments.length < 2) continue;
              const [tagArg, propsArg] = node.arguments;
              if (!isHeadingExpression(tagArg) || !propsArg) continue;
              checkPropsExpression(propsArg, propsArg);
            }
          },
        };
      },
    },
    "no-small-buttons": {
      meta: {
        type: "problem",
        docs: {
          description: "Forbids size=\"sm\" on action controls outside src/ui (Button, IconButton, MoreMenu, DropdownMenu, ToggleButton, ButtonGroup, PageHeaderMenu).",
        },
        schema: [],
      },
      create(context) {
        const actionControlNames = new Set();
        const coreNamespaces = new Set();
        const subpathNamespaces = new Set();
        const uiNamespaces = new Set();
        const factories = createElementFactoryTracker();
        const pendingJsx = [];
        const pendingCalls = [];

        function isActionControlExpression(expr, seen = new Set()) {
          const node = unwrapExpression(expr);
          if (!node || seen.has(node)) return false;
          seen.add(node);
          if (node.type === "Identifier") {
            if (actionControlNames.has(node.name)) return true;
            for (const init of resolveVariableInits(context, node)) {
              if (isActionControlExpression(init, seen)) return true;
            }
            return false;
          }
          if (node.type === "MemberExpression" && node.object?.type === "Identifier") {
            const propName = node.computed
              ? stringLiteralValue(node.property)
              : node.property?.type === "Identifier"
                ? node.property.name
                : null;
            if (!propName) return false;
            if (coreNamespaces.has(node.object.name) && SMALL_BUTTON_ASTRYX_IMPORTS.has(propName)) return true;
            if (
              subpathNamespaces.has(node.object.name)
              && (SMALL_BUTTON_ASTRYX_IMPORTS.has(propName) || propName === "default")
            ) {
              return true;
            }
            if (uiNamespaces.has(node.object.name) && propName === "PageHeaderMenu") return true;
          }
          return false;
        }

        function isActionControlJsxName(nameNode) {
          if (!nameNode) return false;
          if (nameNode.type === "JSXIdentifier") {
            if (actionControlNames.has(nameNode.name)) return true;
            for (const init of resolveVariableInits(context, nameNode)) {
              if (isActionControlExpression(init)) return true;
            }
            return false;
          }
          if (
            nameNode.type === "JSXMemberExpression"
            && nameNode.object?.type === "JSXIdentifier"
            && nameNode.property?.type === "JSXIdentifier"
          ) {
            const obj = nameNode.object.name;
            const prop = nameNode.property.name;
            if (coreNamespaces.has(obj) && SMALL_BUTTON_ASTRYX_IMPORTS.has(prop)) return true;
            if (subpathNamespaces.has(obj) && (SMALL_BUTTON_ASTRYX_IMPORTS.has(prop) || prop === "default")) {
              return true;
            }
            if (uiNamespaces.has(obj) && prop === "PageHeaderMenu") return true;
          }
          return false;
        }

        function reportSmallButton(node) {
          context.report({
            node,
            message: "Do not pass size=\"sm\" to action controls outside src/ui; use the default button size.",
          });
        }

        function checkPropsExpression(reportNode, expr) {
          for (const obj of collectScopedObjects(context, expr)) {
            for (const prop of obj.properties) {
              if (prop.type !== "Property" || propertyKeyName(prop) !== "size") continue;
              if (hasSmallSizeValue(context, prop.value)) {
                reportSmallButton(reportNode);
                return;
              }
            }
          }
        }

        return {
          ImportDeclaration(node) {
            const source = node.source?.value;
            if (typeof source !== "string") return;
            factories.trackImport(source, node.specifiers);
            if (isAstryxCoreSource(source)) {
              const isActionSubpath = SMALL_BUTTON_ASTRYX_SUBPATHS.has(source);
              for (const spec of node.specifiers ?? []) {
                if (spec.type === "ImportSpecifier" && spec.local?.name) {
                  const imported = moduleExportName(spec.imported);
                  if (
                    (imported && SMALL_BUTTON_ASTRYX_IMPORTS.has(imported))
                    || (isActionSubpath && imported === "default")
                  ) {
                    actionControlNames.add(spec.local.name);
                  }
                } else if (spec.type === "ImportDefaultSpecifier" && spec.local?.name) {
                  if (isActionSubpath) {
                    actionControlNames.add(spec.local.name);
                  } else if (source === "@astryxdesign/core") {
                    coreNamespaces.add(spec.local.name);
                  }
                } else if (spec.type === "ImportNamespaceSpecifier" && spec.local?.name) {
                  if (isActionSubpath) {
                    subpathNamespaces.add(spec.local.name);
                  } else if (source === "@astryxdesign/core") {
                    coreNamespaces.add(spec.local.name);
                  }
                }
              }
            } else if (isUiLayerSource(source)) {
              for (const spec of node.specifiers ?? []) {
                if (spec.type === "ImportSpecifier" && spec.local?.name) {
                  if (moduleExportName(spec.imported) === "PageHeaderMenu") {
                    actionControlNames.add(spec.local.name);
                  }
                } else if ((spec.type === "ImportNamespaceSpecifier" || spec.type === "ImportDefaultSpecifier") && spec.local?.name) {
                  uiNamespaces.add(spec.local.name);
                }
              }
            }
          },
          JSXOpeningElement(node) {
            pendingJsx.push(node);
          },
          CallExpression(node) {
            pendingCalls.push(node);
          },
          "Program:exit"() {
            for (const node of pendingJsx) {
              if (!isActionControlJsxName(node.name)) continue;
              for (const attr of node.attributes) {
                if (attr.type === "JSXSpreadAttribute") {
                  checkPropsExpression(attr, attr.argument);
                  continue;
                }
                if (attr.type !== "JSXAttribute" || attr.name?.type !== "JSXIdentifier" || attr.name.name !== "size") {
                  continue;
                }
                if (hasSmallSizeValue(context, attr.value)) {
                  reportSmallButton(attr);
                }
              }
            }
            for (const node of pendingCalls) {
              if (!factories.isFactoryCall(node) || node.arguments.length < 2) continue;
              const [tagArg, propsArg] = node.arguments;
              if (!isActionControlExpression(tagArg) || !propsArg) continue;
              checkPropsExpression(propsArg, propsArg);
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
      ...statusImports,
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

const scripts = "**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}";
const scriptFiles = [`src/${scripts}`];

export default [
  { ignores: ["dist/**"] },
  {
    files: [scripts],
    ignores: scriptFiles,
    languageOptions: { parser: tsParser },
    rules: { "no-restricted-syntax": ["error", noTreeList] },
  },
  {
    files: scriptFiles,
    languageOptions: { parser: tsParser },
    linterOptions: { noInlineConfig: true },
    plugins: {
      "oc-layout": ocLayoutPlugin,
      "react-hooks": reactHooks,
    },
    rules: {
      "oc-layout/no-deep-heading": "error",
      // A hook after an early return ends the render, and the reader loses the whole screen.
      "react-hooks/rules-of-hooks": "error",
    },
  },
  {
    // Only the drawers in src/ui/overlay may import Astryx's Drawer. The block below repeats this for the screens.
    files: scriptFiles,
    ignores: ["src/ui/overlay/**", "src/ui/status/**"],
    rules: {
      "no-restricted-imports": ["error", { paths: [...drawerImports, ...statusImports] }],
      "no-restricted-syntax": [
        "error",
        { selector: lazyDrawerOrRootImport, message: drawerMessage },
        lazyStatusImport,
        ...designEverywhere,
      ],
    },
  },
  {
    // The status kit is the one place that draws Astryx's Badge and StatusDot.
    files: ["src/ui/status/**"],
    rules: {
      "no-restricted-imports": ["error", { paths: drawerImports }],
      "no-restricted-syntax": ["error", { selector: lazyDrawerOrRootImport, message: drawerMessage }, ...designEverywhere],
    },
  },
  {
    // The overlays may import Drawer, and draw no header or footer rule.
    files: ["src/ui/overlay/**"],
    rules: {
      "no-restricted-imports": ["error", { paths: statusImports }],
      "no-restricted-syntax": ["error", lazyStatusImport, ...designEverywhere, overlayChromeRule],
    },
  },
  {
    // The shared layer (src/ui) owns CSS and layout, and src/main.tsx loads the theme and the global stylesheet.
    files: scriptFiles,
    ignores: ["src/ui/**", "src/main.tsx"],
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
        lazyStatusImport,
        ...designEverywhere,
        ...designScreens,
      ],
    },
  },
  {
    // Action controls outside src/ui stay at default size (no size="sm").
    files: scriptFiles,
    ignores: ["src/ui/**", "src/main.tsx"],
    rules: {
      "oc-layout/no-small-buttons": "error",
    },
  },
  ...[...allowedByImporter].map(([importer, allowed]) => ({
    files: [importer],
    rules: { "no-restricted-imports": ["error", cssImports(allowed)] },
  })),
];
