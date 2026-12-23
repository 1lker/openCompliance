import { isProgramRecordId } from "../program-scope/transport";
import { isControlTab, sanitizeControlsFrom, type ControlTab } from "./links";

/** The control a link opens. A link that names no revision opens the current one. */
export type FocusedControlTarget = {
  controlId: string;
  expectedRevision?: number;
  tab: ControlTab;
  /** True when the URL carried an explicit `tab=` parameter. */
  hasExplicitTab: boolean;
  /** True when opened at canonical `/controls/$controlId`, false at legacy `/controls?control=<id>`. */
  canonicalPath: boolean;
  /** Sanitized controls-register query params preserved for the Controls breadcrumb. */
  from?: string;
};
export type FocusedEvidenceRequestTarget = { controlId: string; requestId: string };

export type ControlsRoute =
  | { kind: "catalogue" }
  | { kind: "control"; focus: FocusedControlTarget | null }
  | { kind: "evidence-request"; focus: FocusedEvidenceRequestTarget | null };

function parseControlRevision(value: string): number | undefined {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) return undefined;
  const revision = Number(value);
  return revision >= 1 && revision <= 2147483647 ? revision : undefined;
}

const CONTROL_ROUTE_KEYS: ReadonlySet<string> = new Set(["view", "control", "controlId", "revision", "tab", "from"]);

export function parseControlsRoute(search: string): ControlsRoute {
  const params = new URLSearchParams(search);
  const keys = [...params.keys()];
  const hasSingleView = params.getAll("view").length === 1;

  if (!params.has("control") && !params.has("controlId") && !params.has("request") && !params.has("revision")) {
    return { kind: "catalogue" };
  }

  const controls = params.getAll("control");
  const controlIds = params.getAll("controlId");
  if (params.has("request")) {
    const requests = params.getAll("request");
    const valid = keys.every((k) => k === "view" || k === "control" || k === "request")
      && hasSingleView
      && controls.length === 1
      && controlIds.length === 0
      && requests.length === 1
      && isProgramRecordId(controls[0])
      && isProgramRecordId(requests[0]);
    return {
      kind: "evidence-request",
      focus: valid ? { controlId: controls[0]!, requestId: requests[0]! } : null,
    };
  }

  const canonicalPath = controlIds.length === 1 && controls.length === 0;
  const rawControlId = canonicalPath ? controlIds[0] : (controlIds.length === 0 && controls.length === 1 ? controls[0] : undefined);
  const revisions = params.getAll("revision");
  const expectedRevision = revisions.length === 1 ? parseControlRevision(revisions[0]!) : undefined;
  const rawTab = params.get("tab");
  const tab: ControlTab = isControlTab(rawTab) ? rawTab : "evidence";
  const hasExplicitTab = params.has("tab");
  const from = sanitizeControlsFrom(params.get("from"));
  const valid = keys.every((k) => CONTROL_ROUTE_KEYS.has(k))
    && hasSingleView
    && rawControlId !== undefined
    && (revisions.length === 0 || expectedRevision !== undefined)
    && isProgramRecordId(rawControlId);
  return {
    kind: "control",
    focus: valid ? {
      controlId: rawControlId!,
      ...(expectedRevision === undefined ? {} : { expectedRevision }),
      tab,
      hasExplicitTab,
      canonicalPath,
      ...(from ? { from } : {}),
    } : null,
  };
}
