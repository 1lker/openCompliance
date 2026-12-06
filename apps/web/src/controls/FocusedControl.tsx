import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Spinner } from "@astryxdesign/core/Spinner";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useActionToast } from "../ui/feedback";
import { PageHeader } from "../ui/PageHeader";
import { changesControl } from "../workspace-session/capabilities";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlDetailSection, { type ControlDetailPanel, useStaleControlPins } from "./ControlDetailSection";
import { ControlSectionLevel } from "./outline";
import {
  CONTROL_REQUEST_TIMEOUT_MS, ControlScopeError, listControlRevisions, reviseControl, type Control, type ControlDefinition,
} from "./transport";
import { workspaceHref } from "../routes/paths";

/** The control a link opens. A link that names no revision opens the current one. */
export type FocusedControlTarget = { controlId: string; expectedRevision?: number };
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

export function parseControlsRoute(search: string): ControlsRoute {
  const params = new URLSearchParams(search);
  const keys = [...params.keys()];
  const hasSingleView = params.getAll("view").length === 1;

  if (!params.has("control") && !params.has("request") && !params.has("revision")) {
    return { kind: "catalogue" };
  }

  const controls = params.getAll("control");
  if (params.has("request")) {
    const requests = params.getAll("request");
    const valid = keys.every((k) => k === "view" || k === "control" || k === "request")
      && hasSingleView
      && controls.length === 1
      && requests.length === 1
      && isProgramRecordId(controls[0])
      && isProgramRecordId(requests[0]);
    return {
      kind: "evidence-request",
      focus: valid ? { controlId: controls[0]!, requestId: requests[0]! } : null,
    };
  }

  const revisions = params.getAll("revision");
  const expectedRevision = revisions.length === 1 ? parseControlRevision(revisions[0]!) : undefined;
  const valid = keys.every((k) => k === "view" || k === "control" || k === "revision")
    && hasSingleView
    && controls.length === 1
    && (revisions.length === 0 || expectedRevision !== undefined)
    && isProgramRecordId(controls[0]);
  return {
    kind: "control",
    focus: valid ? { controlId: controls[0]!, ...(expectedRevision === undefined ? {} : { expectedRevision }) } : null,
  };
}

function validateControlRevisions(controlId: string, revisions: Control[], nextBefore: string | null): Control {
  const latest = revisions[0];
  if (
    !latest
    || revisions.length > 30
    || !isProgramRecordId(latest.id)
    || latest.id !== controlId
    || revisions.some((revision, index) => index > 0 && revision.revision >= revisions[index - 1]!.revision)
    || (nextBefore !== null && nextBefore !== String(revisions.at(-1)?.revision))
  ) {
    throw new ControlScopeError();
  }
  return latest;
}

function isInvalidHistoryError(failure: unknown) {
  return failure instanceof Error && failure.message === "Invalid control history";
}

export default function FocusedControl({
  access,
  focus,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  focus: FocusedControlTarget | null;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [control, setControl] = useState<Control>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const stalePins = useStaleControlPins();
  const [panels, setPanels] = useState<ReadonlySet<ControlDetailPanel>>(() => new Set());
  const [editing, setEditing] = useState<Control>();
  const toast = useActionToast();
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const initialFocused = useRef(false);
  const controlId = focus?.controlId;
  const expectedRevision = focus?.expectedRevision;

  const handleAccessError = useCallback((failure: unknown) => {
    const isAuthFailure = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
    const isUnavailable = failure instanceof ControlScopeError
      || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))
      || isInvalidHistoryError(failure);
    if (!isUnavailable) return false;
    setControl(undefined);
    setStatus("unavailable");
    if (isAuthFailure) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  useLayoutEffect(() => {
    if (!controlId) {
      setControl(undefined);
      setStatus("unavailable");
      return;
    }
    const controller = new AbortController();
    const signal = controller.signal;
    initialFocused.current = false;
    setStatus("loading");
    setControl(undefined);

    async function load() {
      if (access.role !== "operator" || access.workspaceId === "demo") {
        throw new ControlScopeError();
      }
      const { revisions, nextBefore } = await listControlRevisions(access, controlId!, null, bounded(signal));
      const latest = validateControlRevisions(controlId!, revisions, nextBefore);
      if (expectedRevision !== undefined && latest.revision < expectedRevision) {
        throw new ControlScopeError();
      }
      return latest;
    }

    void load().then((latest) => {
      if (signal.aborted) return;
      setControl(latest);
      setStatus("ready");
    }).catch((failure: unknown) => {
      if (signal.aborted) return;
      setControl(undefined);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setStatus("unavailable");
        onAccessChange(failure);
        return;
      }
      const isUnavailable = failure instanceof ControlScopeError
        || (failure instanceof ApiError && [400, 404].includes(failure.status))
        || isInvalidHistoryError(failure);
      setStatus(isUnavailable ? "unavailable" : "error");
    });

    return () => controller.abort();
  }, [access, controlId, expectedRevision, attempt, onAccessChange]);

  useLayoutEffect(() => {
    if (status === "ready" && control && !initialFocused.current) {
      initialFocused.current = true;
      detailHeading.current?.focus();
    }
  }, [status, control]);

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!control) return;
    if (access.role !== "operator" || access.workspaceId === "demo") {
      throw new ControlScopeError();
    }
    const { revisions, nextBefore } = await listControlRevisions(access, control.id, null, bounded(signal));
    const nextLatest = validateControlRevisions(control.id, revisions, nextBefore);
    if (nextLatest.revision <= control.revision) {
      throw new Error("Latest revision unavailable");
    }
    if (!signal.aborted) {
      setControl(nextLatest);
      detailHeading.current?.focus();
    }
  }

  async function revise(definition: ControlDefinition, requestId: string, signal: AbortSignal) {
    if (!editing) return undefined;
    try {
      return await reviseControl(access, editing.id, editing.revision, definition, requestId,
        AbortSignal.any([signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]));
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return undefined;
      throw failure;
    }
  }

  async function loadLatestForEdit(signal: AbortSignal) {
    if (!editing) return;
    const { revisions, nextBefore } = await listControlRevisions(access, editing.id, null, bounded(signal));
    const latest = validateControlRevisions(editing.id, revisions, nextBefore);
    if (latest.revision <= editing.revision) throw new Error("Latest revision unavailable");
    if (!signal.aborted) {
      setControl(latest);
      setEditing(latest);
    }
  }

  // The page names the control in its own header while it loads and once it shows; a control that cannot be shown
  // keeps the Controls header, so the page always has one title.
  useOwnPageHeader(focus !== null && (status === "loading" || status === "ready"));
  const crumbs = (
    <Breadcrumbs label="Control navigation">
      <BreadcrumbItem href={workspaceHref("controls")}>Controls</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{control?.title ?? "Control"}</BreadcrumbItem>
    </Breadcrumbs>
  );
  const back = <VStack hAlign="start"><Link href={workspaceHref("controls")} hasUnderline>Back to controls</Link></VStack>;
  const openedFrom = control && focus?.expectedRevision !== undefined && control.revision > focus.expectedRevision
    ? focus.expectedRevision
    : undefined;

  let content: ReactNode;
  if (!focus || status === "unavailable") {
    content = <>{back}<Banner status="warning" role="alert" title="Control unavailable." /></>;
  } else if (status === "error") {
    content = (
      <>
        {back}
        <Banner
          status="error"
          role="alert"
          title="Could not load the control."
          endContent={<Button label="Retry" onClick={() => setAttempt((n) => n + 1)} />}
        />
      </>
    );
  } else if (status === "loading" || !control) {
    content = <>{crumbs}<Spinner label="Loading control detail" /></>;
  } else {
    content = (
      <>
        {crumbs}
        <PageHeader title={control.title} description={`Revision ${control.revision}`} headingRef={detailHeading}
          primaryAction={changesControl(access, control)
            ? <Button label="Edit control" variant="primary" isDisabled={Boolean(editing)} onClick={() => setEditing(control)} />
            : undefined} />
        {editing && (
          <ControlDefinitionForm
            key={`${editing.id}:${editing.revision}`}
            access={access}
            initial={editing}
            onAccessChange={onAccessChange}
            save={revise}
            onLoadLatest={loadLatestForEdit}
            onSaved={({ control: saved }) => {
              setEditing(undefined);
              setControl(saved);
              toast.done("Control revision saved.");
              detailHeading.current?.focus();
            }}
            onCancel={() => setEditing(undefined)}
          />
        )}
        <ControlSectionLevel value={2}>
          <ControlDetailSection
            access={access}
            control={control}
            openedFromRevision={openedFrom}
            titleInPageHeader
            panels={panels}
            setPanels={setPanels}
            stalePins={stalePins}
            onAccessError={handleAccessError}
            onReloadControl={reloadSelectedControl}
            onControlChange={(change) => setControl((current) => current && { ...current, ...change })}
            banner={openedFrom !== undefined ? (
              <Banner
                status="warning"
                role="alert"
                title="The control revision changed."
                description={`Opened from revision ${openedFrom}. Showing current revision ${control.revision}.`}
              />
            ) : undefined}
          />
        </ControlSectionLevel>
      </>
    );
  }

  return <VStack gap={4} style={{ overflowWrap: "anywhere" }}>{content}</VStack>;
}
