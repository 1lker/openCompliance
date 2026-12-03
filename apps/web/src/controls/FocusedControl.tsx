import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Spinner } from "@astryxdesign/core/Spinner";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import ControlDetailSection, { controlDetailTabs, type ControlDetailTab, useStaleControlPins } from "./ControlDetailSection";
import { ControlScopeError, listControlRevisions, type Control } from "./transport";

export type FocusedControlTarget = { controlId: string; expectedRevision: number };
export type FocusedEvidenceRequestTarget = { controlId: string; requestId: string };

export type ControlsRoute =
  | { kind: "catalogue"; selectedId?: string; tab?: ControlDetailTab }
  | { kind: "control"; focus: FocusedControlTarget | null }
  | { kind: "evidence-request"; focus: FocusedEvidenceRequestTarget | null };

function parseControlRevision(value: string): number | undefined {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) return undefined;
  const revision = Number(value);
  return revision >= 1 && revision <= 2147483647 ? revision : undefined;
}

export function controlsRegisterHref(selectedId?: string, tab: ControlDetailTab = "evidence") {
  if (!selectedId) return "/?view=controls";
  const params = new URLSearchParams({ view: "controls", control: selectedId });
  if (tab !== "evidence") params.set("tab", tab);
  return `/?${params}`;
}

function isDetailTab(value: string | undefined): value is ControlDetailTab {
  return controlDetailTabs.some((tab) => tab === value);
}

export function parseControlsRoute(search: string): ControlsRoute {
  const params = new URLSearchParams(search);
  const keys = [...params.keys()];
  const hasSingleView = params.getAll("view").length === 1;

  if (!params.has("control") && !params.has("request") && !params.has("revision")) {
    return { kind: "catalogue" };
  }

  if (!params.has("request") && !params.has("revision")) {
    const selected = params.getAll("control");
    const tabs = params.getAll("tab");
    if (keys.every((k) => k === "view" || k === "control" || k === "tab") && hasSingleView && selected.length === 1
      && isProgramRecordId(selected[0]) && tabs.length <= 1 && (!tabs.length || isDetailTab(tabs[0]))) {
      return { kind: "catalogue", selectedId: selected[0], tab: tabs[0] as ControlDetailTab | undefined };
    }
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
    && expectedRevision !== undefined
    && isProgramRecordId(controls[0]);
  return {
    kind: "control",
    focus: valid ? { controlId: controls[0]!, expectedRevision } : null,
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
  const [tab, setTab] = useState<ControlDetailTab>("evidence");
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
    if (!controlId || expectedRevision === undefined) {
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
      if (latest.revision < expectedRevision!) {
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

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      <VStack hAlign="start"><Link href="/?view=controls" hasUnderline>Back to controls</Link></VStack>
      {!focus || status === "unavailable" ? (
        <Banner status="warning" role="alert" title="Control unavailable." />
      ) : status === "error" ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load the control."
          endContent={<Button label="Retry loading control" onClick={() => setAttempt((n) => n + 1)} />}
        />
      ) : status === "loading" || !control ? (
        <Spinner label="Loading control detail" />
      ) : (
        <ControlDetailSection
          access={access}
          control={control}
          openedFromRevision={control.revision > focus.expectedRevision ? focus.expectedRevision : undefined}
          headingRef={detailHeading}
          tab={tab}
          setTab={setTab}
          stalePins={stalePins}
          onAccessError={handleAccessError}
          onReloadControl={reloadSelectedControl}
          banner={control.revision > focus.expectedRevision ? (
            <Banner
              status="warning"
              role="alert"
              title="The control revision changed."
              description={`Opened from revision ${focus.expectedRevision}. Showing current revision ${control.revision}.`}
            />
          ) : undefined}
        />
      )}
    </VStack>
  );
}
