import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sameMemberScope } from "../shared/access";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { personName, personStatus } from "../ui/Person";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { changesControl, reachesSection } from "../workspace-session/capabilities";
import {
  attachRestoreDrillToControl,
  isRecoveryScopeFailure,
  type RestoreDrill,
} from "./transport";

/** Each submission attaches the restore drill to one chosen control. */
const ATTACH_CONTROL_LIMIT = 1;

function controlReference(control: Control): string | undefined {
  if (control.owner) {
    return [personName(control.owner), personStatus(control.owner, control.ownerActive)].filter(Boolean).join(" · ");
  }
  return control.scope || undefined;
}

/**
 * Wide drawer using the shared `RecordPicker` and `SelectionTray` to attach a restore drill as
 * evidence on a control the signed-in member is allowed to change.
 */
export function AttachDrillDrawer({
  access,
  drill,
  isOpen,
  onClose,
  onAttached,
  onScopeFailure,
  onAccessRefresh,
}: {
  access: WorkspaceAccess;
  drill: RestoreDrill | null;
  isOpen: boolean;
  onClose: () => void;
  onAttached: (control: Control) => void;
  onScopeFailure: (failure: unknown) => boolean;
  onAccessRefresh: () => void;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [loading, setLoading] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [retryCursor, setRetryCursor] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [controlId, setControlId] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const lifetime = useRef<AbortController | null>(null);
  const readAbort = useRef<AbortController | null>(null);

  /** Loads every control page in turn so the picker searches the full register. */
  async function loadFrom(startBefore: string | null) {
    const outer = lifetime.current?.signal;
    if (!outer || outer.aborted) return;
    readAbort.current?.abort();
    const read = new AbortController();
    readAbort.current = read;
    const signal = AbortSignal.any([outer, read.signal]);
    setLoadError("");
    setLoading(startBefore === null);
    setRetrying(startBefore !== null);
    let cursor = startBefore;
    const seenCursors = new Set<string>(cursor ? [cursor] : []);
    let loadedAny = startBefore !== null;
    try {
      while (true) {
        const pageCursor = cursor;
        const page = await listControls(access, pageCursor, withRequestTimeout(signal));
        if (signal.aborted) return;
        setControls((current) => {
          const base = pageCursor === null ? [] : current ?? [];
          const known = new Set(base.map((item) => item.id));
          return [...base, ...page.controls.filter((item) => !known.has(item.id))];
        });
        loadedAny = true;
        if (!page.nextBefore || seenCursors.has(page.nextBefore)) {
          setRetryCursor(null);
          setLoading(false);
          setRetrying(false);
          return;
        }
        seenCursors.add(page.nextBefore);
        cursor = page.nextBefore;
      }
    } catch (failure) {
      if (signal.aborted) return;
      setLoading(false);
      setRetrying(false);
      if (!isScopeFailure(failure) || !onScopeFailure(failure)) {
        setRetryCursor(cursor);
        setLoadError(loadedAny ? "Could not load all controls." : "Could not load controls.");
      }
    }
  }

  useEffect(() => {
    if (!isOpen || !drill) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setControls(undefined);
    setSearch("");
    setLoadError("");
    setRetrying(false);
    setRetryCursor(null);
    setControlId(undefined);
    setError("");
    void loadFrom(null);
    return () => {
      readAbort.current?.abort();
      controller.abort();
    };
  }, [isOpen, drill?.id]);

  const attachableControls = (controls ?? []).filter(
    (control) => reachesSection(access, "attachRestoreDrill") && changesControl(access, control),
  );
  const needle = search.trim().toLowerCase();
  const visibleControls = attachableControls.filter((control) => {
    if (!needle) return true;
    const owner = control.owner ? personName(control.owner) : "";
    return `${control.title} ${control.objective} ${control.scope} ${owner}`.toLowerCase().includes(needle);
  });

  const controlRecords: PickerRecord[] = visibleControls.map((control) => {
    const reviewDate = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
    return {
      key: control.id,
      title: control.title,
      kind: "Control",
      reference: controlReference(control),
      result: <Text color="secondary">{control.applicability === "excluded" ? "Excluded" : "Applicable"}</Text>,
      date: reviewDate
        ? <DateText value={reviewDate} />
        : <Text color="secondary">No review date</Text>,
    };
  });

  const selectedControl = controlId ? attachableControls.find((control) => control.id === controlId) : undefined;
  const selectedKeys = new Set(selectedControl ? [selectedControl.id] : []);
  const trayItems: TrayItem[] = selectedControl
    ? [{
      key: selectedControl.id,
      label: selectedControl.title,
      onRemove: () => {
        setControlId(undefined);
        setError("");
      },
    }]
    : [];

  const missing = !selectedControl ? "Choose a control." : "";
  const emptyText = (controls?.length ?? 0) > 0 && attachableControls.length === 0
    ? "No controls you own are available."
    : "No controls yet. Create a control in Controls first.";

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !drill || !selectedControl || busy) return;
    setBusy(true);
    setError("");
    try {
      await attachRestoreDrillToControl(access, selectedControl.id, drill.id, withRequestTimeout(signal));
      onAttached(selectedControl);
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 403 && apiErrorCode(failure) === "role_not_allowed") {
        try {
          const session = await loadSession(withRequestTimeout(signal, SESSION_TIMEOUT_MS));
          if (signal.aborted) return;
          if (!sameMemberScope(access, session) || !reachesSection(session, "restoreDrills")) {
            onScopeFailure(failure);
            return;
          }
          if (!reachesSection(session, "attachRestoreDrill") || !changesControl(session, selectedControl)) {
            onAccessRefresh();
            return;
          }
          setError("Only the control owner can attach evidence to this control.");
          return;
        } catch (sessionFailure) {
          if (signal.aborted) return;
          if (isAuthError(sessionFailure)) {
            onScopeFailure(sessionFailure);
            return;
          }
          setError("Could not attach the restore drill. Try again.");
          return;
        }
      }
      if (isRecoveryScopeFailure(failure) && onScopeFailure(failure)) {
        return;
      }
      setError("Could not attach the restore drill. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen && drill !== null}
      title="Attach as evidence"
      size="wide"
      subtitle={drill ? `Restore drill · ${formatDateTime(drill.performedAt)}` : undefined}
      onClose={onClose}
      onSubmit={() => { void submit(); }}
      submitLabel="Attach as evidence"
      isSubmitting={busy}
      isSubmitDisabled={(loading || retrying) && !selectedControl}
      disabledReason={missing || undefined}
      isDirty={Boolean(controlId)}
      error={error || undefined}
    >
      <RecordPicker
        label="Controls"
        columns={{ record: "Control", result: "Applicability", date: "Next review" }}
        records={controlRecords}
        selectedKeys={selectedKeys}
        count={selectedKeys.size}
        limit={ATTACH_CONTROL_LIMIT}
        onToggle={(record, checked) => {
          setControlId(checked ? record.key : undefined);
          setError("");
        }}
        onToggleAll={(rows, checked) => {
          setControlId(checked ? rows[0]?.key : undefined);
          setError("");
        }}
        search={search}
        onSearch={setSearch}
        searchLabel="Search controls"
        searchDescription="Matches the control title, objective or scope. Press Enter to search."
        loading={loading || (retrying && controlRecords.length === 0)}
        error={loadError || undefined}
        onRetry={() => { void loadFrom(retryCursor); }}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={busy}
        emptyText={emptyText}
        noMatchText="No controls match this search."
      />
      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={selectedKeys.size} limit={ATTACH_CONTROL_LIMIT} isDisabled={busy} />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
