import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { SELECTION_LIST_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import GitHubWindowFacts from "./GitHubWindowFacts";
import GitHubWindowPicker from "./GitHubWindowPicker";
import { attachWindowSample, type SampleCheck, type WindowSample } from "./githubWindowTransport";
import { selectionMatches } from "./helpers";
import type { AuditEngagementDetail } from "./types";

export default function EngagementGitHubWindow({
  access, detail, githubConnected, headingLevel = 2, onSelectSample, onAuthFailure, onRefresh,
}: {
  access: WorkspaceAccess;
  detail: AuditEngagementDetail;
  githubConnected?: boolean;
  headingLevel?: 2 | 3;
  onSelectSample: (sample: SampleCheck) => void;
  onAuthFailure: (error?: ApiError) => void;
  onRefresh: () => void;
}) {
  const { engagement, selections } = detail;
  const windowStart = engagement.asOfOn ? undefined : engagement.periodFrom;
  const [saved, setSaved] = useState<WindowSample>();
  const toast = useActionToast();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [staleDetail, setStaleDetail] = useState<AuditEngagementDetail>();
  const request = useRef<AbortController | null>(null);
  const pinned = detail.githubWindowSample ?? saved;
  const existingChecks = selections.filter((selection): selection is SampleCheck & { title: string } => selection.kind === "check");
  const existingCount = selections.length + (detail.manualEvidenceSelections?.length ?? 0)
    + (detail.prowlerEvidence?.length ?? 0) + Number(Boolean(detail.applicabilityStatement));
  const canAttach = access.role === "operator" && !engagement.revokedAt && engagement.state !== "completed" && existingCount < SELECTION_LIST_MAX;
  const needsRefresh = staleDetail === detail;

  useLayoutEffect(() => () => request.current?.abort(), []);
  useLayoutEffect(() => {
    if (saved) document.getElementById("pinned-github-window-heading")?.focus();
  }, [saved]);

  const rejectScope = useCallback((failure?: ApiError) => {
    request.current?.abort();
    request.current = null;
    setBusy(false);
    setOpen(false);
    setSaved(undefined);
    onAuthFailure(failure);
  }, [onAuthFailure]);

  async function attach(sample: WindowSample) {
    if (request.current || !open || !canAttach || pinned || needsRefresh) return;
    const controller = new AbortController();
    request.current = controller;
    const signal = controller.signal;
    setBusy(true);
    setError("");
    try {
      const result = await attachWindowSample(
        access, engagement.id, sample, selections, windowStart, engagement.periodUntil, withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      setSaved(result);
      toast.done("Collection window sample attached.");
      setOpen(false);
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        rejectScope(isAuthError(failure) ? failure : undefined);
      } else if (failure instanceof ApiError && (failure.status === 404
        || ["github_window_sample_already_pinned", "engagement_revoked", "audit_selection_limit"].includes(failure.code ?? ""))) {
        setOpen(false);
        setStaleDetail(detail);
        onRefresh();
      } else if (failure instanceof ApiError && failure.status === 409) {
        setError("This collection window or its exact sample is unavailable. Choose the window and sample again.");
      } else {
        setError("Could not attach the window sample. Try again.");
      }
    } finally {
      if (request.current === controller) request.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  if (pinned) {
    const sampledChecks = pinned.samples.flatMap((sample) => {
      const selection = existingChecks.find((candidate) => selectionMatches({ kind: "check", ...sample }, candidate));
      return selection ? [selection] : [];
    });

    return (
      <Region
        title="Pinned GitHub collection window"
        mark={{ kind: "connector", id: "github" }}
        headingId="pinned-github-window-heading"
        level={headingLevel}
        isFocusTarget
      >
        <ContentStack>
          <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
          {sampledChecks.length > 0 && (
            <Rows aria-label="Sampled checks">
              {sampledChecks.map((selection) => (
                <ListItem
                  key={selection.checkId}
                  label={<Text>{selection.title}</Text>}
                  endContent={
                    <Button
                      label={`Inspect sample ${selection.title}`}
                      variant="ghost"
                      onClick={() => onSelectSample(selection)}
                    >
                      Inspect
                    </Button>
                  }
                />
              ))}
            </Rows>
          )}
        </ContentStack>
      </Region>
    );
  }
  if (!canAttach || githubConnected === false) return null;

  const toggleButton = (
    <Button
      type="button"
      label={open ? "Cancel window attachment" : "Attach collection window"}
      variant="secondary"
      isDisabled={busy || needsRefresh}
      aria-expanded={open}
      aria-controls={open ? "attach-collection-window-picker" : undefined}
      onClick={() => { setError(""); setOpen((current) => !current); }}
    />
  );

  return (
    <Region
      title="GitHub collection window"
      mark={{ kind: "connector", id: "github" }}
      headingId="attach-window-heading"
      level={headingLevel}
      actions={toggleButton}
    >
      <ContentStack>
        {needsRefresh && (
          <Banner
            status="warning"
            role="alert"
            title="The engagement changed"
            description="Reload the engagement before attaching a collection window."
            endContent={<Button label="Reload engagement" variant="secondary" onClick={onRefresh} />}
          />
        )}
        {error && <Banner status="error" role="alert" title={error} />}
        {open && (
          <ContentStack id="attach-collection-window-picker">
            <GitHubWindowPicker
              access={access}
              periodFrom={windowStart}
              periodUntil={engagement.periodUntil}
              existingChecks={existingChecks}
              disabled={busy}
              pinLabel="Attach window sample"
              canPin={(samples) => canAttach && samples.every((sample) =>
                existingChecks.some((candidate) => selectionMatches({ kind: "check", ...sample }, candidate)))}
              onPin={(sample) => void attach(sample)}
              onAuthFailure={rejectScope}
            />
          </ContentStack>
        )}
      </ContentStack>
    </Region>
  );
}
