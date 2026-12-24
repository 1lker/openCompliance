import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, ListRow, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import GitHubWindowFacts from "./GitHubWindowFacts";
import GitHubWindowPicker from "./GitHubWindowPicker";
import { attachWindowSample, type SampleCheck, type WindowSample } from "./githubWindowTransport";
import { selectionMatches } from "./helpers";
import type { AuditEngagementDetail } from "./types";
import { testTitle } from "../i18n/testTitles";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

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
  const { t: auditT } = useTranslation("audit-engagements");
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
  const canAttach = access.role === "operator" && !engagement.revokedAt && engagement.state !== "completed" && existingCount < ENGAGEMENT_RECORDS_MAX;
  const needsRefresh = staleDetail === detail;

  useLayoutEffect(() => () => request.current?.abort(), []);
  useLayoutEffect(() => {
    if (saved) document.getElementById("pinned-github-window-heading")?.focus();
  }, [saved]);

  const rejectScope = useCallback((failure?: ApiError) => {
    onAuthFailure(failure);
    closeAfterRefusal(failure, () => {
      request.current?.abort();
      request.current = null;
      setBusy(false);
      setOpen(false);
      setSaved(undefined);
    });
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
      toast.done(auditT("collectionWindowSampleAttached"));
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
        setError(auditT("thisCollectionWindowOrItsExactSampleIsUnavailable"));
      } else {
        setError(auditT("couldNotAttachTheWindowSampleTryAgain"));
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
        title={auditT("pinnedGitHubCollectionWindow")}
        mark={{ kind: "connector", id: "github" }}
        headingId="pinned-github-window-heading"
        level={headingLevel}
        isFocusTarget
      >
        <ContentStack>
          <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
          {sampledChecks.length > 0 && (
            <Rows aria-label={auditT("sampledChecks")}>
              {sampledChecks.map((selection) => (
                <ListRow
                  key={selection.checkId}
                  title={<Text>{testTitle(selection.title)}</Text>}
                  onActivate={() => onSelectSample(selection)}
                  activateLabel={auditT("inspectSampleTitle", { title: testTitle(selection.title) })}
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
      label={open ? auditT("cancelWindowAttachment") : auditT("attachCollectionWindow")}
      variant="secondary"
      isDisabled={busy || needsRefresh}
      aria-expanded={open}
      aria-controls={open ? "attach-collection-window-picker" : undefined}
      onClick={() => { setError(""); setOpen((current) => !current); }}
    />
  );

  return (
    <Region
      title={auditT("githubCollectionWindow")}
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
            title={auditT("theEngagementChanged")}
            description={auditT("reloadTheEngagementBeforeAttachingACollectionWindow")}
            endContent={<Button label={auditT("reloadEngagement")} variant="secondary" onClick={onRefresh} />}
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
              pinLabel={auditT("attachWindowSample")}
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
