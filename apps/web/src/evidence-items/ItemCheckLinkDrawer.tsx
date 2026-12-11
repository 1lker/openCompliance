import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  listEvidenceChoices,
  previewEvidence,
  type CheckCursor,
  type CheckSummary,
  type EvidencePreview,
} from "../controls/evidenceTransport";
import { checkSubjectText, SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { withRequestTimeout } from "../shared/timeouts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, Rows } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import type { EvidenceItem, ItemCheckChoice } from "./transport";

type Choices = { checks: CheckSummary[]; nextCursor: CheckCursor | null };

const LINKABLE_CHECK_RESULTS: readonly CheckSummary["status"][] = [
  "passed",
  "failed",
  "insufficient_evidence",
];

/** Lets an operator choose a retained check revision and link it to one evidence item. */
export function ItemCheckLinkDrawer({
  isOpen,
  access,
  item,
  busy,
  error,
  onLink,
  onClearError,
  onClose,
  onAccessError,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  item: EvidenceItem;
  busy: boolean;
  error: string;
  onLink: (choice: ItemCheckChoice) => void;
  onClearError?: () => void;
  onClose: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  const [stage, setStage] = useState<"choose" | "confirm">("choose");
  const [choices, setChoices] = useState<Choices>();
  const [preview, setPreview] = useState<EvidencePreview>();
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const interaction = useRef<AbortController | null>(null);

  const loadChoices = useCallback(async (cursor: CheckCursor | null = null) => {
    interaction.current?.abort();
    const controller = new AbortController();
    interaction.current = controller;
    const { signal } = controller;
    setLoading(true);
    setLoadError("");
    if (!cursor) setChoices(undefined);
    try {
      const next = await listEvidenceChoices(
        access,
        cursor,
        withRequestTimeout(signal),
        LINKABLE_CHECK_RESULTS,
      );
      if (signal.aborted) return;
      setChoices((previous) => (cursor && previous ? {
        checks: [...previous.checks, ...next.checks.filter((check) => !previous.checks.some((old) => old.id === check.id))],
        nextCursor: next.nextCursor,
      } : next));
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setLoadError("Could not load checks.");
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [access, onAccessError]);

  useEffect(() => {
    if (!isOpen) return;
    setStage("choose");
    setPreview(undefined);
    void loadChoices();
    return () => interaction.current?.abort();
  }, [isOpen, loadChoices]);

  async function inspect(checkId: string) {
    interaction.current?.abort();
    const controller = new AbortController();
    interaction.current = controller;
    const { signal } = controller;
    setLoading(true);
    setLoadError("");
    onClearError?.();
    try {
      const selected = await previewEvidence(access, checkId, withRequestTimeout(signal));
      if (signal.aborted) return;
      if (selected.status === "not_applicable") {
        setLoadError("A not applicable check cannot cover an evidence item.");
        return;
      }
      setPreview(selected);
      setStage("confirm");
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) {
        setLoadError("Could not load that check. Select it again to retry.");
      }
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }

  const linkableChecks = choices
    ? choices.checks.filter((check) => check.status !== "not_applicable")
    : [];
  const shownError = error || loadError || undefined;
  const isWorking = busy || loading;

  return (
    <FormDrawer
      title="Link check"
      subtitle={`The control pins this check revision as evidence for ${item.name}.`}
      size="wide"
      onClose={onClose}
      onSubmit={stage === "confirm" && preview ? () => onLink({ checkId: preview.id, evidenceRevisionDigest: preview.digest }) : undefined}
      submitLabel={stage === "confirm" ? "Link check" : undefined}
      isSubmitting={stage === "confirm" && busy}
      isDirty={false}
      error={shownError}
    >
      {stage === "choose" && (
        <ContentStack>
          {loading && !choices && (
            <RegionSkeleton label="Loading check evidence" rows={3} />
          )}
          {linkableChecks.length ? (
            <Rows aria-label="Available checks">
              {linkableChecks.map((check) => (
                <ListItem
                  key={check.id}
                  label={check.title}
                  onClick={() => void inspect(check.id)}
                  isDisabled={isWorking}
                  description={(
                    <Text type="supporting">
                      {checkSubjectText(check)} · <DateText value={check.checkedAt} withTime />
                    </Text>
                  )}
                  endContent={<CheckResultBadge result={check.status} />}
                />
              ))}
            </Rows>
          ) : choices && !choices.nextCursor && <Text as="p" color="secondary">No checks available to link.</Text>}
          {choices?.nextCursor && (
            <Actions>
              <Button
                label="Load older checks"
                variant="secondary"
                isDisabled={isWorking}
                onClick={() => void loadChoices(choices.nextCursor)}
              />
            </Actions>
          )}
          {!choices && loadError && (
            <Actions>
              <Button
                label="Retry"
                variant="secondary"
                onClick={() => void loadChoices()}
              />
            </Actions>
          )}
        </ContentStack>
      )}
      {stage === "confirm" && preview && (
        <ContentStack>
          <Facts placement="stack">
            <MetadataListItem label="Check">{preview.title}</MetadataListItem>
            {preview.selfReported ? (
              <SelfReportedSubject subject={preview.repository} source={preview.selfReported} />
            ) : (
              <MetadataListItem label="Repository">
                <Code size="inherit">
                  <bdi><BreakAtSeparators value={preview.repository} /></bdi>
                </Code>
              </MetadataListItem>
            )}
            <MetadataListItem label="Check result">
              <CheckResultBadge result={preview.status} />
            </MetadataListItem>
            <MetadataListItem label="Checked">
              <DateText value={preview.checkedAt} withTime />
            </MetadataListItem>
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={preview.digest} label="revision fingerprint" />
            </MetadataListItem>
          </Facts>
          <Actions>
            <Button
              label="Choose another check"
              variant="secondary"
              isDisabled={isWorking}
              onClick={() => {
                setStage("choose");
                setPreview(undefined);
                setLoadError("");
                onClearError?.();
              }}
            />
          </Actions>
        </ContentStack>
      )}
    </FormDrawer>
  );
}
