import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { engagementHref } from "../audit-engagements/helpers";
import { listAuditEngagements } from "../audit-engagements/transport";
import type { AuditEngagement } from "../audit-engagements/types";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { isOpenEnded } from "../ui/format";
import { InlineFacts, ListRow, PageFailure, Region, Rows } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { EmptyState } from "../ui/states/EmptyState";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  dsrErrorMessage,
  removeDataSubjectRequestFromEngagement,
  selectDataSubjectRequestForEngagement,
} from "./api";
import type { DataSubjectRequestDetail } from "./types";

/** Every page of the workspace's audit engagements, so no engagement the request is in goes unnamed. */
async function listEveryEngagement(signal: AbortSignal): Promise<AuditEngagement[]> {
  const engagements: AuditEngagement[] = [];
  let after: string | undefined;
  do {
    const page = await listAuditEngagements(after, withRequestTimeout(signal));
    engagements.push(...page.engagements);
    after = page.nextAfter ?? undefined;
  } while (after !== undefined);
  return engagements;
}

function isOpenEngagement(engagement: AuditEngagement): boolean {
  return !engagement.revokedAt && engagement.state !== "completed" && engagement.state !== "access_ended";
}

function isAuthFailure(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
}

export type DsrDetailEngagementsSectionProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  canManage: boolean;
  onSaved: (updated: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * The audit engagements whose audit team can read this request. The team sees the pseudonymised record only:
 * the reference, status and deadline record, never the requester's identifying details. A privacy member adds
 * the request to an open engagement or takes it out again.
 */
export function DsrDetailEngagementsSection({
  access,
  request,
  canManage,
  onSaved,
  onAccessChange,
}: DsrDetailEngagementsSectionProps) {
  const selectedIds = request.selectedEngagementIds;
  const [adding, setAdding] = useState(false);
  const [choice, setChoice] = useState<string | null>(null);
  const [removing, setRemoving] = useState<{ id: string; title: string }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // The engagements list is for members who manage the program; asking for it without that is refused, and a
  // refused read would send the member off a page they may read.
  const canList = !lacksViewCapability(access, "engagements");

  const engagementsQuery = useQuery({
    queryKey: ["data-subject-requests", ...sessionScopeKey(access), "engagements-for-selection"] as const,
    queryFn: ({ signal }) => listEveryEngagement(signal),
    enabled: canList && (canManage || selectedIds.length > 0),
  });

  // A reader who cannot change the selection has nothing to do in an empty section.
  if (selectedIds.length === 0 && !(canManage && canList)) return null;

  // Without the engagements list the member can be told how many engagements hold the request, not which.
  if (!canList) {
    return (
      <Region title="Audit engagements">
        <Text>
          {selectedIds.length === 1
            ? "Shared with 1 audit engagement"
            : `Shared with ${selectedIds.length} audit engagements`}
        </Text>
      </Region>
    );
  }

  const engagements = engagementsQuery.data ?? [];
  const byId = new Map(engagements.map((engagement) => [engagement.id, engagement]));
  const available = engagements.filter((engagement) => isOpenEngagement(engagement) && !selectedIds.includes(engagement.id));

  async function run(change: (signal: AbortSignal) => ReturnType<typeof selectDataSubjectRequestForEngagement>, message: string, fallback: string) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const response = await change(new AbortController().signal);
      setAdding(false);
      setRemoving(undefined);
      setChoice(null);
      onSaved(response.request, message);
    } catch (failure) {
      if (isAuthFailure(failure)) onAccessChange(failure);
      else setError(dsrErrorMessage(failure, fallback));
    } finally {
      setBusy(false);
    }
  }

  const actions = canManage && available.length > 0 ? (
    <Button label="Add to engagement" variant="secondary" onClick={() => { setError(""); setChoice(null); setAdding(true); }} />
  ) : undefined;

  return (
    <Region title="Audit engagements" actions={actions}>
      {engagementsQuery.isLoading ? (
        <RegionSkeleton label="Loading audit engagements" rows={Math.max(1, selectedIds.length)} />
      ) : engagementsQuery.isError ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Audit engagements could not be loaded"
          onRetry={() => void engagementsQuery.refetch()}
        />
      ) : selectedIds.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint="An engagement's audit team reads the pseudonymized record only, never the requester's details."
        >
          Not shared with an audit engagement
        </EmptyState>
      ) : (
        <Rows aria-label="Audit engagements this request is shared with">
          {selectedIds.map((id) => {
            const engagement = byId.get(id);
            // An engagement the list does not name (revoked since, or out of this member's reach) is not linked.
            const title = engagement?.title ?? "Audit engagement";
            return (
              <ListRow
                key={id}
                title={title}
                href={engagement ? engagementHref({ engagementId: id }) : undefined}
                meta={engagement ? (
                  <InlineFacts
                    items={[
                      engagement.auditorFirm || false,
                      engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
                        ? <>Audit team access until <DateText value={engagement.accessEndsOn} /></>
                        : "Audit team access has no end date",
                    ]}
                  />
                ) : undefined}
                menu={canManage ? (
                  <MoreMenu
                    label={`Actions for ${title}`}
                    alignment="end"
                    items={[{
                      label: "Remove from engagement",
                      variant: "destructive",
                      onClick: () => { setError(""); setRemoving({ id, title }); },
                    }]}
                  />
                ) : undefined}
              />
            );
          })}
        </Rows>
      )}

      <FormDialog
        isOpen={adding}
        title="Add to audit engagement"
        subtitle="The audit team reads the pseudonymized record only."
        submitLabel="Add to engagement"
        isSubmitting={busy}
        disabledReason={choice ? undefined : "Choose an audit engagement."}
        error={error || undefined}
        onClose={() => setAdding(false)}
        onSubmit={() => {
          if (!choice) return;
          const engagementId = choice;
          void run(
            (signal) => selectDataSubjectRequestForEngagement(access, request.id, engagementId, signal),
            "Request added to the audit engagement",
            "The request could not be added to the engagement. Try again.",
          );
        }}
      >
        <Selector
          label="Audit engagement"
          placeholder="Choose an engagement"
          value={choice ?? undefined}
          options={available.map((engagement) => ({ value: engagement.id, label: engagement.title }))}
          onChange={(value) => { setChoice(value); setError(""); }}
          isDisabled={busy}
        />
      </FormDialog>

      <ConfirmDialog
        isOpen={removing !== undefined}
        title="Remove this request from the engagement?"
        description={`The audit team of ${removing?.title ?? "the engagement"} can no longer read this request. What they already read stays in the request's history.`}
        actionLabel="Remove from engagement"
        actionVariant="destructive"
        isBusy={busy}
        error={removing ? error || undefined : undefined}
        onClose={() => setRemoving(undefined)}
        onConfirm={() => {
          if (!removing) return;
          const engagementId = removing.id;
          void run(
            (signal) => removeDataSubjectRequestFromEngagement(access, request.id, engagementId, signal),
            "Request removed from the audit engagement",
            "The request could not be removed from the engagement. Try again.",
          );
        }}
      />
    </Region>
  );
}
