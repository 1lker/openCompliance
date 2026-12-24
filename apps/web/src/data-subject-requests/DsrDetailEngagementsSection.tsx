import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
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
  dsrErrorKey,
  removeDataSubjectRequestFromEngagement,
  selectDataSubjectRequestForEngagement,
} from "./api";
import type { DataSubjectRequestDetail } from "./types";
import { useMissingInput } from "../ui/forms/useMissingInput";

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
  const { t } = useTranslation("privacy");
  const selectedIds = request.selectedEngagementIds;
  const [adding, setAdding] = useState(false);
  const [choice, setChoice] = useState<string | null>(null);
  const [removing, setRemoving] = useState<{ id: string; title: string | undefined }>();
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  // The engagements list is for members who manage the program; asking for it without that is refused, and a
  // refused read would send the member off a page they may read.
  const canList = !lacksViewCapability(access, "engagements");

  const engagementsQuery = useQuery({
    queryKey: ["data-subject-requests", ...sessionScopeKey(access), "engagements-for-selection"] as const,
    queryFn: ({ signal }) => listEveryEngagement(signal),
    enabled: canList && (canManage || selectedIds.length > 0),
  });

  const { showMissing, missingStatus } = useMissingInput(choice ? null : ["engagement", t("dsr.engagementRequired")], adding);

  // A reader who cannot change the selection has nothing to do in an empty section.
  if (selectedIds.length === 0 && !(canManage && canList)) return null;

  // Without the engagements list the member can be told how many engagements hold the request, not which.
  if (!canList) {
    return (
      <Region title={t("dsr.engagements")}>
        <Text>
          {t("dsr.sharedWith", { count: selectedIds.length, value: formatInlineCount(selectedIds.length) })}
        </Text>
      </Region>
    );
  }

  const engagements = engagementsQuery.data ?? [];
  const byId = new Map(engagements.map((engagement) => [engagement.id, engagement]));
  const available = engagements.filter((engagement) => isOpenEngagement(engagement) && !selectedIds.includes(engagement.id));

  async function run(
    change: (signal: AbortSignal) => ReturnType<typeof selectDataSubjectRequestForEngagement>,
    messageKey: string,
    fallbackKey: string,
  ) {
    if (busy) return;
    setBusy(true);
    setErrorKey("");
    try {
      const response = await change(new AbortController().signal);
      setAdding(false);
      setRemoving(undefined);
      setChoice(null);
      onSaved(response.request, translate(messageKey));
    } catch (failure) {
      if (isAuthFailure(failure)) onAccessChange(failure);
      else setErrorKey(dsrErrorKey(failure, fallbackKey));
    } finally {
      setBusy(false);
    }
  }

  const actions = canManage && available.length > 0 ? (
    <Button label={t("dsr.addToEngagement")} variant="secondary" onClick={() => { setErrorKey(""); setChoice(null); setAdding(true); }} />
  ) : undefined;

  return (
    <Region title={t("dsr.engagements")} actions={actions}>
      {engagementsQuery.isLoading ? (
        <RegionSkeleton label={t("dsr.loadingEngagements")} rows={Math.max(1, selectedIds.length)} />
      ) : engagementsQuery.isError ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("dsr.engagementsLoadFailed")}
          action={<RetryButton onClick={() => void engagementsQuery.refetch()} />}
        />
      ) : selectedIds.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("dsr.engagementHint")}
        >
          {t("dsr.notShared")}
        </EmptyState>
      ) : (
        <Rows aria-label={t("dsr.sharedEngagements")}>
          {selectedIds.map((id) => {
            const engagement = byId.get(id);
            // An engagement the list does not name (revoked since, or out of this member's reach) is not linked.
            const title = engagement?.title ?? t("dsr.engagement");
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
                        ? <Trans ns="privacy" i18nKey="dsr.accessEnd" components={{ date: <DateText value={engagement.accessEndsOn} /> }} />
                        : t("dsr.unlimitedAccess"),
                    ]}
                  />
                ) : undefined}
                menu={canManage ? (
                  <MoreMenu
                    label={t("dsr.engagementActions", { title })}
                    alignment="end"
                    items={[{
                      label: t("dsr.removeFromEngagement"),
                      variant: "destructive",
                      onClick: () => { setErrorKey(""); setRemoving({ id, title: engagement?.title }); },
                    }]}
                  />
                ) : undefined}
              />
            );
          })}
        </Rows>
      )}

      <FormDialog
        cancelLabel={t("actions.cancel")}
        isOpen={adding}
        title={t("dsr.addToAudit")}
        subtitle={t("dsr.teamHint")}
        submitLabel={t("dsr.addToEngagement")}
        isSubmitting={busy}
        onMissing={showMissing}
        error={errorKey ? t(errorKey) : undefined}
        onClose={() => setAdding(false)}
        onSubmit={() => {
          if (!choice) return;
          const engagementId = choice;
          void run(
            (signal) => selectDataSubjectRequestForEngagement(access, request.id, engagementId, signal),
            "dsr.engagementAdded",
            "dsr.engagementAddFailed",
          );
        }}
      >
        <Selector
          label={t("dsr.engagement")} status={missingStatus("engagement")}
          placeholder={t("dsr.chooseEngagement")}
          value={choice ?? undefined}
          options={available.map((engagement) => ({ value: engagement.id, label: engagement.title }))}
          onChange={(value) => { setChoice(value); setErrorKey(""); }}
          isDisabled={busy}
        />
      </FormDialog>

      <ConfirmDialog
        cancelLabel={t("actions.cancel")}
        isOpen={removing !== undefined}
        title={t("dsr.confirmRemove")}
        description={t("dsr.removeHint", { engagement: removing ? removing.title ?? t("dsr.engagement") : t("dsr.theEngagement") })}
        actionLabel={t("dsr.removeFromEngagement")}
        actionVariant="destructive"
        isBusy={busy}
        error={removing && errorKey ? t(errorKey) : undefined}
        onClose={() => setRemoving(undefined)}
        onConfirm={() => {
          if (!removing) return;
          const engagementId = removing.id;
          void run(
            (signal) => removeDataSubjectRequestFromEngagement(access, request.id, engagementId, signal),
            "dsr.engagementRemoved",
            "dsr.engagementRemoveFailed",
          );
        }}
      />
    </Region>
  );
}
