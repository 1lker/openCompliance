import { inlineCount } from "../i18n/auditEngagements";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { Fragment, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../shared/formFocus";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, InlineFacts, InlineRow, Rows, TightStack, TruncatedMachineValue } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { personName, personStatus } from "../ui/Person";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import { AuditLifecycleText } from "./AuditStatus";
import { meets } from "../workspace-session/capabilities";
import { reasonDescription } from "./EngagementCommandDialogs";
import {
  documentVersionSelectionKey,
  pinnedDocumentVersionLabel,
  withdrawnByPerson,
  type TargetDispositionSummary,
} from "./helpers";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import { auditDocumentDownloadHref, withdrawAuditDocumentVersion } from "./transport";
import type { DispositionSelection, SelectedDocumentVersion } from "./types";
import { PinnedPages } from "./PinnedPages";

const MAX_REASON_CHARS = TEXT_MAX;

function SelectedVersionFacts({ item, disposition }: {
  item: SelectedDocumentVersion;
  disposition?: TargetDispositionSummary;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const redaction = item.redacted ? item.redaction : null;
  const withdrawnActor = withdrawnByPerson(item);
  const titleStartsWithWithdrawn = /^withdrawn\b/i.test(item.documentTitle);
  const fileName = item.fileName && item.fileName !== "[deleted]" ? item.fileName : null;
  const bodyLine = item.redactionMissing && !item.withdrawnAt
    ? auditT("aRedactedCopyHasNotYetBeenPreparedFor2")
    : item.withdrawnAt && item.withdrawnReason
      ? auditT("reasonWithdrawnReason", { withdrawnReason: item.withdrawnReason })
      : null;

  return (
    <TightStack>
      <InlineFacts
        items={[
          item.evidenceRequestId ? auditT("evidenceUpload") : false,
          auditT("versionVersion", { version: inlineCount(item.version) }),
          fileName ? <bdi key="file">{fileName}</bdi> : false,
          <Fragment key="evidence-on">{auditT("evidenceDate")} <DateText value={item.evidenceOn} /></Fragment>,
          <Fragment key="uploaded">{auditT("uploaded")} <DateText value={item.uploadedAt} withTime />
            <ThroughApiToken name={item.uploadedThrough} />
          </Fragment>,
          redaction ? (
            <Fragment key="redacted">{auditT("redactedCopy")} <TruncatedMachineValue value={redaction.redactedDigest} as="span" />
            </Fragment>
          ) : false,
          redaction ? auditT("redactedFieldsValue", { value: redaction.redactedFields.join(", ") }) : false,
          !redaction && item.digest !== null ? <TruncatedMachineValue key="digest" value={item.digest} as="span" /> : false,
          item.tombstonedAt && !redaction ? (
            <Fragment key="tombstoned">{auditT("tombstoned")} <DateText value={item.tombstonedAt} withTime /></Fragment>
          ) : false,
          item.withdrawnAt && !titleStartsWithWithdrawn ? (
            <AuditLifecycleText key="withdrawn" kind="retention" state="withdrawn" size="supporting" />
          ) : false,
          item.withdrawnAt && withdrawnActor ? (
            <bdi key="withdrawn-by">{personName(withdrawnActor)}</bdi>
          ) : false,
          item.withdrawnAt && withdrawnActor ? personStatus(withdrawnActor) : false,
          item.withdrawnAt ? (
            <DateText key="withdrawn-at" value={item.withdrawnAt} withTime />
          ) : false,
        ]}
      />
      {disposition && (
        <DispositionText
          disposition={disposition.disposition}
          reviewer={disposition.reviewerName}
        />
      )}
      {bodyLine && <Text color="secondary">{bodyLine}</Text>}
    </TightStack>
  );
}

/** Document versions frozen into the engagement, readable by its reviewer until access is withdrawn. */
export default function PinnedDocumentVersions({
  access,
  engagementId,
  revoked,
  items,
  dispositions,
  headingLevel = 3,
  onOpenFeedback,
  onChanged,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  revoked: boolean;
  items: SelectedDocumentVersion[];
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  headingLevel?: 2 | 3;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const [confirming, setConfirming] = useState<SelectedDocumentVersion>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [dialogError, setDialogError] = useState("");
  const withdrawing = useRef<AbortController | null>(null);
  const withdrawTriggerRef = useRef<HTMLElement | null>(null);
  const menuRefs = useRef(new Map<string, HTMLButtonElement | null>());
  const canWithdraw = access.role === "operator" && meets(access, "program_management:workspace") && !revoked;

  useEffect(() => () => withdrawing.current?.abort(), []);

  function openWithdraw(item: SelectedDocumentVersion) {
    const key = `${item.documentId}:${item.version}`;
    withdrawTriggerRef.current = menuRefs.current.get(key) ?? captureExpandedMenuTrigger();
    setConfirming(item);
    setReason("");
    setSubmitted(false);
    setDialogError("");
  }

  function closeWithdraw() {
    if (busy) return;
    setConfirming(undefined);
    const trigger = withdrawTriggerRef.current;
    withdrawTriggerRef.current = null;
    restoreTriggerFocus(trigger);
  }

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? auditT("enterAReasonForWithdrawingAccess")
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? auditT("useUpToLimitCharacters", { limit: formatCount(MAX_REASON_CHARS) })
      : undefined;

  async function withdraw(item: SelectedDocumentVersion) {
    setSubmitted(true);
    if (reasonError || busy) return;
    withdrawing.current?.abort();
    const controller = new AbortController();
    withdrawing.current = controller;
    setBusy(true);
    setDialogError("");
    try {
      await withdrawAuditDocumentVersion(
        engagementId,
        item,
        { workspaceId: access.workspaceId, memberId: access.memberId, reason: trimmedReason },
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      setConfirming(undefined);
      toast.done(auditT("accessWithdrawn"));
      onChanged();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setDialogError(auditT("accessCouldNotBeWithdrawnTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Region title={auditT("documents")} headingId="engagement-documents-heading" level={headingLevel}>
      <ContentStack>
        <PinnedPages items={items} label={auditT("selectedDocumentVersions")}>
          {(shown) => (
            <Rows aria-label={auditT("selectedDocumentVersions")}>
              {shown.map((item) => {
                const canDownload = !item.withdrawnAt && !item.redactionMissing && !(item.tombstonedAt && !item.redacted);
                const disposition = dispositions?.get(documentVersionSelectionKey(item));
                const target: DispositionSelection = {
                  kind: "document_version",
                  documentId: item.documentId,
                  version: item.version,
                };
                const label = pinnedDocumentVersionLabel(item);
                const menuItems = [
                  ...(canDownload && onOpenFeedback ? [
                    { label: auditT("recordDisposition"), onClick: () => onOpenFeedback(target, label, "disposition") },
                    { label: auditT("openFollowUp"), onClick: () => onOpenFeedback(target, label, "follow_up") },
                  ] : []),
                  ...(canWithdraw && !item.withdrawnAt ? [
                    { label: auditT("withdrawAccess2"), variant: "destructive" as const, onClick: () => openWithdraw(item) },
                  ] : []),
                ];
                return (
                  <ListItem
                    key={`${item.documentId}:${item.version}`}
                    align="start"
                    label={item.documentTitle}
                    description={<SelectedVersionFacts item={item} disposition={disposition} />}
                    endContent={(canDownload || menuItems.length > 0) ? (
                      <InlineRow>
                        {canDownload && (
                          <Link
                            href={auditDocumentDownloadHref(engagementId, item)}
                            download
                            aria-label={auditT("downloadVersionVersion", { version: inlineCount(item.version) })}
                          >{auditT("download")}</Link>
                        )}
                        {menuItems.length > 0 && (
                          <MoreMenu
                            ref={(el) => {
                              const key = `${item.documentId}:${item.version}`;
                              if (el) menuRefs.current.set(key, el);
                              else menuRefs.current.delete(key);
                            }}
                            label={canWithdraw ? auditT("moreDocumentActions") : auditT("reviewActionsForDocumentTitle", { documentTitle: item.documentTitle })}
                            alignment="end"
                            items={menuItems}
                          />
                        )}
                      </InlineRow>
                    ) : undefined}
                  />
                );
              })}
            </Rows>
          )}
        </PinnedPages>
        <FormDialog
          isOpen={confirming !== undefined}
          onClose={closeWithdraw}
          title={confirming ? auditT("withdrawDocumentTitle", { documentTitle: confirming.documentTitle }) : auditT("withdrawAccess")}
          submitLabel={auditT("withdrawAccess2")}
          submitVariant="destructive"
          autoFocusCancel
          isSubmitting={busy}
          disabledReason={reasonError || undefined}
          error={dialogError || undefined}
          onSubmit={() => { if (confirming) void withdraw(confirming); }}
        >
          {confirming && (
            <Text as="p">{auditT("withdrawDocumentNotice", { title: confirming.documentTitle, version: inlineCount(confirming.version) })}
            </Text>
          )}
          <TextArea
            label={auditT("reason2")}
            placeholder={auditT("explainWhyAccessToThisDocumentVersionIsBeing")}
            labelTooltip={reasonDescription()}
            value={reason}
            onChange={setReason}
            maxLength={TEXT_MAX}
            isDisabled={busy}
            status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
          />
        </FormDialog>
      </ContentStack>
    </Region>
  );
}
