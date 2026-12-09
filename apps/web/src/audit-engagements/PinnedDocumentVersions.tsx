import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../evidence-retention/formFocus";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, InlineFacts, InlineRow, MachineText, Rows, TightStack } from "../ui/layout";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { personName, personStatus } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import { meets } from "../workspace-session/capabilities";
import { withdrawnByPerson } from "./helpers";
import { auditDocumentDownloadHref, withdrawAuditDocumentVersion } from "./transport";
import type { SelectedDocumentVersion } from "./types";

const MAX_REASON_CHARS = TEXT_MAX;

function TruncatedMachineValue({ value }: { value: string }) {
  const display = truncateMiddle(value);
  return (
    <MachineText
      as="span"
      type="supporting"
      color="secondary"
      title={display !== value ? value : undefined}
    >
      {display}
    </MachineText>
  );
}

function SelectedVersionFacts({ item }: { item: SelectedDocumentVersion }) {
  const redaction = item.redacted ? item.redaction : null;
  const withdrawnActor = withdrawnByPerson(item);
  const titleStartsWithWithdrawn = /^withdrawn\b/i.test(item.documentTitle);
  const fileName = item.fileName && item.fileName !== "[deleted]" ? item.fileName : null;
  const bodyLine = item.redactionMissing && !item.withdrawnAt
    ? "A redacted copy has not yet been prepared for this document version."
    : item.withdrawnAt && item.withdrawnReason
      ? `Reason: ${item.withdrawnReason}`
      : null;

  return (
    <TightStack>
      <InlineFacts
        items={[
          `Version ${item.version}`,
          fileName ? <bdi key="file">{fileName}</bdi> : false,
          <Fragment key="evidence-on">Evidence date <DateText value={item.evidenceOn} /></Fragment>,
          <Fragment key="uploaded">
            Uploaded <DateText value={item.uploadedAt} withTime />
            <ThroughApiToken name={item.uploadedThrough} />
          </Fragment>,
          redaction ? "Redacted derivative" : false,
          redaction ? `Redacted fields: ${redaction.redactedFields.join(", ")}` : false,
          redaction ? <TruncatedMachineValue key="redacted" value={redaction.redactedDigest} /> : false,
          redaction ? <TruncatedMachineValue key="original" value={redaction.originalDigest} /> : false,
          !redaction && item.digest !== null ? <TruncatedMachineValue key="digest" value={item.digest} /> : false,
          item.tombstonedAt && !redaction ? (
            <Fragment key="tombstoned">Tombstoned <DateText value={item.tombstonedAt} withTime /></Fragment>
          ) : false,
          item.withdrawnAt && !titleStartsWithWithdrawn ? (
            <LifecycleText key="withdrawn" kind="retention" state="withdrawn" size="supporting" />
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
      {bodyLine && <Text color="secondary">{bodyLine}</Text>}
    </TightStack>
  );
}

/** Document versions frozen into the engagement, readable by its reviewer until access is withdrawn. */
export default function PinnedDocumentVersions({ access, engagementId, revoked, items, headingLevel = 3, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  revoked: boolean;
  items: SelectedDocumentVersion[];
  headingLevel?: 2 | 3;
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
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
    ? "Enter a reason for withdrawing access."
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en")} characters.`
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
      toast.done("Access withdrawn");
      onChanged();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setDialogError("Access could not be withdrawn. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Region title="Documents" headingId="engagement-documents-heading" level={headingLevel}>
      <ContentStack>
        <Rows aria-label="Selected document versions">
          {items.map((item) => {
            const canDownload = !item.withdrawnAt && !item.redactionMissing && !(item.tombstonedAt && !item.redacted);
            const showMenu = canWithdraw && !item.withdrawnAt;
            return (
              <ListItem
                key={`${item.documentId}:${item.version}`}
                align="start"
                label={item.documentTitle}
                description={<SelectedVersionFacts item={item} />}
                endContent={(canDownload || showMenu) ? (
                  <InlineRow>
                    {canDownload && (
                      <Link
                        href={auditDocumentDownloadHref(engagementId, item)}
                        download
                        aria-label={`Download version ${item.version}`}
                      >
                        Download
                      </Link>
                    )}
                    {showMenu && (
                      <MoreMenu
                        ref={(el) => {
                          const key = `${item.documentId}:${item.version}`;
                          if (el) menuRefs.current.set(key, el);
                          else menuRefs.current.delete(key);
                        }}
                        label="More document actions"
                        alignment="end"
                        items={[
                          { label: "Withdraw access", variant: "destructive", onClick: () => openWithdraw(item) },
                        ]}
                      />
                    )}
                  </InlineRow>
                ) : undefined}
              />
            );
          })}
        </Rows>
        <ReasonDialog
          isOpen={confirming !== undefined}
          onClose={closeWithdraw}
          title={confirming ? `Withdraw "${confirming.documentTitle}"?` : "Withdraw access?"}
          consequence={confirming
            ? `The reviewer can no longer download ${confirming.documentTitle}, version ${confirming.version}. Earlier exported handoff history remains immutable and this engagement records the withdrawal.`
            : undefined}
          reasonLabel="Reason"
          reasonPlaceholder="Explain why access to this document version is being withdrawn"
          reasonValue={reason}
          onReasonChange={setReason}
          reasonError={submitted ? reasonError : undefined}
          actionLabel="Withdraw access"
          actionVariant="destructive"
          isSubmitting={busy}
          error={dialogError || undefined}
          onSubmit={() => { if (confirming) void withdraw(confirming); }}
        />
      </ContentStack>
    </Region>
  );
}
