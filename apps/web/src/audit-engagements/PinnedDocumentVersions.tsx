import { Banner } from "@astryxdesign/core/Banner";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, InlineFacts, InlineRow, MachineText, Rows, TightStack } from "../ui/layout";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets } from "../workspace-session/capabilities";
import { isAuthError } from "./helpers";
import { auditDocumentDownloadHref, withdrawAuditDocumentVersion } from "./transport";
import type { SelectedDocumentVersion } from "./types";

const MAX_REASON_CHARS = 2000;

function SelectedVersionFacts({ item }: { item: SelectedDocumentVersion }) {
  const redaction = item.redacted ? item.redaction : null;
  return (
    <TightStack>
      <InlineFacts
        items={[
          `Version ${item.version}`,
          item.fileName,
          <>Evidence date <DateText value={item.evidenceOn} /></>,
          <>Uploaded <DateText value={item.uploadedAt} withTime /><ThroughApiToken name={item.uploadedThrough} /></>,
        ]}
      />
      {redaction ? (
        <>
          <InlineRow>
            <LifecycleText kind="retention" state="redacted" />
            <Text type="supporting" color="secondary">
              Redacted fields: {redaction.redactedFields.join(", ")}
            </Text>
          </InlineRow>
          <InlineRow>
            <Text type="supporting" color="secondary">Redacted digest</Text>
            <MachineText type="supporting">{redaction.redactedDigest}</MachineText>
          </InlineRow>
          <InlineRow>
            <Text type="supporting" color="secondary">Original digest</Text>
            <MachineText type="supporting">{redaction.originalDigest}</MachineText>
          </InlineRow>
        </>
      ) : (
        <InlineRow>
          <Text type="supporting" color="secondary">SHA-256</Text>
          <Identifier value={item.digest} label="SHA-256 hash" />
        </InlineRow>
      )}
      {item.redactionMissing && !item.withdrawnAt && (
        <Text type="supporting" color="secondary">
          A redacted copy has not yet been prepared for this document version.
        </Text>
      )}
      {item.tombstonedAt && !redaction && (
        <InlineRow>
          <LifecycleText kind="retention" state="tombstoned" />
          <Text type="supporting" color="secondary">
            <DateText value={item.tombstonedAt} withTime />
          </Text>
        </InlineRow>
      )}
      {item.withdrawnAt && item.withdrawnByMemberId && (
        <>
          <InlineRow>
            <LifecycleText kind="retention" state="withdrawn" />
            <Person
              person={{ id: item.withdrawnByMemberId, displayName: item.withdrawnByName ?? "", active: true }}
              inline
            />
            <Text type="supporting" color="secondary">
              <DateText value={item.withdrawnAt} withTime />
            </Text>
          </InlineRow>
          {item.withdrawnReason && (
            <Text type="supporting" color="secondary">
              Reason: {item.withdrawnReason}
            </Text>
          )}
        </>
      )}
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
  const [error, setError] = useState("");
  const [dialogError, setDialogError] = useState("");
  const withdrawing = useRef<AbortController | null>(null);
  const canWithdraw = access.role === "operator" && meets(access, "program_management:workspace") && !revoked;

  useEffect(() => () => withdrawing.current?.abort(), []);

  function openWithdraw(item: SelectedDocumentVersion) {
    setConfirming(item);
    setReason("");
    setSubmitted(false);
    setDialogError("");
  }

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? "Enter a reason for withdrawing access."
    : [...trimmedReason].length > MAX_REASON_CHARS
      ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en")} characters.`
      : undefined;

  async function withdraw(item: SelectedDocumentVersion) {
    setSubmitted(true);
    if (reasonError || busy) return;
    withdrawing.current?.abort();
    const controller = new AbortController();
    withdrawing.current = controller;
    setBusy(true);
    setError("");
    setDialogError("");
    try {
      await withdrawAuditDocumentVersion(
        engagementId,
        item,
        { workspaceId: access.workspaceId, memberId: access.memberId, reason: trimmedReason },
        AbortSignal.any([controller.signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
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
        {error && <Banner status="error" role="alert" title={error} />}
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
                      <MoreMenu label="More document actions" alignment="end" items={[
                        { label: "Withdraw access", variant: "destructive", onClick: () => openWithdraw(item) },
                      ]} />
                    )}
                  </InlineRow>
                ) : undefined}
              />
            );
          })}
        </Rows>
        <ReasonDialog
          isOpen={confirming !== undefined}
          onClose={() => { if (!busy) setConfirming(undefined); }}
          title="Withdraw access?"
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
