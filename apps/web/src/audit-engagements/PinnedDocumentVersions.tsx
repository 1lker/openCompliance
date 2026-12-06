import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Identifier } from "../ui/Identifier";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isAuthError } from "./helpers";
import { auditDocumentDownloadHref, withdrawAuditDocumentVersion } from "./transport";
import type { SelectedDocumentVersion } from "./types";

function SelectedVersionFacts({ item }: { item: SelectedDocumentVersion }) {
  return (
    <VStack gap={1}>
      <Text type="supporting">Version {item.version} · {item.fileName}</Text>
      <Text type="supporting">Evidence date <DateText value={item.evidenceOn} /> · Uploaded <DateText value={item.uploadedAt} withTime /><ThroughApiToken name={item.uploadedThrough} /></Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text type="supporting">SHA-256</Text>
        <Identifier value={item.digest} label="SHA-256 hash" />
      </HStack>
      {item.withdrawnAt && item.withdrawnByMemberId && (
        <HStack gap={2} vAlign="center" wrap="wrap">
          <LifecycleText kind="record" state="withdrawn" />
          <Text type="supporting">by</Text>
          <Person person={{ id: item.withdrawnByMemberId, displayName: item.withdrawnByName ?? "", active: true }} />
          <Text type="supporting">on <DateText value={item.withdrawnAt} withTime /></Text>
        </HStack>
      )}
    </VStack>
  );
}

/** Document versions frozen into the engagement, readable by its reviewer until access is withdrawn. */
export default function PinnedDocumentVersions({ access, engagementId, revoked, items, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  revoked: boolean;
  items: SelectedDocumentVersion[];
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [confirming, setConfirming] = useState<SelectedDocumentVersion>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const withdrawing = useRef<AbortController | null>(null);

  useEffect(() => () => withdrawing.current?.abort(), []);

  async function withdraw(item: SelectedDocumentVersion) {
    withdrawing.current?.abort();
    const controller = new AbortController();
    withdrawing.current = controller;
    setBusy(true);
    setError("");
    try {
      await withdrawAuditDocumentVersion(
        engagementId,
        item,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        AbortSignal.any([controller.signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
      );
      if (controller.signal.aborted) return;
      setConfirming(undefined);
      onChanged();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setError("Access could not be withdrawn. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <VStack as="section" aria-labelledby="engagement-documents-heading" gap={3}>
      <Heading level={3} id="engagement-documents-heading">Documents</Heading>
      {error && <Banner status="error" role="alert" title={error} />}
      <List hasDividers aria-label="Selected document versions">
        {items.map((item) => (
          <ListItem
            key={`${item.documentId}:${item.version}`}
            label={item.documentTitle}
            description={<SelectedVersionFacts item={item} />}
            endContent={item.withdrawnAt ? undefined : (
              <HStack gap={2} vAlign="center">
                <Link href={auditDocumentDownloadHref(engagementId, item)} download aria-label={`Download version ${item.version}`}>
                  Download
                </Link>
                {access.role === "operator" && !revoked && (
                  <MoreMenu label="More document actions" items={[
                    { label: "Withdraw access", onClick: () => setConfirming(item) },
                  ]} />
                )}
              </HStack>
            )}
          />
        ))}
      </List>
      <AlertDialog
        isOpen={confirming !== undefined}
        onOpenChange={(open) => { if (!open && !busy) setConfirming(undefined); }}
        title="Withdraw access?"
        description={confirming
          ? `The reviewer can no longer download ${confirming.documentTitle}, version ${confirming.version}. The engagement keeps its digest and shows it as withdrawn.`
          : ""}
        actionLabel="Withdraw access"
        actionVariant="destructive"
        isActionLoading={busy}
        onAction={() => { if (confirming) void withdraw(confirming); }}
      />
    </VStack>
  );
}
