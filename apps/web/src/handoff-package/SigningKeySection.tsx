import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { SigningKey } from "./transport";
import { useSigningKeys } from "./useSigningKeys";

const HEADING_ID = "handoff-signing-heading";

function KeyRow({ signingKey }: { signingKey: SigningKey }) {
  const retiredAt = signingKey.retiredAt;
  return (
    <ListItem
      label={<Fingerprint value={signingKey.fingerprint} label="signing key fingerprint" />}
      description={(
        <VStack gap={1}>
          {retiredAt
            ? <LifecycleText kind="record" state="retired" detail={<>signed from <DateText value={signingKey.activatedAt} withTime /> to <DateText value={retiredAt} withTime /></>} />
            : <LifecycleText kind="record" state="active" detail={<>signs every package since <DateText value={signingKey.activatedAt} withTime /></>} />}
          {signingKey.createdBy
            ? (
              <HStack gap={1} wrap="wrap" vAlign="center">
                <Text type="supporting">Created by</Text>
                <Person person={signingKey.createdBy} />
              </HStack>
            )
            : <Text type="supporting">Created by Open Compliance for the workspace's first handoff export</Text>}
        </VStack>
      )}
    />
  );
}

/**
 * Where operators see the keys that sign audit handoff packages and rotate the active one. Old
 * keys stay listed so packages they signed still verify.
 */
export function SigningKeySection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { keys, status, busy, loadingMore, retry, loadMore, rotate, forgetRequest } = useSigningKeys(access, onAccessChange);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  const focusHeadingAfterClose = useRef(false);
  const toast = useActionToast();
  // The dialog hands focus back to its opener in its own effect when it closes. This effect runs
  // after the dialog's in the same commit, so the heading keeps the focus.
  useEffect(() => {
    if (confirming || !focusHeadingAfterClose.current) return;
    focusHeadingAfterClose.current = false;
    heading.current?.focus();
  }, [confirming]);
  if (status === "unavailable") return null;
  const hasKey = Boolean(keys?.keys.length);
  const actionLabel = hasKey ? "Rotate key" : "Create key";

  async function confirm() {
    const failure = await rotate();
    if (failure === undefined) {
      focusHeadingAfterClose.current = true;
      setConfirming(false);
      setError("");
      toast.done(hasKey ? "Signing key rotated" : "Signing key created");
    } else if (failure) {
      setError(failure);
    }
  }

  if (keys && !keys.configured) {
    return (
      <VStack as="section" gap={2} aria-label="Audit handoff signing">
        <NotSetUp
          capability="Audit handoff signing"
          consequence="Handoff packages cannot be exported until signing is set up."
          access={access}
          headingLevel={2}
        />
        {hasKey && (
          <List aria-label="Signing keys" hasDividers edge="flush">
            {keys.keys.map((signingKey) => <KeyRow key={signingKey.id} signingKey={signingKey} />)}
          </List>
        )}
        {keys.nextAfter && (
          <HStack>
            <Button label="Show older keys" variant="ghost" isLoading={loadingMore} onClick={() => void loadMore()} />
          </HStack>
        )}
      </VStack>
    );
  }

  return (
    <VStack as="section" gap={2} aria-labelledby={HEADING_ID}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id={HEADING_ID} ref={heading} tabIndex={-1}>Audit handoff signing</Heading>
        {keys?.configured && (
          <Button label={actionLabel} variant="secondary" onClick={() => { setError(""); forgetRequest(); setConfirming(true); }} />
        )}
      </HStack>
      <Text type="supporting">
        Every handoff package is signed with this workspace's key. Give its fingerprint to the auditor by a channel
        other than the package, so they can check where it came from.
      </Text>
      {status === "loading" && !keys && (
        <VStack gap={1} aria-busy="true">
          <VisuallyHidden role="status">Loading signing keys</VisuallyHidden>
          <Skeleton width="60%" height="var(--spacing-4)" radius={1} />
          <Skeleton width="40%" height="var(--spacing-3)" radius={1} />
        </VStack>
      )}
      {status === "error" && (
        <Banner status="error" title="Signing keys could not be loaded" endContent={<Button label="Retry" onClick={() => void retry()} />} />
      )}
      {keys?.configured && !hasKey && (
        <EmptyState
          isCompact
          title="No signing key yet"
          description="The first handoff export creates one, or create it now to share its fingerprint first."
        />
      )}
      {keys && hasKey && (
        <List aria-label="Signing keys" hasDividers edge="flush">
          {keys.keys.map((signingKey) => <KeyRow key={signingKey.id} signingKey={signingKey} />)}
        </List>
      )}
      {keys?.nextAfter && (
        <HStack>
          <Button label="Show older keys" variant="ghost" isLoading={loadingMore} onClick={() => void loadMore()} />
        </HStack>
      )}
      {keys?.configured && (
        <AlertDialog
          isOpen={confirming}
          onOpenChange={(open) => { if (!open && !busy) setConfirming(false); }}
          title={hasKey ? "Rotate the signing key?" : "Create the signing key?"}
          description={[
            error,
            hasKey
              ? "A new key signs every package from now on. The current key is retired and stays listed, so packages it signed still verify. Give the auditor the new fingerprint."
              : "This key signs every package from now on. Give the auditor its fingerprint.",
          ].filter(Boolean).join(" ")}
          actionLabel={actionLabel}
          actionVariant="primary"
          isActionLoading={busy}
          onAction={() => void confirm()}
        />
      )}
    </VStack>
  );
}
