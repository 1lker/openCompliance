import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { ContentStack, Region, Rows, SettingCode, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { SigningKey } from "./transport";
import { useSigningKeys } from "./useSigningKeys";

const HEADING_ID = "handoff-signing-heading";
const CAPABILITY = "Audit handoff signing";

function KeyRow({ signingKey }: { signingKey: SigningKey }) {
  const retiredAt = signingKey.retiredAt;
  return (
    <ListItem
      label={<Fingerprint value={signingKey.fingerprint} label="signing key fingerprint" />}
      description={(
        <TightStack>
          {retiredAt
            ? <LifecycleText kind="record" state="retired" detail={<>signed from <DateText value={signingKey.activatedAt} withTime /> to <DateText value={retiredAt} withTime /></>} />
            : <LifecycleText kind="record" state="active" detail={<>signs every package since <DateText value={signingKey.activatedAt} withTime /></>} />}
          {signingKey.createdBy
            ? <Person person={signingKey.createdBy} secondary="Created by" inline />
            : <Text type="supporting" color="secondary">Created by Open Compliance for the workspace's first handoff export</Text>}
        </TightStack>
      )}
    />
  );
}

/**
 * Where operators see the keys that sign audit handoff packages and rotate the active one. Old
 * keys stay listed one page at a time so packages they signed still verify (DESIGN.md 4.1, 4.3, 4.5).
 */
export function SigningKeySection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const {
    keys, loadedAt, loading, failure, unavailable, isFetching, page, hasMore, settled, busy,
    retry, goTo, rotate, forgetRequest,
  } = useSigningKeys(access, onAccessChange);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState("");
  const focusHeadingAfterClose = useRef(false);
  const toast = useActionToast();
  // The dialog hands focus back to its opener in its own effect when it closes. This effect runs
  // after the dialog's in the same commit, so the heading keeps the focus.
  useEffect(() => {
    if (confirming || !focusHeadingAfterClose.current) return;
    focusHeadingAfterClose.current = false;
    document.getElementById(HEADING_ID)?.focus();
  }, [confirming]);
  if (unavailable) return null;
  const hasKey = Boolean(keys?.keys.length) || page > 1;
  const notSetUp = keys !== undefined && !keys.configured;
  const actionLabel = hasKey ? "Rotate key" : "Create key";

  async function confirm() {
    const failureMessage = await rotate();
    if (failureMessage === undefined) {
      focusHeadingAfterClose.current = true;
      setConfirming(false);
      setError("");
      toast.done(hasKey ? "Signing key rotated" : "Signing key created");
    } else if (failureMessage) {
      setError(failureMessage);
    }
  }

  const retryButton = <Button label="Retry" variant="secondary" isLoading={isFetching && failure !== null} onClick={retry} />;

  const body = (
    <>
      {loading && (
        <RegionSkeleton label="Loading signing keys" rows={2} />
      )}
      {failure && !keys && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3}>Signing keys could not be loaded</Heading>}
          endContent={retryButton}
        />
      )}
      {failure && keys && (
        <Banner
          status="warning"
          role="status"
          title={<Heading level={3}>Signing keys could not be loaded</Heading>}
          description={loadedAt
            ? <>Showing the last loaded page from <DateText value={new Date(loadedAt).toISOString()} withTime />.</>
            : "Showing the last loaded page."}
          endContent={retryButton}
        />
      )}
      {keys?.configured && keys.keys.length === 0 && page === 1 && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No signing key yet"
          description="The first handoff export creates one, or create it now to share its fingerprint first."
        />
      )}
      {keys && (keys.keys.length > 0 || page > 1) && (
        <ContentStack>
          {keys.keys.length > 0 ? (
            <Rows aria-label="Signing keys">
              {keys.keys.map((signingKey) => <KeyRow key={signingKey.id} signingKey={signingKey} />)}
            </Rows>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No older keys on this page"
              description="Return to the previous page to see the signing keys."
            />
          )}
          {(page > 1 || hasMore) && (
            <Pagination
              variant="none"
              page={page}
              hasMore={hasMore}
              onChange={goTo}
              isDisabled={!settled}
              label="Signing key pages"
            />
          )}
        </ContentStack>
      )}
      {keys?.configured && (
        <ConfirmDialog
          isOpen={confirming}
          onClose={() => setConfirming(false)}
          title={hasKey ? "Rotate the signing key?" : "Create the signing key?"}
          description={hasKey
            ? "A new key signs every package from now on. The current key is retired and stays listed, so packages it signed still verify. Give the auditor the new fingerprint."
            : "This key signs every package from now on. Give the auditor its fingerprint."}
          error={error || undefined}
          actionLabel={actionLabel}
          actionVariant="primary"
          isBusy={busy}
          onConfirm={() => void confirm()}
        />
      )}
    </>
  );

  if (notSetUp) {
    return (
      <ContentStack as="section" aria-label={CAPABILITY}>
        <NotSetUp
          capability={CAPABILITY}
          consequence="Handoff packages cannot be exported until signing is set up."
          access={access}
          headingLevel={2}
          onSetupCheckAdvice={(
            <>
              The administrator of the server that runs Open Compliance sets{" "}
              <SettingCode value="OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE" /> to a readable file holding at least 32 bytes and restarts the server.
            </>
          )}
        />
        {body}
      </ContentStack>
    );
  }

  return (
    <Region
      title={CAPABILITY}
      headingId={HEADING_ID}
      isFocusTarget
      description="Every handoff package is signed with this workspace's key. Give its fingerprint to the auditor by a channel other than the package, so they can check where it came from."
      actions={keys?.configured ? (
        <Button label={actionLabel} variant="secondary" onClick={() => { setError(""); forgetRequest(); setConfirming(true); }} />
      ) : undefined}
    >
      {body}
    </Region>
  );
}
