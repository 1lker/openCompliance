import { auditText } from "../i18n/audit-review";
import { Trans, useTranslation } from "react-i18next";
import { StatusMark } from "../ui/status/StatusMark";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { SigningFingerprints } from "./SigningFingerprints";
import { ContentStack, Region, Rows, TightStack } from "../ui/layout";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { useWorkspaceRead } from "../settings/workspaceReads";
import type { SigningKey } from "./transport";
import { useSigningKeys } from "./useSigningKeys";

const HEADING_ID = "handoff-signing-heading";
function signingCapability() { return auditText("auditHandoffSigning"); }

function KeyRow({ signingKey }: { signingKey: SigningKey }) {
  const { t } = useTranslation("audit-review");
  const retiredAt = signingKey.retiredAt;
  return (
    <ListItem
      label={<SigningFingerprints ed={signingKey.fingerprint} ml={signingKey.mlDsaFingerprint} active={!retiredAt} />}
      description={(
        <TightStack>
          {retiredAt
            ? <StatusMark form="plain" label={t("retired")} detail={<><Trans ns="audit-review" i18nKey="signedFrom" components={{ start: <DateText value={signingKey.activatedAt} withTime />, end: <DateText value={retiredAt} withTime /> }} /></>} />
            : <LifecycleText kind="record" state="active" detail={<><Trans ns="audit-review" i18nKey="signsSince" components={{ date: <DateText value={signingKey.activatedAt} withTime /> }} /></>} />}
          {signingKey.createdBy
            ? <Person person={signingKey.createdBy} secondary={t("createdBy")} inline />
            : <Text type="supporting" color="secondary">{t("createdByOpenComplianceForTheWorkspaceS")}</Text>}
        </TightStack>
      )}
    />
  );
}

/**
 * Where operators see the keys that sign audit handoff packages and rotate the active one. Old
 * keys stay listed one page at a time so packages they signed still verify (DESIGN.md 4.1, 4.3, 4.5).
 */
export function SigningKeySection({ access, onAccessChange, onSettled }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSettled?: () => void;
}) {
  const { t } = useTranslation("audit-review");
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
  // A failed read is the Workspace page's one banner; the region says only that its list is not available.
  useWorkspaceRead("signingKeys", {
    failed: Boolean(failure) && !unavailable,
    hasResult: Boolean(keys),
    loadedAt: loadedAt || undefined,
    isRetrying: isFetching,
    retry,
  });
  useEffect(() => {
    if (!loading) onSettled?.();
  }, [loading, onSettled]);
  if (unavailable) return null;
  const hasKey = Boolean(keys?.keys.length) || page > 1;
  const notSetUp = keys !== undefined && !keys.configured;
  const actionLabel = hasKey ? t("rotateKey") : t("createKey");

  async function confirm() {
    const failureMessage = await rotate();
    if (failureMessage === undefined) {
      focusHeadingAfterClose.current = true;
      setConfirming(false);
      setError("");
      toast.done(hasKey ? t("signingKeyRotated") : t("signingKeyCreated"));
    } else if (failureMessage) {
      setError(failureMessage);
    }
  }

  const body = (
    <>
      {loading && (
        <RegionSkeleton label={t("loadingSigningKeys")} rows={2} />
      )}
      {failure && !keys && <Text color="secondary">{t("notAvailable")}</Text>}
      {keys?.configured && keys.keys.length === 0 && page === 1 && (
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("noSigningKeyYet")}
          description={t("theFirstHandoffExportCreatesOneOrCreate")}
        />
      )}
      {keys && (keys.keys.length > 0 || page > 1) && (
        <ContentStack>
          {keys.keys.length > 0 ? (
            <Rows aria-label={t("signingKeys")}>
              {keys.keys.map((signingKey) => <KeyRow key={signingKey.id} signingKey={signingKey} />)}
            </Rows>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("noOlderKeysOnThisPage")}
              description={t("returnToThePreviousPageToSeeThe")}
            />
          )}
          {(page > 1 || hasMore) && (
            <Pager
              page={page}
              pageSize={REGISTER_PAGE_SIZE}
              itemCount={keys.keys.length}
              hasMore={hasMore}
              onChange={goTo}
              isDisabled={!settled}
              label={t("signingKeyPages")}
            />
          )}
        </ContentStack>
      )}
      {keys?.configured && (
        <ConfirmDialog
          isOpen={confirming}
          onClose={() => setConfirming(false)}
          title={hasKey ? t("rotateTheSigningKey") : t("createTheSigningKey")}
          description={hasKey
            ? t("aNewKeySignsEveryPackageFromNow")
            : t("thisKeySignsEveryPackageFromNowOn")}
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
      <Region title={signingCapability()} headingId={HEADING_ID}>
        <ServerCapabilityNotSetUp
          capability="handoff-signing"
          labelledBy={HEADING_ID}
          consequence={t("handoffPackagesCannotBeExportedUntilSigningIs")}
          access={access}
          showSteps
        />
        {body}
      </Region>
    );
  }

  return (
    <Region
      title={signingCapability()}
      headingId={HEADING_ID}
      isFocusTarget
      description={t("signsEveryAuditHandoffPackageShareTheFingerprint")}
      actions={keys?.configured ? (
        <Button label={actionLabel} variant="secondary" onClick={() => { setError(""); forgetRequest(); setConfirming(true); }} />
      ) : undefined}
    >
      {body}
    </Region>
  );
}
