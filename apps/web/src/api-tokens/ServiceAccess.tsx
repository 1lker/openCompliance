import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { OwnerField } from "../ui/people/OwnerField";
import type { ApiError, WorkspaceAccess } from "../api";
import { apiTokenScopes, type ApiTokenRow, type GrantTarget } from "./transport";
import { isFailure, type ApiTokenFailure } from "./useApiTokens";

type Target = GrantTarget & { title: string; context?: string };

/**
 * A service account's access in a read-only side panel: who created it and who answers for it, its scopes and its
 * object grants. The member who answers for it is changed in place (DESIGN.md 1.6, single facts).
 */
export default function ServiceAccess({ access, token, busy, onClose, onRevoke, onReassign, onReload, onAccessChange }: {
  access: WorkspaceAccess;
  token: ApiTokenRow;
  busy: boolean;
  onClose: () => void;
  onRevoke: (account: string, grant: GrantTarget) => Promise<{ token: ApiTokenRow } | ApiTokenFailure>;
  onReassign: (account: string, memberId: string) => Promise<void>;
  onReload: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("activity-tokens");
  const toast = useActionToast();
  const [target, setTarget] = useState<Target | null>(null);
  const [error, setError] = useState<string>();
  const groups: { label: string; targets: Target[] }[] = [
    { label: t("evidenceRequests"), targets: token.evidenceRequests.map(({ id, prompt, controlTitle }) =>
      ({ kind: "request", id, title: prompt, context: controlTitle })) },
    { label: t("controls"), targets: token.controls.map(({ id, title }) => ({ kind: "control", id, title })) },
    { label: t("customRules"), targets: token.customRules.map(({ id, title }) => ({ kind: "rule", id, title })) },
  ];

  async function revoke({ kind, id }: Target) {
    if (!token.serviceAccountId) return;
    const result = await onRevoke(token.serviceAccountId, { kind, id });
    if (isFailure(result)) {
      if (!result.changed) return setError(result.message);
      toast.failed(result.message);
    } else toast.done(t("grantRemoved"));
    setTarget(null);
  }

  return (
    <InfoDrawer isOpen title={token.name} subtitle={t("serviceAccount")} onClose={onClose} isBusy={busy}>
      <FormSection isDescriptionShown title={t("access")} description={token.evidenceRequests.length || token.controls.length ? t("persistentGrant") : undefined}>
        {token.responsible && token.responsible.id !== token.createdBy.id && (
          <Person person={token.createdBy} secondary={t("serviceCreator")} />
        )}
        <InlineFacts items={token.scopes.map((scope) => apiTokenScopes[scope].label)} />
      </FormSection>
      <FormSection
        isDescriptionShown
        title={t("responsibleMember")}
        description={token.responsible?.active === false ? t("responsibleLeftHint") : t("responsibleHint")}
      >
        <OwnerField
          access={access}
          owner={token.responsible ?? token.createdBy}
          canChange={Boolean(token.serviceAccountId) && token.state !== "revoked"}
          label={t("responsibleMember")}
          messages={{
            updated: t("responsibleUpdated"),
            stale: t("responsibleStale"),
            failed: t("responsibleFailed"),
            current: t("responsibleCurrent"),
          }}
          onSave={async (memberId) => {
            if (token.serviceAccountId) await onReassign(token.serviceAccountId, memberId);
          }}
          onReload={onReload}
          onAuthFailure={onAccessChange}
        />
      </FormSection>
      {groups.map(({ label, targets }) => targets.length > 0 && (
        <FormSection key={label} title={label}>
          <Rows aria-label={label}>
            {targets.map((item) => (
              <ListRow key={item.id} title={<bdi>{item.title || item.context}</bdi>}
                body={<InlineFacts items={[item.title && item.context, <Identifier key="id" label={label} value={item.id} />]} />}
                menu={<Button variant="ghost" label={t("revoke")} isDisabled={busy}
                  onClick={() => { setError(undefined); setTarget(item); }} />} />
            ))}
          </Rows>
        </FormSection>
      ))}
      {groups.every(({ targets }) => !targets.length) && (
        <FormSection isDescriptionShown title={t("objectGrants")} description={t("noGrants")} />
      )}
      <OverlayPresence value={target}>
        {(item) => (
          <ConfirmDialog title={t("removeGrantTitle", { title: item.title || item.context })}
            description={t("removeGrantHint", { name: token.name })} cancelLabel={t("cancel")}
            actionLabel={t("removeGrant")} error={error} isBusy={busy}
            onClose={() => setTarget(null)} onConfirm={() => void revoke(item)} />
        )}
      </OverlayPresence>
    </InfoDrawer>
  );
}
