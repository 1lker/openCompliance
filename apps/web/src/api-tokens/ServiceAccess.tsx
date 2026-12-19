import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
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
 * A token's access in a read-only side panel: its scopes and every control, request and rule it reaches. For a
 * service account also who created it and who answers for it, changed in place (DESIGN.md 1.6, single facts), and a
 * way to remove each grant.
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
  const counted = (key: "targetRequests" | "targetControls" | "targetRules", count: number) =>
    t(key, { count, total: formatCount(count) });
  const service = Boolean(token.serviceAccountId);
  // Only a service account's grants are removed one by one; a plain token is revoked whole from its row.
  const canRemove = service && token.state !== "revoked";
  const groups: { label: string; count: string; targets: Target[] }[] = [
    { label: t("evidenceRequests"), count: counted("targetRequests", token.evidenceRequests.length),
      targets: token.evidenceRequests.map(({ id, prompt, controlTitle }) =>
        ({ kind: "request", id, title: prompt, context: controlTitle })) },
    { label: t("controls"), count: counted("targetControls", token.controls.length),
      targets: token.controls.map(({ id, title }) => ({ kind: "control", id, title })) },
    { label: t("customRules"), count: counted("targetRules", token.customRules.length),
      targets: token.customRules.map(({ id, title }) => ({ kind: "rule", id, title })) },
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
    <InfoDrawer isOpen title={token.name} subtitle={service ? t("serviceAccount") : undefined} onClose={onClose} isBusy={busy}>
      <FormSection isDescriptionShown title={t("access")}
        description={service && (token.evidenceRequests.length || token.controls.length) ? t("persistentGrant") : undefined}>
        {token.responsible && token.responsible.id !== token.createdBy.id && (
          <Person person={token.createdBy} secondary={t("serviceCreator")} />
        )}
        <Text as="p">{token.scopes.map((scope) => apiTokenScopes[scope].label).join(", ")}</Text>
      </FormSection>
      {service && <FormSection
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
      </FormSection>}
      {groups.map(({ label, count, targets }) => targets.length > 0 && (
        <FormSection key={label} isDescriptionShown title={label} description={count}>
          <Rows aria-label={label}>
            {targets.map((item) => (
              // A grant that can be removed carries its ID; a plain token's list is one line per target.
              <ListRow key={item.id} title={<bdi>{item.title || item.context}</bdi>}
                body={canRemove ? <InlineFacts items={[item.title && item.context, <Identifier key="id" label={label} value={item.id} />]} />
                  : item.title && item.context ? <InlineFacts items={[item.context]} /> : undefined}
                menu={canRemove ? <Button variant="ghost" label={t("revoke")} isDisabled={busy}
                  onClick={() => { setError(undefined); setTarget(item); }} /> : undefined} />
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
