import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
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

/** From this many controls, requests and rules, the panel offers a search over them. */
const SEARCH_FROM = 10;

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
  const [query, setQuery] = useState("");
  const service = Boolean(token.serviceAccountId);
  const scopes = token.scopes.map((scope) => apiTokenScopes[scope].label).join(", ");
  // Only a service account's grants are removed one by one; a plain token is revoked whole from its row.
  const canRemove = service && token.state !== "revoked";
  const allGroups: { label: string; targets: Target[] }[] = [
    { label: t("evidenceRequests"), targets: token.evidenceRequests.map(({ id, prompt, controlTitle }) =>
      ({ kind: "request", id, title: prompt, context: controlTitle })) },
    { label: t("controls"), targets: token.controls.map(({ id, title }) => ({ kind: "control", id, title })) },
    { label: t("customRules"), targets: token.customRules.map(({ id, title }) => ({ kind: "rule", id, title })) },
    { label: t("ownLists"), targets: token.customLists.map(({ id, name }) => ({ kind: "list", id, title: name })) },
  ];
  const targetCount = allGroups.reduce((sum, group) => sum + group.targets.length, 0);
  const needle = query.trim().toLowerCase();
  const groups = needle ? allGroups.map((group) => ({ ...group, targets: group.targets.filter((item) =>
    [item.title, item.context].some((text) => text?.toLowerCase().includes(needle))) })) : allGroups;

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
    <InfoDrawer isOpen title={token.name} subtitle={service ? t("serviceAccount") : scopes} onClose={onClose} isBusy={busy}>
      {/* A plain token's scopes are the panel's subtitle; a service account's sit with who answers for it. */}
      {service && <FormSection isDescriptionShown title={t("access")}
        description={token.evidenceRequests.length || token.controls.length ? t("persistentGrant") : undefined}>
        {token.responsible && token.responsible.id !== token.createdBy.id && (
          <Person person={token.createdBy} secondary={t("serviceCreator")} />
        )}
        <Text as="p">{scopes}</Text>
      </FormSection>}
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
      {targetCount > SEARCH_FROM && (
        <TextInput label={t("searchAccess")} isLabelHidden placeholder={t("searchAccess")} type="search"
          isOptional startIcon="search" hasClear value={query} onChange={setQuery} />
      )}
      {needle && groups.every(({ targets }) => !targets.length) && <Text as="p" color="secondary">{t("noAccessMatches")}</Text>}
      {groups.map(({ label, targets }) => targets.length > 0 && (
        <FormSection key={label} title={label} count={targets.length}>
          {/* A read-only list is one compact line per target; removable grants keep their ID and action. */}
          <Rows kind={canRemove ? "records" : "links"} aria-label={label}>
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
      {targetCount === 0 && (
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
