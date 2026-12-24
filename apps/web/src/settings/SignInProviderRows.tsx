import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { guide } from "../ui/GuideLinks";
import { ActionLink, Facts, InlineRow, SettingRow } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Notice } from "../ui/states";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import {
  readSignInProviders, removeSignInProvider, saveSignInProvider, signInProvidersKey,
  type SignInProvider, type SignInProviderKind, type SignInProviderSettings,
} from "./signInProviders";
import { canManageSignIn } from "../workspace-session/capabilities";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** Gives a server that runs without an encryption secret one. */
const ENCRYPTION_GUIDE = guide("install", "add-storage-to-a-server-you-already-have");

const KINDS: SignInProviderKind[] = ["google", "oidc"];

/** The name a provider goes by: Google's own, or the one an administrator gave it. */
function providerName(t: TFunction, kind: SignInProviderKind, provider?: SignInProvider): string {
  return kind === "google" ? t("signInProviders.google") : provider?.label ?? t("signInProviders.oidc");
}

/** What the server refused, in the reader's words. */
function refusalText(t: TFunction, failure: unknown, kind: SignInProviderKind): string {
  if (failure instanceof ApiError) {
    if (failure.code === "sign_in_provider_unreachable") {
      return t(kind === "google" ? "signInProviders.googleUnreachable" : "signInProviders.unreachable");
    }
    if (failure.status === 400) return t("signInProviders.refused");
    if (failure.status === 404) return t("signInProviders.unavailable");
  }
  return t("signInProviders.saveFailed");
}

function signInProvidersQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: signInProvidersKey(access),
    queryFn: ({ signal }) => readSignInProviders(access, signal),
  });
}

/**
 * Says that sign-in secrets (members' authenticator secrets, a provider's client secret) are kept without encryption,
 * because the server has no encryption secret, and where the steps to set one are. Once it is set and the server
 * restarts, the secrets kept so far are encrypted too and the notice is gone.
 */
export function SignInSecretsNotice({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const settings = useQuery(signInProvidersQuery(access)).data;
  if (!settings || settings.sealsSecrets || (!settings.offered && settings.providers.length === 0)) return null;
  return (
    <Notice
      status="warning"
      title={t("signInProviders.notEncrypted")}
      description={t("signInProviders.notEncryptedStep")}
      action={<ActionLink href={ENCRYPTION_GUIDE.site} label={t("signInProviders.howToSetSecret")} isExternal />}
    />
  );
}

/**
 * The identity providers a workspace signs in with besides its own link, password and passkey: Google, and one
 * OpenID Connect provider. An administrator connects each with the client it registered there; its button is on the
 * sign-in page from then on. Absent where the server signs in another way and nothing is connected.
 */
export function SignInProviderRows({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const [editing, setEditing] = useState<SignInProviderKind>();
  const [removing, setRemoving] = useState<SignInProviderKind>();
  const client = useQueryClient();
  const toast = useActionToast();
  const queryKey = signInProvidersKey(access);
  const query = useQuery(signInProvidersQuery(access));
  function saved(settings: SignInProviderSettings) {
    void client.cancelQueries({ queryKey, exact: true });
    client.setQueryData(queryKey, settings);
    setEditing(undefined);
    setRemoving(undefined);
  }
  const remove = useMutation({
    mutationFn: (kind: SignInProviderKind) => removeSignInProvider(access, kind),
    onSuccess: (settings) => {
      saved(settings);
      toast.done(t("signInProviders.removed"));
    },
  });
  const settings = query.data;
  if (settings && !settings.offered && settings.providers.length === 0) return null;
  return (
    <>
      {KINDS.map((kind) => {
        const provider = settings?.providers.find((candidate) => candidate.kind === kind);
        const name = providerName(t, kind, provider);
        const title = t(kind === "google" ? "signInProviders.googleTitle" : "signInProviders.oidcTitle");
        return (
          <SettingRow
            key={kind}
            label={title}
            description={provider
              ? t("signInProviders.connected", { name })
              : t(kind === "google" ? "signInProviders.googleHelp" : "signInProviders.oidcHelp")}
            value={query.isPending ? <InlineTextSkeleton label={t("signInProviders.loading")} />
              : query.isError ? (
                <InlineRow justify="end">
                  <Text color="secondary">{t("signInProviders.loadFailed")}</Text>
                  <Button variant="secondary" label={t("signInProviders.retry")} onClick={() => void query.refetch()} />
                </InlineRow>
              )
                : canManageSignIn(access) && (
                  <InlineRow justify="end">
                    {(provider || settings?.offered) && (
                      <Button variant="secondary" label={t(provider ? "signInProviders.manage" : "signInProviders.connect")}
                        aria-label={t(provider ? "signInProviders.manageNamed" : "signInProviders.connectNamed", { name: title })}
                        onClick={() => setEditing(kind)} />
                    )}
                    {provider && (
                      <MoreMenu label={t("signInProviders.actions", { name: title })} alignment="end" items={[
                        { id: "remove", label: t("signInProviders.remove"), variant: "destructive",
                          onClick: () => { remove.reset(); setRemoving(kind); } },
                      ]} />
                    )}
                  </InlineRow>
                )}
          />
        );
      })}
      {editing && settings && (
        <ProviderDrawer access={access} kind={editing} settings={settings} close={() => setEditing(undefined)} saved={saved} />
      )}
      {removing && (
        <ConfirmDialog
          title={t("signInProviders.removeTitle", {
            name: providerName(t, removing, settings?.providers.find((candidate) => candidate.kind === removing)),
          })}
          description={t("signInProviders.removeEffect")}
          actionLabel={t("signInProviders.remove")}
          actionVariant="destructive"
          cancelLabel={t("signInProviders.cancel")}
          isBusy={remove.isPending}
          error={remove.isError ? t("signInProviders.removeFailed") : undefined}
          onClose={() => setRemoving(undefined)}
          onConfirm={() => remove.mutate(removing)}
        />
      )}
    </>
  );
}

function ProviderDrawer({ access, kind, settings, close, saved }: {
  access: WorkspaceAccess;
  kind: SignInProviderKind;
  settings: SignInProviderSettings;
  close: () => void;
  saved: (settings: SignInProviderSettings) => void;
}) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const current = settings.providers.find((candidate) => candidate.kind === kind);
  const custom = kind === "oidc";
  const [label, setLabel] = useState(current?.label ?? "");
  const [issuer, setIssuer] = useState(custom ? current?.issuer ?? "" : "");
  const [clientId, setClientId] = useState(current?.clientId ?? "");
  const [secret, setSecret] = useState("");
  const issuerChanged = custom && Boolean(current) && issuer.trim() !== current?.issuer;
  // The saved secret stays with the issuer it was saved for.
  const secretNeeded = !current || issuerChanged;
  const dirty = label !== (current?.label ?? "") || issuer !== (custom ? current?.issuer ?? "" : "")
    || clientId !== (current?.clientId ?? "") || secret !== "";
  const save = useMutation({
    mutationFn: () => saveSignInProvider(access, {
      kind,
      clientId: clientId.trim(),
      ...(secret.trim() ? { clientSecret: secret.trim() } : {}),
      ...(custom ? { issuer: issuer.trim(), label: label.trim() } : {}),
    }),
    // The secret is not kept by the page once it is sent.
    gcTime: 0,
    onSuccess: (result) => {
      toast.done(t(current ? "signInProviders.saved" : "signInProviders.connectedToast"));
      saved(result);
    },
  });
  const { showMissing, missingStatus } = useMissingInput(custom && !label.trim() ? ["name", t("signInProviders.nameNeeded")]
    : custom && !/^https?:\/\/\S+$/.test(issuer.trim()) ? ["issuer", t("signInProviders.issuerNeeded")]
      : !clientId.trim() ? ["clientId", t("signInProviders.clientIdNeeded")]
        : secretNeeded && !secret.trim()
          ? ["secret", t(issuerChanged ? "signInProviders.secretAgain" : "signInProviders.secretNeeded")] : null);
  return (
    <FormDrawer
      title={t(custom ? "signInProviders.oidcTitle" : "signInProviders.googleTitle")}
      cancelLabel={t("signInProviders.cancel")}
      submitLabel={t(current ? "signInProviders.save" : "signInProviders.connect")}
      onClose={close}
      isSubmitting={save.isPending}
      isDirty={dirty}
      onMissing={showMissing}
      error={save.isError ? refusalText(t, save.error, kind) : undefined}
      onSubmit={() => {
        if (!save.isPending) save.mutate();
      }}
    >
      <Facts placement="stack" items={[{
        label: t("signInProviders.redirect"),
        value: <Identifier isWhole label={t("signInProviders.copyRedirect")} value={settings.redirectUrl} />,
      }]} />
      <Text color="secondary">{t(custom ? "signInProviders.oidcSteps" : "signInProviders.googleSteps")}</Text>
      <FormLayout defaultOptionality="required">
        {custom && (
          <TextInput label={t("signInProviders.name")} status={missingStatus("name")} labelTooltip={t("signInProviders.nameHelp")} type="text" isRequired
            isDisabled={save.isPending} value={label} onChange={setLabel} />
        )}
        {custom && (
          <TextInput label={t("signInProviders.issuer")} status={missingStatus("issuer")} labelTooltip={t("signInProviders.issuerHelp")} type="url" isRequired
            hasSpellCheck={false} isDisabled={save.isPending} value={issuer} onChange={setIssuer} />
        )}
        <TextInput label={t("signInProviders.clientId")} status={missingStatus("clientId")} type="text" isRequired hasSpellCheck={false}
          isDisabled={save.isPending} value={clientId} onChange={setClientId} />
        <TextInput label={t("signInProviders.clientSecret")} status={missingStatus("secret")} type="password" autoComplete="off"
          labelTooltip={secretNeeded ? undefined : t("signInProviders.secretKept")}
          isRequired={secretNeeded} isOptional={!secretNeeded} isDisabled={save.isPending} value={secret} onChange={setSecret} />
      </FormLayout>
      <Text color="secondary">{t("signInProviders.who")}</Text>
    </FormDrawer>
  );
}
