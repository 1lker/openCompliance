import { Button } from "@astryxdesign/core/Button";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useEffect, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import {
  addPasskey, PASSKEY_CHANGE_MINUTES, PASSKEY_LIMIT, PasskeyAlreadyOnDevice, PasskeyDismissed, passkeysSupported,
  removePasskey, suggestedPasskeyName, type Passkey,
} from "../password-sign-in/passkeys";
import { accountSignInQuery } from "../password-sign-in/transport";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { SettingRow, SettingRows, SettingsGroup } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { EmptyState } from "../ui/states";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** The longest name the server keeps for a passkey. */
const NAME_MAX_CHARS = 80;

function signInAgainText(t: TFunction): string {
  return t("account.passkeySignInAgain", { count: PASSKEY_CHANGE_MINUTES });
}

/** What the server or the device refused, in the reader's words. */
function refusalText(t: TFunction, failure: unknown): string {
  if (failure instanceof PasskeyAlreadyOnDevice) return t("account.passkeyOnDevice");
  if (failure instanceof ApiError) {
    if (failure.status === 404) return t("account.passkeyTooSlow");
    switch (failure.code) {
      case "sign_in_again_required": return signInAgainText(t);
      case "passkey_limit_reached": return t("account.passkeyLimit", { count: PASSKEY_LIMIT });
      case "passkey_already_added": return t("account.passkeyAlreadyAdded");
      case "sign_in_method_unavailable": return t("account.passwordUnavailable");
    }
  }
  return t("account.passkeyFailed");
}

function useRefresh(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: accountSignInQuery(access).queryKey, exact: true });
}

/** Names the passkey, then hands over to the device's own prompt, which makes it. */
function AddPasskeyDialog({ access, isOpen, onClose }: { access: WorkspaceAccess; isOpen: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const refresh = useRefresh(access);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const add = useMutation({
    mutationFn: () => addPasskey(access, name.trim()),
    onSuccess: () => {
      void refresh();
      toast.done(t("account.passkeyAddedToast"));
      onClose();
    },
    // Closing the device's prompt refuses nothing: the form waits for another try.
    onError: (failure) => setError(failure instanceof PasskeyDismissed ? "" : refusalText(t, failure)),
  });
  const { reset } = add;
  useEffect(() => {
    if (!isOpen) return;
    setName(suggestedPasskeyName());
    setError("");
    reset();
  }, [isOpen, reset]);
  const length = [...name.trim()].length;
  const { showMissing, missingStatus } = useMissingInput(length === 0 ? ["name", t("account.passkeyNameNeeded")]
    : length > NAME_MAX_CHARS ? ["name", t("account.passkeyNameTooLong", { count: NAME_MAX_CHARS })] : null, isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      title={t("account.addPasskey")}
      cancelLabel={t("account.cancel")}
      submitLabel={t("account.continue")}
      isSubmitting={add.isPending}
      onMissing={showMissing}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (add.isPending) return;
        setError("");
        add.mutate();
      }}
    >
      <TextInput label={t("account.passkeyName")} status={missingStatus("name")} labelTooltip={t("account.passkeyNameHelp")} type="text" hasAutoFocus
        isRequired isDisabled={add.isPending} value={name} onChange={setName} />
    </FormDialog>
  );
}

function RemovePasskeyDialog({ access, passkey, onClose }: { access: WorkspaceAccess; passkey: Passkey; onClose: () => void }) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const refresh = useRefresh(access);
  const remove = useMutation({
    // A passkey that is already gone (removed in another tab) is removed as far as the reader is concerned.
    mutationFn: () => removePasskey(passkey.id).catch((failure: unknown) => {
      if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
    }),
    onSuccess: () => {
      void refresh();
      toast.done(t("account.passkeyRemovedToast"));
      onClose();
    },
  });
  return (
    <ConfirmDialog
      title={t("account.removePasskeyTitle")}
      description={t("account.removePasskeyEffect", { name: passkey.name })}
      actionLabel={t("account.removePasskey")}
      actionVariant="destructive"
      cancelLabel={t("account.cancel")}
      isBusy={remove.isPending}
      error={!remove.isError ? undefined
        : remove.error instanceof ApiError && remove.error.code === "sign_in_again_required" ? signInAgainText(t)
          : t("account.passkeyRemoveFailed")}
      onClose={onClose}
      onConfirm={() => remove.mutate()}
    />
  );
}

/**
 * The member's own passkeys on their account page: add one, see when each was added and last used, remove one.
 * The group is absent where the server offers no passkeys and the member has none. A member who already signs in
 * with a password or a passkey adds or removes one only shortly after signing in; the group says so.
 */
export function Passkeys({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const { data } = useQuery(accountSignInQuery(access));
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Passkey>();
  if (!data || !(data.passkeysOffered || data.passkeys.length > 0)) return null;

  const { passkeys } = data;
  const supported = passkeysSupported();
  const canAdd = data.canAddPasskey && supported;
  const reason = !data.passkeysOffered || data.canAddPasskey
    ? (data.passkeysOffered && !supported ? t("account.passkeysUnsupported") : undefined)
    : passkeys.length >= PASSKEY_LIMIT
      ? t("account.passkeyLimit", { count: PASSKEY_LIMIT })
      : signInAgainText(t);
  const add = <Button label={t("account.addPasskey")} variant="secondary" onClick={() => setAdding(true)} />;
  return (
    <>
      <SettingsGroup
        title={t("account.passkeys")}
        description={reason ? <>{reason}</> : passkeys.length > 0 ? t("account.passkeysHelp") : undefined}
        isDescriptionShown={Boolean(reason)}
        actions={canAdd && passkeys.length > 0 ? add : undefined}
      >
        {passkeys.length > 0 ? (
          <SettingRows aria-label={t("account.passkeys")}>
            {passkeys.map((passkey) => (
              <SettingRow
                key={passkey.id}
                label={passkey.name}
                description={(
                  <Trans
                    i18nKey={passkey.lastUsedAt ? "account.passkeyUsed" : "account.passkeyUnused"}
                    components={{
                      added: <DateText value={passkey.createdAt} />,
                      used: <DateText value={passkey.lastUsedAt ?? passkey.createdAt} />,
                    }}
                  />
                )}
                value={(
                  <Button label={t("account.remove")} aria-label={t("account.removePasskeyNamed", { name: passkey.name })}
                    variant="secondary" onClick={() => setRemoving(passkey)} />
                )}
              />
            ))}
          </SettingRows>
        ) : (
          <EmptyState variant="first-use" hint={t("account.passkeysHelp")} action={canAdd ? add : undefined}>
            {t("account.passkeysEmpty")}
          </EmptyState>
        )}
      </SettingsGroup>
      <AddPasskeyDialog access={access} isOpen={adding} onClose={() => setAdding(false)} />
      {removing && <RemovePasskeyDialog access={access} passkey={removing} onClose={() => setRemoving(undefined)} />}
    </>
  );
}
