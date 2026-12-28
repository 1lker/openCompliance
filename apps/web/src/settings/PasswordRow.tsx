import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import {
  accountSignInQuery, changePassword, confirmPassword, PASSWORD_MIN_LENGTH, removePassword, replaceRecoveryCodes,
  startPassword, type AuthenticatorSetup,
} from "../password-sign-in/transport";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineRow, SecretCard, SettingRow } from "../ui/layout";
import { withDestructiveLast } from "../ui/layout/menuOrder";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { FormDialog, InfoDialog } from "../ui/overlay/Dialogs";
import { QrCode } from "../ui/QrCode";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { signInErrorNotice } from "../workspace-session/signInError";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** What the server refused, in the reader's words. `wrong` names the proof this form asked for. */
function refusalText(t: TFunction, failure: unknown, wrong: string): string {
  if (failure instanceof ApiError) {
    if (failure.status === 429) return signInErrorNotice(failure).title;
    switch (failure.code) {
      case "credentials_invalid": return wrong;
      case "authenticator_unreadable": return t("account.authenticatorUnreadable");
      case "password_too_short": return t("account.passwordTooShort", { count: PASSWORD_MIN_LENGTH });
      case "password_guessable": return t("account.passwordGuessable");
      case "member_email_missing": return t("account.passwordNeedsEmail");
      case "member_email_shared": return t("account.passwordEmailShared");
      case "password_already_set": return t("account.passwordAlreadySet");
      case "sign_in_again_required": return t("account.passwordSignInAgain");
      case "sign_in_method_unavailable": return t("account.passwordUnavailable");
    }
  }
  return t("account.passwordFailed");
}

type DialogProps = { access: WorkspaceAccess; isOpen: boolean; onClose: () => void };

/** Long enough for a closing dialog to leave the screen before what it showed is cleared. */
const FORGET_AFTER_CLOSE_MS = 400;

/**
 * Clears a dialog's secrets (what was typed, and what the server answered once) when it opens and again once it
 * has closed, so none outlives the form it belonged to while Settings stays open.
 */
function useForgetWhenClosed(isOpen: boolean, forget: () => void) {
  const latest = useRef(forget);
  latest.current = forget;
  useEffect(() => {
    if (isOpen) {
      latest.current();
      return undefined;
    }
    const timer = window.setTimeout(() => latest.current(), FORGET_AFTER_CLOSE_MS);
    return () => window.clearTimeout(timer);
  }, [isOpen]);
}

/** A mutation whose answer is a secret leaves the cache as soon as the form lets go of it. */
const UNCACHED = { gcTime: 0 } as const;

function useRefreshAccountSignIn(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: accountSignInQuery(access).queryKey, exact: true });
}

/**
 * Sets a password in two steps: the password, then the authenticator app that every sign-in will ask for. Nothing
 * signs in with the password until the app's first code confirms it. The recovery codes open in their own dialog.
 */
function SetPasswordDialog({ access, isOpen, onClose, replaces, onCodes }: DialogProps & {
  /** A password the member no longer knows is replaced, with its app and its codes. */
  replaces: boolean;
  onCodes: (codes: string[]) => void;
}) {
  const { t } = useTranslation();
  const refresh = useRefreshAccountSignIn(access);
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<AuthenticatorSetup>();
  const [code, setCode] = useState("");
  const [isWrongCode, setIsWrongCode] = useState(false);
  const codeInput = useRef<HTMLInputElement>(null);
  const [error, setError] = useState("");
  // The step outlives the setup it showed until the dialog has closed, so its title does not change under the reader.
  const [step, setStep] = useState<"password" | "app">("password");

  const start = useMutation({
    ...UNCACHED,
    mutationFn: () => startPassword(access, password),
    onSuccess: (next) => {
      setPassword("");
      setSetup(next);
      setStep("app");
      start.reset();
      // Replacing a forgotten password has already removed the old one; the row must not go on showing it.
      void refresh();
    },
    onError: (failure) => setError(refusalText(t, failure, t("account.passwordFailed"))),
  });
  const confirm = useMutation({
    ...UNCACHED,
    mutationFn: () => confirmPassword(access, code.trim()),
    onSuccess: (codes) => {
      confirm.reset();
      void refresh();
      onClose();
      onCodes(codes);
    },
    onError: (failure) => {
      setCode("");
      // The message goes on the code, not above the setup key, where it would push the code out of view.
      if (failure instanceof ApiError && failure.code === "credentials_invalid" && failure.status !== 429) {
        setIsWrongCode(true);
        return;
      }
      setError(failure instanceof ApiError && failure.status === 404
        ? t("account.passwordStartAgain")
        : refusalText(t, failure, t("account.wrongAppCode")));
    },
  });
  useForgetWhenClosed(isOpen, () => {
    setPassword("");
    setSetup(undefined);
    setCode("");
    setIsWrongCode(false);
    setError("");
    setStep("password");
    start.reset();
    confirm.reset();
  });
  const busy = start.isPending || confirm.isPending;
  const tooShort = [...password].length < PASSWORD_MIN_LENGTH;
  const app = step === "app";

  // The code is disabled while it is checked, so it lost the keyboard; the next code is typed straight away.
  useEffect(() => {
    if (!isWrongCode || busy) return;
    codeInput.current?.focus();
    // Focus alone stops at the field's edge and leaves the message under it out of view on a phone.
    codeInput.current?.scrollIntoView({ block: "center" });
  }, [isWrongCode, busy]);

  function submit() {
    if (busy) return;
    setError("");
    setIsWrongCode(false);
    if (setup) confirm.mutate();
    else if (!app) start.mutate();
  }

  const { showMissing, missingStatus } = useMissingInput(app ? (code.trim() ? null : ["code", t("account.enterAppCode")])
    : tooShort ? ["password", t("account.passwordTooShort", { count: PASSWORD_MIN_LENGTH })] : null, isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      title={t(app ? "account.connectApp" : replaces ? "account.replacePassword" : "account.setPassword")}
      subtitle={app ? undefined : replaces ? t("account.replaceEffect") : undefined}
      cancelLabel={t("account.cancel")}
      submitLabel={t(app ? "account.confirmApp" : "account.continue")}
      isSubmitting={busy}
      onMissing={showMissing}
      isDirty={Boolean(setup) || password.length > 0}
      error={error || undefined}
      useFormLayout={false}
      onClose={onClose}
      onSubmit={submit}
    >
      {app ? setup && (
        <>
          <Text as="p" color="secondary">{t("account.scanHelp")}</Text>
          <QrCode rows={setup.qr} label={t("account.qrLabel")} />
          <SecretCard>
            <OneTimeValueField
              value={setup.secret}
              label={t("account.setupKey")}
              copyLabel={t("account.copySetupKey")}
              copiedAnnouncement={t("account.copied")}
              copyFailedMessage={t("account.copyFailed")}
            />
          </SecretCard>
          <TextInput
            ref={codeInput}
            label={t("account.appCode")}
            status={missingStatus("code") ?? (isWrongCode ? { type: "error", message: t("account.wrongAppCode") } : undefined)}
            type="text"
            autoComplete="one-time-code"
            hasSpellCheck={false}
            hasAutoFocus
            isRequired
            isDisabled={busy}
            value={code}
            onChange={(value) => { setCode(value); setIsWrongCode(false); }}
          />
        </>
      ) : (
        <TextInput
          label={t("account.newPassword")} status={missingStatus("password")}
          type="password"
          autoComplete="new-password"
          hasAutoFocus
          isRequired
          isDisabled={busy}
          value={password}
          onChange={setPassword}
        />
      )}
    </FormDialog>
  );
}

function ChangePasswordDialog({ access, isOpen, onClose }: DialogProps) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const refresh = useRefreshAccountSignIn(access);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [error, setError] = useState("");
  const change = useMutation({
    ...UNCACHED,
    mutationFn: () => changePassword({ currentPassword: current, newPassword: next }),
    onSuccess: () => {
      void refresh();
      toast.done(t("account.passwordChangedToast"));
      onClose();
    },
    onError: (failure) => {
      setCurrent("");
      setError(refusalText(t, failure, t("account.wrongCurrentPassword")));
    },
  });
  useForgetWhenClosed(isOpen, () => {
    setCurrent("");
    setNext("");
    setError("");
    change.reset();
  });
  const tooShort = [...next].length < PASSWORD_MIN_LENGTH;
  const { showMissing, missingStatus } = useMissingInput(!current ? ["current", t("account.enterCurrentPassword")]
    : tooShort ? ["next", t("account.passwordTooShort", { count: PASSWORD_MIN_LENGTH })] : null, isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      title={t("account.changePassword")}
      subtitle={t("account.changeEffect")}
      cancelLabel={t("account.cancel")}
      submitLabel={t("account.savePassword")}
      isSubmitting={change.isPending}
      onMissing={showMissing}
      isDirty={current.length > 0 || next.length > 0}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (change.isPending) return;
        setError("");
        change.mutate();
      }}
    >
      <TextInput label={t("account.currentPassword")} status={missingStatus("current")} type="password" autoComplete="current-password" hasAutoFocus
        isRequired isDisabled={change.isPending} value={current} onChange={setCurrent} />
      <TextInput label={t("account.newPassword")} status={missingStatus("next")} type="password" autoComplete="new-password" isRequired
        isDisabled={change.isPending} value={next} onChange={setNext} />
    </FormDialog>
  );
}

/** A change that the current password alone allows: new recovery codes, or removing the password. */
function ProofDialog({ access, isOpen, onClose, kind, onCodes }: DialogProps & {
  kind: "codes" | "remove";
  onCodes: (codes: string[]) => void;
}) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const refresh = useRefreshAccountSignIn(access);
  const [current, setCurrent] = useState("");
  const [error, setError] = useState("");
  const act = useMutation({
    ...UNCACHED,
    mutationFn: async () => (kind === "codes" ? replaceRecoveryCodes(access, current) : removePassword(current).then(() => undefined)),
    onSuccess: (codes) => {
      act.reset();
      void refresh();
      onClose();
      if (codes) onCodes(codes);
      else toast.done(t("account.passwordRemovedToast"));
    },
    onError: (failure) => {
      setCurrent("");
      setError(refusalText(t, failure, t("account.wrongCurrentPassword")));
    },
  });
  useForgetWhenClosed(isOpen, () => {
    setCurrent("");
    setError("");
    act.reset();
  });
  const remove = kind === "remove";
  const { showMissing, missingStatus } = useMissingInput(current ? null : ["current", t("account.enterCurrentPassword")], isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      title={t(remove ? "account.removePasswordTitle" : "account.newCodes")}
      subtitle={t(remove ? "account.removeEffect" : "account.newCodesEffect")}
      cancelLabel={t("account.cancel")}
      submitLabel={t(remove ? "account.removePassword" : "account.createCodes")}
      submitVariant={remove ? "destructive" : "primary"}
      autoFocusCancel={remove}
      isSubmitting={act.isPending}
      onMissing={showMissing}
      isDirty={current.length > 0}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (act.isPending) return;
        setError("");
        act.mutate();
      }}
    >
      <TextInput label={t("account.currentPassword")} status={missingStatus("current")} type="password" autoComplete="current-password" hasAutoFocus={!remove}
        isRequired isDisabled={act.isPending} value={current} onChange={setCurrent} />
    </FormDialog>
  );
}

/** DESIGN.md pattern 12: the recovery codes, shown once. They stay in this dialog's props and go when it closes. */
function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [stored, setStored] = useState(false);
  return (
    <InfoDialog
      title={t("account.recoveryCodes")}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("account.done")} variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("account.codesStored")} value={stored} onChange={setStored} />}
    >
      <Banner status="warning" title={t("account.codesOnce")} description={t("account.codesUse")} />
      <SecretCard>
        <OneTimeValueField
          value={codes.join(" ")}
          label={t("account.codesLabel", { count: codes.length })}
          copyLabel={t("account.copyCodes")}
          copiedAnnouncement={t("account.copied")}
          copyFailedMessage={t("account.copyFailed")}
        />
      </SecretCard>
    </InfoDialog>
  );
}

type Open = "set" | "replace" | "change" | "codes" | "remove";

/**
 * The member's own password on their account page: set it, change it, make new recovery codes or remove it. The
 * row is absent on a server that signs in another way. Every change asks for the current password; a password the
 * member forgot is replaced only right after an administrator's link signed them in.
 */
export function PasswordRow({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const { data, isError, isFetching, refetch } = useQuery(accountSignInQuery(access));
  const [open, setOpen] = useState<Open>();
  // What was opened last stays while its dialog closes, so the dialog does not change under the reader.
  const [last, setLast] = useState<Open>("set");
  const [codes, setCodes] = useState<string[]>();
  const close = () => setOpen(undefined);
  const show = (next: Open) => {
    setLast(next);
    setOpen(next);
  };
  if (data && !data.offered) return null;

  const password = data?.password;
  const description = !data
    ? (isError ? t("account.passwordLoadError") : undefined)
    : password
      ? (
        <Trans
          i18nKey="account.passwordState"
          count={password.recoveryCodesLeft}
          components={{ date: <DateText value={password.changedAt} /> }}
        />
      )
      : data.email ? t("account.passwordNotSet") : t("account.passwordNeedsEmail");
  const value = !data
    ? (isError
      ? <Button label={t("account.retry")} variant="secondary" isLoading={isFetching} onClick={() => void refetch()} />
      : <InlineTextSkeleton label={t("account.passwordLoading")} />)
    : password
      ? (
        <InlineRow justify="end">
          <Button label={t("account.changePassword")} variant="secondary" onClick={() => show("change")} />
          <MoreMenu
            alignment="end"
            variant="secondary"
            label={t("account.passwordActions")}
            items={withDestructiveLast([
              ...(data.canReplace ? [{ label: t("account.replacePassword"), onClick: () => show("replace") }] : []),
              { label: t("account.newCodes"), onClick: () => show("codes") },
              { label: t("account.removePassword"), variant: "destructive" as const, onClick: () => show("remove") },
            ])}
          />
        </InlineRow>
      )
      : data.email
        ? <Button label={t("account.setPassword")} variant="secondary" onClick={() => show("set")} />
        : undefined;

  return (
    <>
      <SettingRow
        label={t("account.password")}
        labelTooltip={t("account.passwordHelp")}
        description={description}
        value={value}
      />
      <SetPasswordDialog access={access} isOpen={open === "set" || open === "replace"} replaces={last === "replace"}
        onClose={close} onCodes={setCodes} />
      <ChangePasswordDialog access={access} isOpen={open === "change"} onClose={close} />
      <ProofDialog access={access} isOpen={open === "codes" || open === "remove"} kind={last === "remove" ? "remove" : "codes"}
        onClose={close} onCodes={setCodes} />
      {codes && <RecoveryCodesDialog codes={codes} onClose={() => setCodes(undefined)} />}
    </>
  );
}
