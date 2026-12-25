import { BackLink } from "../ui/layout/BackLink";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../shared/apiError";
import { takeFilledFields } from "../shared/filledFields";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { useMissingInput, type MissingInput } from "../ui/forms/useMissingInput";
import { Actions, ContentStack, Region } from "../ui/layout";
import { Notice } from "../ui/states";
import { signInErrorNotice, type SignInErrorNotice } from "../workspace-session/signInError";
import { PASSWORD_MIN_LENGTH, resetPassword } from "./transport";

/**
 * The page a password reset link opens. The link alone changes nothing: the member also gives their second step, a
 * code from their authenticator app or one of their recovery codes, and is then signed in with the new password. A
 * link that was used, replaced or has run out says so and offers a new one. The link's code is held by this form
 * only, and the address bar no longer shows it.
 */
export function NewPassword({ headingLevel, token, secondary, onSuccess, onAskAgain, onSignIn }: {
  headingLevel: 2 | 3;
  /** The one-time code of the reset link. */
  token: string;
  /** Another way to sign in holds the page's one primary button. */
  secondary: boolean;
  onSuccess: () => void;
  /** Shows the form that emails a new link, where the server can send one. */
  onAskAgain?: () => void;
  /** Shows the sign-in form in this one's place. */
  onSignIn: () => void;
}) {
  const { t } = useTranslation();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState<SignInErrorNotice | null>(null);
  const [gone, setGone] = useState(false);
  const [busy, setBusy] = useState(false);
  // A sent form starts again: what the refusal emptied is not also named as missing.
  const [attempt, setAttempt] = useState(0);
  const submitting = useRef(false);
  const lengthRule = t("account.passwordTooShort", { count: PASSWORD_MIN_LENGTH });
  const missing: MissingInput<"password" | "code"> | null = [...password].length < PASSWORD_MIN_LENGTH
    ? ["password", lengthRule]
    : code.trim() ? null : ["code", t("signIn.codeBlocked")];
  const { showMissing, missingStatus } = useMissingInput(missing, `${recovery}:${attempt}`);
  const throttled = error?.kind === "throttled";
  const primary = secondary ? "secondary" : "primary";
  // When the link turns out not to work, the form is gone; the way on takes the focus it had.
  const goneAction = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (gone) goneAction.current?.focus();
  }, [gone]);

  function failureNotice(failure: unknown): SignInErrorNotice {
    if (failure instanceof ApiError && failure.status === 401) {
      const wrong = t(recovery ? "signIn.wrongRecoveryCode" : "signIn.wrongResetCode");
      return { kind: "error", title: failure.code === "credentials_invalid" ? wrong : t("signIn.passwordRefused") };
    }
    if (failure instanceof ApiError && failure.code === "authenticator_unreadable") {
      return { kind: "error", title: t("signIn.authenticatorUnreadable") };
    }
    if (failure instanceof ApiError && failure.code === "password_too_short") {
      return { kind: "error", title: t("account.passwordTooShort", { count: PASSWORD_MIN_LENGTH }) };
    }
    if (failure instanceof ApiError && failure.code === "password_guessable") {
      return { kind: "error", title: t("account.passwordGuessable") };
    }
    if (failure instanceof ApiError && failure.status === 429) return signInErrorNotice(failure);
    return { kind: "error", title: t("signIn.newPasswordFailed") };
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current) return;
    if (showMissing) {
      setError(null);
      showMissing();
      focusFirstInvalidNextFrame(event.currentTarget);
      return;
    }
    submitting.current = true;
    setAttempt((previous) => previous + 1);
    setBusy(true);
    setError(null);
    const typed = code.trim();
    try {
      await resetPassword({ token, password, ...(recovery ? { recoveryCode: typed } : { code: typed }) });
      setPassword("");
      onSuccess();
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 404) {
        setPassword("");
        setGone(true);
      } else {
        setError(failureNotice(failure));
      }
      // A code that was never checked (the server asked to wait) is still good to send.
      if (!(failure instanceof ApiError && failure.status === 429)) setCode("");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  if (gone) {
    return (
      <Region title={t("signIn.newPasswordTitle")} level={headingLevel}>
        <ContentStack>
          <Notice status="warning" title={t("signIn.resetLinkGone")} description={t("signIn.resetLinkGoneNext")} />
          <Actions>
            {onAskAgain && <Button ref={goneAction} variant={primary} label={t("signIn.sendNewLink")} onClick={onAskAgain} />}
            <BackLink ref={onAskAgain ? undefined : goneAction} label={t("signIn.backToSignIn")} onClick={onSignIn} />
          </Actions>
        </ContentStack>
      </Region>
    );
  }

  return (
    <Region title={t("signIn.newPasswordTitle")} level={headingLevel}>
      <form onSubmitCapture={(event) => takeFilledFields(event, {
        "new-password": setPassword,
        [recovery ? "recovery-code" : "one-time-code"]: setCode,
      })} onSubmit={(event) => void submit(event)}>
        <ContentStack>
          <FormLayout defaultOptionality="required">
            <TextInput
              label={t("account.newPassword")}
              type="password"
              htmlName="new-password"
              autoComplete="new-password"
              hasAutoFocus
              isRequired
              isDisabled={busy}
              description={missingStatus("password") || error?.title === lengthRule ? undefined : lengthRule}
              status={missingStatus("password")}
              value={password}
              onChange={setPassword}
            />
            <TextInput
              key={recovery ? "recovery" : "code"}
              label={t(recovery ? "signIn.recoveryCode" : "signIn.appCode")}
              labelTooltip={t(recovery ? "signIn.recoveryHelp" : "signIn.codeHelp")}
              type="text"
              htmlName={recovery ? "recovery-code" : "one-time-code"}
              autoComplete={recovery ? "off" : "one-time-code"}
              hasSpellCheck={false}
              isRequired
              isDisabled={busy}
              status={missingStatus("code")}
              value={code}
              onChange={setCode}
            />
          </FormLayout>
          {error && (
            <Notice status={throttled ? "warning" : "error"} announcement={throttled ? "status" : "alert"} title={error.title} />
          )}
          <Actions>
            <Button type="submit" variant={primary} label={t("signIn.setNewPassword")} isLoading={busy} />
            <Button variant="secondary" label={t(recovery ? "signIn.useAppCode" : "signIn.useRecoveryCode")}
              isDisabled={busy} onClick={() => {
                setRecovery(!recovery);
                setCode("");
                setError(null);
              }} />
            <BackLink label={t("signIn.backToSignIn")} isDisabled={busy} onClick={onSignIn} />
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}
