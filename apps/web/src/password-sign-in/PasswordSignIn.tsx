import { BackLink } from "../ui/layout/BackLink";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../shared/apiError";
import { Actions, ContentStack, Region, TightStack } from "../ui/layout";
import { Notice } from "../ui/states";
import { SignInBlocked } from "../workspace-session/SignInBlocked";
import { signInErrorNotice, type SignInErrorNotice } from "../workspace-session/signInError";
import { PasskeyDismissed, signInWithPasskey } from "./passkeys";
import { finishPasswordSignIn, requestPasswordReset, signInWithPassword } from "./transport";

type Step = "password" | "code" | "recovery" | "forgot" | "sent";

/**
 * A wrong password, code or email reads the same from the server; the text names what was just typed. Any other
 * refusal (a company that signs in another way, an access that ended) is not about what was typed, and says so.
 */
function failureNotice(failure: unknown, wrong: string, refused: string, unreadable: string): SignInErrorNotice {
  if (failure instanceof ApiError && failure.status === 401) {
    return { kind: "error", title: failure.code === "credentials_invalid" ? wrong : refused };
  }
  if (failure instanceof ApiError && failure.code === "authenticator_unreadable") return { kind: "error", title: unreadable };
  return signInErrorNotice(failure);
}

/**
 * Sign-in with the member's own password, then the required second step: a code from their authenticator app
 * or one of their recovery codes. The password alone opens no session, so the form stays on this page until the
 * second step is accepted. Nothing typed here is kept after it is sent. A passkey signs in from the same form in
 * one step: the device finds it and checks who is holding it, so no email, password or code is typed. Where the
 * server can send email, a member who forgot the password asks here for a reset link; the page says the same
 * whether the email is a member's or not.
 */
export function PasswordSignIn({ headingLevel, onSuccess, onUseLink, secondary, passkey, reset, forgot = false, takesFocus = false }: {
  headingLevel: 2 | 3;
  onSuccess: () => void;
  /** Shows the sign-in link form in this one's place. */
  onUseLink: () => void;
  /** Another way to sign in holds the page's one primary button. */
  secondary: boolean;
  /** The server signs in with passkeys and this browser can use one. */
  passkey: boolean;
  /** The server emails a reset link for a forgotten password. */
  reset: boolean;
  /** Opens on asking for a reset link, for a person whose link no longer works. */
  forgot?: boolean;
  /** The form takes the place of one the person just left, and takes the keyboard focus with it. */
  takesFocus?: boolean;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState<Step>(forgot && reset ? "forgot" : "password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<SignInErrorNotice | null>(null);
  const [busy, setBusy] = useState(false);
  // The device's own prompt is open, or its answer is on the way.
  const [askingDevice, setAskingDevice] = useState(false);
  // Coming back from the second step, the form takes the focus the pressed button had.
  const [returned, setReturned] = useState(takesFocus);
  const submitting = useRef(false);
  const blockedId = useId();
  const throttled = error?.kind === "throttled";
  // Once the link is asked for, the form is gone; the one button left takes the focus it had.
  const sentAction = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (step === "sent") sentAction.current?.focus();
  }, [step]);

  async function run(work: () => Promise<void>, wrong: string, refused = t("signIn.passwordRefused"), failed?: string) {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (failure) {
      const notice = failureNotice(failure, wrong, refused, t("signIn.authenticatorUnreadable"));
      setError(failed && notice.kind === "error" ? { kind: "error", title: failed } : notice);
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  function submitPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void run(async () => {
      try {
        await signInWithPassword({ email: email.trim(), password });
        setStep("code");
      } finally {
        setPassword("");
      }
    }, t("signIn.wrongPassword"));
  }

  function submitPasskey() {
    void run(async () => {
      setAskingDevice(true);
      try {
        await signInWithPasskey();
        onSuccess();
      } catch (failure) {
        // A prompt that was closed, and a device that holds no passkey for this site, end the same way in the
        // browser. Neither is a refused sign-in, and the page still says that nothing happened.
        if (!(failure instanceof PasskeyDismissed)) throw failure;
        setError({ kind: "error", title: t("signIn.passkeyNotUsed") });
      } finally {
        setAskingDevice(false);
      }
    }, t("signIn.wrongPasskey"), t("signIn.passkeyRefused"));
  }

  function submitCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const typed = code.trim();
    void run(async () => {
      try {
        await finishPasswordSignIn(step === "recovery" ? { recoveryCode: typed } : { code: typed });
        onSuccess();
      } finally {
        setCode("");
      }
    }, t(step === "recovery" ? "signIn.wrongRecoveryCode" : "signIn.wrongCode"));
  }

  function submitForgot(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const failed = t("signIn.resetFailed");
    void run(async () => {
      await requestPasswordReset({ email: email.trim() });
      setStep("sent");
    }, failed, failed, failed);
  }

  function show(next: Step) {
    // A password typed before asking for a reset link is not kept.
    if (next === "forgot") setPassword("");
    setReturned(next === "password");
    setStep(next);
    setCode("");
    setError(null);
  }

  const notice = error && (
    <Notice
      status={throttled ? "warning" : "error"}
      announcement={throttled ? "status" : "alert"}
      title={error.title}
    />
  );

  const primary = secondary ? "secondary" : "primary";

  if (step === "password") {
    const blocked = (!email.trim() || !password) && !busy && !throttled;
    return (
      <Region title={t("signIn.withPassword")} level={headingLevel}>
        <form onSubmit={submitPassword}>
          <ContentStack>
            <FormLayout defaultOptionality="required">
              <TextInput
                label={t("signIn.email")}
                type="email"
                htmlName="email"
                autoComplete="username"
                hasSpellCheck={false}
                hasAutoFocus={returned && !email}
                isRequired
                isDisabled={busy}
                value={email}
                onChange={setEmail}
              />
              <TextInput
                label={t("signIn.password")}
                type="password"
                htmlName="password"
                autoComplete="current-password"
                hasAutoFocus={returned && Boolean(email)}
                isRequired
                isDisabled={busy}
                value={password}
                onChange={setPassword}
              />
            </FormLayout>
            {notice}
            <TightStack>
              {blocked && <SignInBlocked id={blockedId}>{t("signIn.passwordBlocked")}</SignInBlocked>}
              <Actions>
                <Button type="submit" variant={primary} label={t("signIn.continue")} isLoading={busy && !askingDevice}
                  isDisabled={!email.trim() || !password || askingDevice} aria-describedby={blocked ? blockedId : undefined} />
                {passkey && (
                  <Button variant="secondary" label={t("signIn.usePasskey")} isLoading={askingDevice}
                    isDisabled={busy && !askingDevice} onClick={submitPasskey} />
                )}
                <Button variant="secondary" label={t("signIn.useLink")} isDisabled={busy} onClick={onUseLink} />
                {reset && (
                  <Button variant="ghost" label={t("signIn.forgotPassword")} isDisabled={busy} onClick={() => show("forgot")} />
                )}
              </Actions>
            </TightStack>
          </ContentStack>
        </form>
      </Region>
    );
  }

  if (step === "sent") {
    return (
      <Region title={t("signIn.resetTitle")} level={headingLevel}>
        <ContentStack>
          <Notice status="info" title={t("signIn.resetSent", { email: email.trim() })} description={t("signIn.resetSentNext")} />
          <Actions>
            <BackLink ref={sentAction} label={t("signIn.backToSignIn")} onClick={() => show("password")} />
          </Actions>
        </ContentStack>
      </Region>
    );
  }

  if (step === "forgot") {
    const blocked = !email.trim() && !busy && !throttled;
    return (
      <Region title={t("signIn.resetTitle")} level={headingLevel}>
        <form onSubmit={submitForgot}>
          <ContentStack>
            <Text as="p" color="secondary">{t("signIn.resetHelp")}</Text>
            <FormLayout defaultOptionality="required">
              <TextInput
                label={t("signIn.email")}
                type="email"
                htmlName="email"
                autoComplete="username"
                hasSpellCheck={false}
                hasAutoFocus
                isRequired
                isDisabled={busy}
                value={email}
                onChange={setEmail}
              />
            </FormLayout>
            {notice}
            <TightStack>
              {blocked && <SignInBlocked id={blockedId}>{t("signIn.resetBlocked")}</SignInBlocked>}
              <Actions>
                <Button type="submit" variant={primary} label={t("signIn.sendResetLink")} isLoading={busy}
                  isDisabled={!email.trim()} aria-describedby={blocked ? blockedId : undefined} />
                <BackLink label={t("signIn.backToSignIn")} isDisabled={busy} onClick={() => show("password")} />
              </Actions>
            </TightStack>
          </ContentStack>
        </form>
      </Region>
    );
  }

  const recovery = step === "recovery";
  const blocked = !code.trim() && !busy && !throttled;
  return (
    <Region title={t(recovery ? "signIn.recoveryStep" : "signIn.codeStep")} level={headingLevel}>
      <form onSubmit={submitCode}>
        <ContentStack>
          <Text as="p" color="secondary">{t(recovery ? "signIn.recoveryHelp" : "signIn.codeHelp")}</Text>
          <FormLayout defaultOptionality="required">
            <TextInput
              key={step}
              label={t(recovery ? "signIn.recoveryCode" : "signIn.appCode")}
              type="text"
              htmlName={recovery ? "recovery-code" : "one-time-code"}
              autoComplete={recovery ? "off" : "one-time-code"}
              hasSpellCheck={false}
              hasAutoFocus
              isRequired
              isDisabled={busy}
              value={code}
              onChange={setCode}
            />
          </FormLayout>
          {notice}
          <TightStack>
            {blocked && <SignInBlocked id={blockedId}>{t("signIn.codeBlocked")}</SignInBlocked>}
            <Actions>
              <Button type="submit" variant={primary} label={t("signIn.submit")} isLoading={busy} isDisabled={!code.trim()}
                aria-describedby={blocked ? blockedId : undefined} />
              <Button variant="secondary" label={t(recovery ? "signIn.useAppCode" : "signIn.useRecoveryCode")}
                isDisabled={busy} onClick={() => show(recovery ? "code" : "recovery")} />
              <BackLink label={t("signIn.startAgain")} isDisabled={busy} onClick={() => show("password")} />
            </Actions>
          </TightStack>
        </ContentStack>
      </form>
    </Region>
  );
}
