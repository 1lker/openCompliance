import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Actions, ContentStack, Region } from "../ui/layout";
import { Notice } from "../ui/states";
import { signInErrorNotice, type SignInErrorNotice } from "../workspace-session/signInError";
import { finishPasswordSignIn, signInWithPassword } from "./transport";

type Step = "password" | "code" | "recovery";

/** A wrong password, code or email reads the same from the server; the text names what was just typed. */
function failureNotice(failure: unknown, wrong: string): SignInErrorNotice {
  return failure instanceof ApiError && failure.status === 401 && failure.code === "credentials_invalid"
    ? { kind: "error", title: wrong }
    : signInErrorNotice(failure);
}

/**
 * Sign-in with the member's own password, then the required second step: a code from their authenticator app
 * or one of their recovery codes. The password alone opens no session, so the form stays on this page until the
 * second step is accepted. Nothing typed here is kept after it is sent.
 */
export function PasswordSignIn({ headingLevel, onSuccess, onUseLink }: {
  headingLevel: 2 | 3;
  onSuccess: () => void;
  /** Shows the sign-in link form in this one's place. */
  onUseLink: () => void;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState<Step>("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<SignInErrorNotice | null>(null);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function run(work: () => Promise<void>, wrong: string) {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (failure) {
      setError(failureNotice(failure, wrong));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  function submitPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void run(async () => {
      try {
        await signInWithPassword({ email: email.trim(), password }, withRequestTimeout());
        setStep("code");
      } finally {
        setPassword("");
      }
    }, t("signIn.wrongPassword"));
  }

  function submitCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const typed = code.trim();
    void run(async () => {
      try {
        await finishPasswordSignIn(step === "recovery" ? { recoveryCode: typed } : { code: typed }, withRequestTimeout());
        onSuccess();
      } finally {
        setCode("");
      }
    }, t(step === "recovery" ? "signIn.wrongRecoveryCode" : "signIn.wrongCode"));
  }

  function show(next: Step) {
    setStep(next);
    setCode("");
    setError(null);
  }

  const notice = error && (
    <Notice
      status={error.kind === "throttled" ? "warning" : "error"}
      announcement={error.kind === "throttled" ? "status" : "alert"}
      title={error.title}
    />
  );

  if (step === "password") {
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
                isRequired
                isDisabled={busy}
                value={password}
                onChange={setPassword}
              />
            </FormLayout>
            {notice}
            <Actions>
              <Button type="submit" variant="primary" label={t("signIn.continue")} isLoading={busy}
                isDisabled={!email.trim() || !password} />
              <Button variant="secondary" label={t("signIn.useLink")} isDisabled={busy} onClick={onUseLink} />
            </Actions>
          </ContentStack>
        </form>
      </Region>
    );
  }

  const recovery = step === "recovery";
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
          <Actions>
            <Button type="submit" variant="primary" label={t("signIn.submit")} isLoading={busy} isDisabled={!code.trim()} />
            <Button variant="secondary" label={t(recovery ? "signIn.useAppCode" : "signIn.useRecoveryCode")}
              isDisabled={busy} onClick={() => show(recovery ? "code" : "recovery")} />
            <Button variant="secondary" label={t("signIn.startAgain")} isDisabled={busy} onClick={() => show("password")} />
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}
