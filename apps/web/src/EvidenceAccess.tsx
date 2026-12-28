import { evidenceText } from "./evidence/messages";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, changeSession, loadSignInOptions, startSaml } from "./api";
import { NewPassword } from "./password-sign-in/NewPassword";
import { PasswordSignIn } from "./password-sign-in/PasswordSignIn";
import { ProviderSignIn } from "./password-sign-in/ProviderSignIn";
import { passkeysSupported } from "./password-sign-in/passkeys";
import { loadOwnSignInWays, NO_OWN_SIGN_IN_WAYS, type SignInProviderOption } from "./password-sign-in/transport";
import { BODY_LIMIT_1K } from "./shared/limits";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";
import { takeFilledFields } from "./shared/filledFields";
import { focusFirstInvalidNextFrame } from "./shared/formFocus";
import { useMissingInput } from "./ui/forms/useMissingInput";
import { Actions, ContentStack, PageFailure, Region } from "./ui/layout";
import { RegionSkeleton } from "./ui/states/PageSkeleton";
import { signInErrorNotice, type SignInErrorNotice } from "./workspace-session/signInError";
import { Notice } from "./ui/states";
import { codeFromInput } from "./workspace-session/signInLink";

export function EvidenceSignIn({
  onSuccess,
  showHeading = true,
  returnTo,
  invitationCode,
  resetCode,
  hostInstall = false,
}: {
  onSuccess: () => void;
  showHeading?: boolean;
  returnTo?: string;
  /** The code of the invitation or sign-in link the page was opened with. */
  invitationCode?: string;
  /** The code of the password reset link the page was opened with. */
  resetCode?: string;
  /** The one-step cloud install set the server up, so its commands are `sudo opencompliance ...`. */
  hostInstall?: boolean;
}) {
  const { t } = useTranslation();
  const [method, setMethod] = useState<"loading" | "unavailable" | "oidc" | "code">("loading");
  const [saml, setSaml] = useState(false);
  const [knownWorkspace, setKnownWorkspace] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  // A person who opened a sign-in link signs in with it; otherwise the password comes first where the server has it.
  // One who opened a reset link chooses the new password; that link is good for one answer.
  const [way, setWay] = useState<"password" | "link" | "reset" | "forgot">(
    resetCode ? "reset" : invitationCode ? "link" : "password",
  );
  const [passwordOffered, setPasswordOffered] = useState(false);
  const [passkeyOffered, setPasskeyOffered] = useState(false);
  const [resetOffered, setResetOffered] = useState(false);
  const [providers, setProviders] = useState<SignInProviderOption[]>([]);
  // The form shown took the place of one the person just left with a button, and takes the focus that button had.
  const [switched, setSwitched] = useState(false);
  const switchTo = (next: typeof way) => {
    setSwitched(true);
    setWay(next);
  };

  useEffect(() => {
    const controller = new AbortController();
    const signal = withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS);

    // Without an answer on the password, the link alone is offered: it always signs a member in.
    void Promise.all([loadSignInOptions(signal), loadOwnSignInWays(signal).catch(() => NO_OWN_SIGN_IN_WAYS)]).then(
      ([options, own]) => {
        if (controller.signal.aborted) return;
        setSaml(options.saml);
        setKnownWorkspace(options.workspaceId);
        setPasswordOffered(own.password);
        // A browser that cannot use a passkey is not offered one.
        setPasskeyOffered(own.passkey && passkeysSupported());
        setResetOffered(own.passwordReset);
        setProviders(own.providers);
        setMethod(options.oidc ? "oidc" : "code");
      },
      () => {
        if (!controller.signal.aborted) setMethod("unavailable");
      },
    );
    return () => controller.abort();
  }, [attempt]);

  const sectionLevel = showHeading ? 3 : 2;
  // A person who opened a reset link chooses the new password first.
  const providersShown = method === "code" && providers.length > 0 && !(way === "reset" && resetCode && passwordOffered);
  // A person who opened an invitation or sign-in link signs in with it, so that form's button leads.
  const linkLeads = !saml && way === "link" && Boolean(invitationCode);
  // One primary action on the page: SAML's, else the opened link's, else the first provider's, else the form's own.
  const formsSecondary = saml || (providersShown && !linkLeads);
  return (
    <ContentStack as={showHeading ? "section" : "div"}>
      {showHeading && <Heading level={2}>{t("headings.evidence")}</Heading>}
      {method === "loading" && <RegionSkeleton label={t("signIn.loading")} rows={2} />}
      {method === "unavailable" && (
        <PageFailure
          kind="load"
          title={t("signIn.loadError")}
          action={<Button variant="secondary" label={t("signIn.retry")} onClick={() => {
            setMethod("loading");
            setAttempt((previous) => previous + 1);
          }} />}
        />
      )}
      {saml && <SamlSignIn key={knownWorkspace} workspace={knownWorkspace} returnTo={returnTo} level={sectionLevel} />}
      {method === "oidc" && (
        <OidcSignIn headingLevel={sectionLevel} returnTo={returnTo} knownWorkspace={knownWorkspace}
          invitationCode={invitationCode} secondary={saml} />
      )}
      {providersShown && (
        <ProviderSignIn headingLevel={sectionLevel} providers={providers} returnTo={returnTo} secondary={saml || linkLeads} />
      )}
      {method === "code" && passwordOffered && way === "reset" && resetCode && (
        <NewPassword headingLevel={sectionLevel} token={resetCode} secondary={saml} onSuccess={onSuccess}
          onAskAgain={resetOffered ? () => switchTo("forgot") : undefined} onSignIn={() => switchTo("password")} />
      )}
      {method === "code" && passwordOffered && (way === "password" || way === "forgot") && (
        <PasswordSignIn key={way} headingLevel={sectionLevel} onSuccess={onSuccess} onUseLink={() => switchTo("link")}
          secondary={formsSecondary} passkey={passkeyOffered} reset={resetOffered} forgot={way === "forgot"} takesFocus={switched} />
      )}
      {method === "code" && !(passwordOffered && way !== "link") && (
        <AccessCodeSignIn headingLevel={sectionLevel} onSuccess={onSuccess} invitationCode={invitationCode} secondary={formsSecondary} hostInstall={hostInstall}
          onUsePassword={passwordOffered ? () => switchTo("password") : undefined} takesFocus={switched} />
      )}
    </ContentStack>
  );
}

function SamlSignIn({ workspace, returnTo, level }: { workspace: string | null; returnTo?: string; level: 2 | 3 }) {
  const { t } = useTranslation();
  const [workspaceId, setWorkspaceId] = useState(workspace ?? "");
  const [status, setStatus] = useState<"idle" | "busy" | "failed">("idle");
  const { showMissing, missingStatus } = useMissingInput(workspaceId.trim() ? null : ["workspace", t("signIn.required")]);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (status === "busy") return;
    if (showMissing) {
      showMissing();
      focusFirstInvalidNextFrame(event.currentTarget);
      return;
    }
    setStatus("busy");
    void startSaml({ workspaceId: workspaceId.trim(), returnTo }, withRequestTimeout()).catch(() => setStatus("failed"));
  }
  return (
    <Region title={t("signIn.workAccount")} level={level}>
      <form onSubmit={submit}>
        <ContentStack>
          {!workspace && (
            <FormLayout defaultOptionality="required">
              <TextInput label={t("signIn.id")} isRequired status={missingStatus("workspace")} value={workspaceId} onChange={setWorkspaceId} />
            </FormLayout>
          )}
          {status === "failed" && <Notice status="error" title={t("signIn.samlFailed")}
            description={t("signIn.samlRetry")} />}
          <Actions>
            <Button type="submit" label={t("signIn.continueSaml")} variant="primary" isLoading={status === "busy"} />
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}

function OidcSignIn({ headingLevel, returnTo, knownWorkspace, invitationCode, secondary }: {
  secondary: boolean;
  headingLevel: 2 | 3;
  returnTo?: string;
  /** The deployment's one workspace, which then need not be typed. */
  knownWorkspace: string | null;
  /** The code of the invitation link the page was opened with; it names the workspace. */
  invitationCode?: string;
}) {
  const { t } = useTranslation();
  const [workspaceId, setWorkspaceId] = useState("");
  const asksWorkspace = !invitationCode && !knownWorkspace;
  const { showMissing, missingStatus } = useMissingInput(asksWorkspace && !workspaceId.trim() ? ["workspace", t("signIn.required")] : null);
  const submittedWorkspace = invitationCode ? "" : knownWorkspace ?? workspaceId;
  const encodedReturnTo = returnTo
    && new URLSearchParams({ workspaceId: submittedWorkspace, returnTo }).toString().length <= BODY_LIMIT_1K
    ? returnTo
    : undefined;

  return (
    <Region title={t("signIn.sso")} level={headingLevel}>
      <form method="post" action="/api/oidc/start" onSubmit={(event) => {
        if (!showMissing) return;
        event.preventDefault();
        showMissing();
        focusFirstInvalidNextFrame(event.currentTarget);
      }}>
        {encodedReturnTo && <input type="hidden" name="returnTo" value={encodedReturnTo} />}
        {invitationCode && <input type="hidden" name="invitation" value={invitationCode} />}
        {!asksWorkspace && !invitationCode && <input type="hidden" name="workspaceId" value={submittedWorkspace} />}
        <ContentStack>
          <Text as="p" color="secondary">
            {invitationCode
              ? t("signIn.invite")
              : asksWorkspace
                ? t("signIn.workspace")
                : t("signIn.known")}
          </Text>
          {asksWorkspace && (
            <FormLayout defaultOptionality="required">
              <TextInput
                label={t("signIn.id")}
                htmlName="workspaceId"
                type="text"
                autoCapitalize="none"
                hasAutoCorrect={false}
                hasSpellCheck={false}
                isRequired
                status={missingStatus("workspace")}
                value={workspaceId}
                onChange={setWorkspaceId}
              />
            </FormLayout>
          )}
          <Actions>
            <Button type="submit" variant={secondary ? "secondary" : "primary"} label={t("signIn.continueSso")} />
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}

function AccessCodeSignIn({ headingLevel, onSuccess, invitationCode, secondary, hostInstall, onUsePassword, takesFocus }: {
  secondary: boolean;
  hostInstall: boolean;
  headingLevel: 2 | 3;
  onSuccess: () => void;
  invitationCode?: string;
  /** Shows the password form in this one's place, where the server signs members in with one. */
  onUsePassword?: () => void;
  /** The form takes the place of one the person just left, and takes the keyboard focus with it. */
  takesFocus: boolean;
}) {
  const { t } = useTranslation();
  const [code, setCode] = useState(invitationCode ?? "");
  const [fromLink, setFromLink] = useState(Boolean(invitationCode));
  const [error, setError] = useState<SignInErrorNotice | null>(null);
  const [busy, setBusy] = useState(false);
  // A sent form starts again: what the refusal emptied is not also named as missing.
  const [attempt, setAttempt] = useState(0);
  const submitting = useRef(false);
  const { showMissing, missingStatus } = useMissingInput(code.trim() ? null : ["code", t("signIn.blocked")], attempt);
  const throttled = error?.kind === "throttled";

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
    try {
      await changeSession(codeFromInput(code));
      setCode("");
      onSuccess();
    } catch (failure) {
      setCode("");
      setFromLink(false);
      setError(signInErrorNotice(failure));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Region title={t("signIn.link")} level={headingLevel}>
      <form onSubmitCapture={(event) => takeFilledFields(event, { "one-time-code": setCode })} onSubmit={(event) => void submit(event)}>
        <ContentStack>
          <Text as="p" color="secondary">
            {fromLink
              ? t("signIn.filled")
              : t("signIn.paste")}
          </Text>
          {/* The only administrator has nobody to ask for a link: the server prints one. */}
          {!fromLink && (
            <Text as="p" color="secondary">
              <Trans t={t} i18nKey="signIn.onlyAdministrator" components={{
                command: <Code>{t(hostInstall ? "signIn.hostCodeCommand" : "signIn.codeCommand")}</Code>,
              }} />
            </Text>
          )}
          <FormLayout defaultOptionality="required">
            <TextInput
              label={t("signIn.code")}
              type="password"
              htmlName="one-time-code"
              autoComplete="one-time-code"
              hasAutoFocus={takesFocus}
              isRequired
              isDisabled={busy}
              status={missingStatus("code")}
              value={code}
              onChange={setCode}
            />
          </FormLayout>
          {error && (
            <Notice
              status={throttled ? "warning" : "error"}
              announcement={throttled ? "status" : "alert"}
              title={error.title}
            />
          )}
          <Actions>
            <Button type="submit" variant={secondary ? "secondary" : "primary"} label={t("signIn.submit")} isLoading={busy} />
            {onUsePassword && <Button variant="secondary" label={t("signIn.usePassword")} isDisabled={busy} onClick={onUsePassword} />}
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}

export function useWorkspaceSignOut(onEnd: () => void, resetKey?: string) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | undefined>(undefined);

  useEffect(() => {
    pending.current?.abort();
    pending.current = undefined;
    setBusy(false);
    setError("");
  }, [resetKey]);

  useEffect(() => () => pending.current?.abort(), []);

  async function signOut() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      await changeSession();
      if (!controller.signal.aborted) onEnd();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError(evidenceText("evidence.couldNotSignOutTryAgain"));
      }
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return { busy, error, signOut };
}
