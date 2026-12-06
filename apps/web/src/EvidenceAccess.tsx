import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { ApiError, changeSession, downloadVerificationBundle, exportCheck, loadAuthentication, type WorkspaceAccess } from "./api";
import { Region } from "./ui/Region";

/** Same limit as `POST /api/oidc/start` (`DefaultBodyLimit::max(1024)` in `apps/api/src/lib.rs`). */
const OIDC_START_BODY_LIMIT = 1024;

export function EvidenceSignIn({
  onSuccess,
  showHeading = true,
  returnTo,
}: {
  onSuccess: () => void;
  showHeading?: boolean;
  returnTo?: string;
}) {
  const [method, setMethod] = useState<"loading" | "unavailable" | "oidc" | "code">("loading");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);

    void loadAuthentication(signal).then(
      (oidc) => {
        if (!controller.signal.aborted) setMethod(oidc ? "oidc" : "code");
      },
      () => {
        if (!controller.signal.aborted) setMethod("unavailable");
      },
    );
    return () => controller.abort();
  }, [attempt]);

  const sectionLevel = showHeading ? 3 : 2;
  return (
    <VStack as={showHeading ? "section" : "div"} className="evidence-sign-in" gap={4}>
      {showHeading && <Heading level={2}>Sign in to view evidence</Heading>}
      {method === "loading" && <Spinner label="Loading sign-in options" />}
      {method === "unavailable" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load sign-in options."
          endContent={(
            <Button label="Retry" onClick={() => {
              setMethod("loading");
              setAttempt((previous) => previous + 1);
            }} />
          )}
        />
      )}
      {method === "oidc" && <OidcSignIn headingLevel={sectionLevel} returnTo={returnTo} />}
      {method === "code" && <AccessCodeSignIn headingLevel={sectionLevel} onSuccess={onSuccess} />}
    </VStack>
  );
}

/**
 * One line above a sign-in form's submit while it cannot be pressed, saying what it needs. It sits with the submit,
 * as a form drawer's footer sets its reason, not between the submit and the field.
 */
function SignInBlocked({ id, children }: { id: string; children: string }) {
  return <Text id={id} type="supporting" color="secondary" role="status">{children}</Text>;
}

function OidcSignIn({ headingLevel, returnTo }: { headingLevel: 2 | 3; returnTo?: string }) {
  const [workspaceId, setWorkspaceId] = useState("");
  const blockedId = useId();
  const blocked = !workspaceId.trim();
  const encodedReturnTo = returnTo
    && new URLSearchParams({ workspaceId, returnTo }).toString().length <= OIDC_START_BODY_LIMIT
    ? returnTo
    : undefined;

  return (
    <Region title="Single sign-on" level={headingLevel}>
      <form method="post" action="/api/oidc/start">
        {encodedReturnTo && <input type="hidden" name="returnTo" value={encodedReturnTo} />}
        <VStack gap={4}>
          <Text as="p" color="secondary">
            This workspace signs in through your organization&apos;s identity provider. Enter the workspace ID your
            operator gave you, then sign in there with your work account.
          </Text>
          <FormLayout defaultOptionality="required">
            <TextInput
              label="Workspace ID"
              htmlName="workspaceId"
              type="text"
              autoCapitalize="none"
              hasAutoCorrect={false}
              hasSpellCheck={false}
              isRequired
              value={workspaceId}
              onChange={setWorkspaceId}
            />
          </FormLayout>
          <VStack gap={2}>
            {blocked && <SignInBlocked id={blockedId}>Enter the workspace ID to continue.</SignInBlocked>}
            <Button type="submit" variant="primary" label="Continue with SSO" isDisabled={blocked}
              aria-describedby={blocked ? blockedId : undefined} />
          </VStack>
        </VStack>
      </form>
    </Region>
  );
}

function AccessCodeSignIn({ headingLevel, onSuccess }: { headingLevel: 2 | 3; onSuccess: () => void }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const blockedId = useId();
  const blocked = !code.trim() && !busy;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      await changeSession(code.trim());
      setCode("");
      onSuccess();
    } catch (failure) {
      setCode("");
      setError(failure instanceof ApiError && failure.status === 401
        ? "This access code is invalid or expired. Ask your operator for a new one."
        : "Could not sign in. Try again.");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Region title="Sign in with a code" level={headingLevel}>
      <form onSubmit={(event) => void submit(event)}>
        <VStack gap={4}>
          <Text as="p" color="secondary">
            Operators of your workspace issue one-time access codes. Ask one of them for a code, then enter it here.
          </Text>
          <FormLayout defaultOptionality="required">
            <TextInput
              label="Access code"
              type="password"
              autoComplete="one-time-code"
              isRequired
              isDisabled={busy}
              value={code}
              onChange={setCode}
            />
          </FormLayout>
          {error && <Banner status="error" role="alert" title={error} />}
          <VStack gap={2}>
            {blocked && <SignInBlocked id={blockedId}>Enter your access code to sign in.</SignInBlocked>}
            <Button type="submit" variant="primary" label="Sign in" isLoading={busy} isDisabled={!code.trim()}
              aria-describedby={blocked ? blockedId : undefined} />
          </VStack>
        </VStack>
      </form>
    </Region>
  );
}

type ExportAction = "export" | "bundle";

const exportErrors: Record<ExportAction, string> = {
  export: "Could not download this evidence.",
  bundle: "Could not download this verification bundle.",
};

export function EvidenceExportAction({
  access,
  checkId,
  bundleAvailable,
  onEnd,
}: {
  access: WorkspaceAccess;
  checkId: string;
  bundleAvailable?: boolean;
  onEnd: () => void;
}) {
  const [busy, setBusy] = useState<ExportAction>();
  const [error, setError] = useState("");
  const pending = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => pending.current?.abort(), []);

  async function download(action: ExportAction) {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(action);
    setError("");
    try {
      const bundle = action === "bundle";
      const fetchArtifact = bundle ? downloadVerificationBundle : exportCheck;
      const blob = await fetchArtifact(checkId, access.workspaceId, controller.signal);
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = bundle ? "evidence-bundle.tar" : "evidence.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError(exportErrors[action]);
      }
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(undefined);
    }
  }

  return (
    <VStack gap={2} className="evidence-export-action">
      <HStack gap={2} wrap="wrap" vAlign="center" className="evidence-export-buttons">
        <Button
          label="Download evidence"
          variant="secondary"
          isLoading={busy === "export"}
          isDisabled={busy !== undefined}
          onClick={() => void download("export")}
        />
        {bundleAvailable && (
          <Button
            label="Download verification bundle"
            variant="secondary"
            isLoading={busy === "bundle"}
            isDisabled={busy !== undefined}
            onClick={() => void download("bundle")}
          />
        )}
      </HStack>
      {error && <Banner status="error" role="alert" title={error} />}
    </VStack>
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
        setError("Could not sign out. Try again.");
      }
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return { busy, error, signOut };
}

function SignOutGlyph() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" y1="12" x2="9" y2="12" />
    </svg>
  );
}

export function WorkspaceSignOut({
  busy,
  onSignOut,
  isCompact = false,
}: {
  busy: boolean;
  onSignOut: () => void;
  isCompact?: boolean;
}) {
  return (
    <div className="workspace-sign-out">
      <Button
        label="Sign out"
        variant="ghost"
        size="sm"
        width={isCompact ? undefined : "100%"}
        isIconOnly={isCompact}
        icon={<SignOutGlyph />}
        tooltip={isCompact ? "Sign out" : undefined}
        className={isCompact ? "workspace-rail-icon-button" : "workspace-rail-utility-button"}
        isLoading={busy}
        isDisabled={busy}
        onClick={onSignOut}
      />
    </div>
  );
}
