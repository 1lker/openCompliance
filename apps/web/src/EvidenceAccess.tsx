import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, changeSession, exportCheck, loadAuthentication, type WorkspaceAccess } from "./api";

export function EvidenceSignIn({
  onSuccess,
  showHeading = true,
}: {
  onSuccess: () => void;
  showHeading?: boolean;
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

  return (
    <VStack as={showHeading ? "section" : "div"} className="evidence-sign-in" gap={4}>
      {showHeading && <Heading level={2}>Sign in to view evidence</Heading>}
      {method === "loading" && <Spinner label="Loading sign-in options" />}
      {method === "unavailable" && (
        <>
          <Text as="p" role="alert">Could not load sign-in options.</Text>
          <Button label="Retry" onClick={() => {
            setMethod("loading");
            setAttempt((previous) => previous + 1);
          }} />
        </>
      )}
      {method === "oidc" && <OidcSignIn />}
      {method === "code" && <AccessCodeSignIn onSuccess={onSuccess} />}
    </VStack>
  );
}

function OidcSignIn() {
  const [workspaceId, setWorkspaceId] = useState("");

  return (
    <form method="post" action="/api/oidc/start">
      <VStack gap={4}>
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
        <Button type="submit" label="Continue with SSO" isDisabled={!workspaceId.trim()} />
      </VStack>
    </form>
  );
}

function AccessCodeSignIn({ onSuccess }: { onSuccess: () => void }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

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
    <form onSubmit={(event) => void submit(event)}>
      <VStack gap={4}>
        <Text as="p" color="secondary">Enter the one-time code issued by your workspace operator.</Text>
        <TextInput
          label="Access code"
          type="password"
          autoComplete="one-time-code"
          isRequired
          isDisabled={busy}
          value={code}
          onChange={setCode}
        />
        {error && <Text as="p" role="alert">{error}</Text>}
        <Button type="submit" label="Sign in" isLoading={busy} isDisabled={!code.trim()} />
      </VStack>
    </form>
  );
}

export function EvidenceExportAction({
  access,
  checkId,
  onEnd,
}: {
  access: WorkspaceAccess;
  checkId: string;
  onEnd: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => pending.current?.abort(), []);

  async function downloadEvidence() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      const blob = await exportCheck(checkId, access.workspaceId, controller.signal);
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "evidence.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError("Could not download this evidence.");
      }
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <VStack gap={2} className="evidence-export-action">
      <Button
        label="Download evidence"
        variant="secondary"
        isLoading={busy}
        isDisabled={busy}
        onClick={() => void downloadEvidence()}
      />
      {error && <Text as="p" role="alert" type="supporting" className="workspace-action-error">{error}</Text>}
    </VStack>
  );
}

export function WorkspaceSignOut({
  onEnd,
  isCompact = false,
}: {
  onEnd: () => void;
  isCompact?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | undefined>(undefined);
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

  return (
    <VStack gap={2} className="workspace-sign-out">
      <Button
        label="Sign out"
        variant="ghost"
        size="sm"
        width={isCompact ? undefined : "100%"}
        isIconOnly={isCompact}
        icon={isCompact ? <Icon icon="externalLink" size="sm" /> : undefined}
        tooltip={isCompact ? "Sign out" : undefined}
        className={isCompact ? "workspace-rail-icon-button" : "workspace-rail-utility-button"}
        isLoading={busy}
        isDisabled={busy}
        onClick={() => void signOut()}
      />
      {error && !isCompact && <Text as="p" role="alert" type="supporting" className="workspace-action-error">{error}</Text>}
    </VStack>
  );
}
