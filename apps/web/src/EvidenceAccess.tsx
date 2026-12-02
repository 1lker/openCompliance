import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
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

export function EvidenceSession({
  access,
  checkId,
  onEnd,
  showConnector = true,
}: {
  access: WorkspaceAccess;
  checkId?: string;
  onEnd: () => void;
  showConnector?: boolean;
}) {
  const [busy, setBusy] = useState<"export" | "signout">();
  const [error, setError] = useState("");
  const pending = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => pending.current?.abort(), []);

  async function run(action: "export" | "signout") {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(action);
    setError("");
    try {
      if (action === "signout") {
        await changeSession();
        if (!controller.signal.aborted) onEnd();
      } else if (checkId) {
        const blob = await exportCheck(checkId, access.workspaceId, controller.signal);
        if (controller.signal.aborted) return;
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "evidence.json";
        link.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError(action === "signout" ? "Could not sign out. Try again." : "Could not download this evidence.");
      }
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(undefined);
    }
  }

  return (
    <VStack gap={2}>
      <HStack gap={2} wrap="wrap" vAlign="center">
        {showConnector && access.role === "operator" && (
          <Button label="GitHub connection" href="/?view=github" variant="ghost" />
        )}
        {checkId && (
          <Button label="Download evidence" variant="secondary"
            isLoading={busy === "export"} isDisabled={busy !== undefined}
            onClick={() => void run("export")} />
        )}
        <Button label="Sign out" variant="ghost"
          isLoading={busy === "signout"} isDisabled={busy !== undefined}
          onClick={() => void run("signout")} />
      </HStack>
      {error && <Text as="p" role="alert">{error}</Text>}
    </VStack>
  );
}
