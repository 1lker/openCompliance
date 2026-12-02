import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, changeSession, downloadVerificationBundle, exportCheck, loadAuthentication, type WorkspaceAccess } from "./api";

export function EvidenceSignIn({ onSuccess }: { onSuccess: () => void }) {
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
    <VStack as="section" className="evidence-sign-in" gap={4}>
      <Heading level={2}>Sign in to view evidence</Heading>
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

type SessionAction = "export" | "bundle" | "signout";

const sessionErrors: Record<SessionAction, string> = {
  export: "Could not download this evidence.",
  bundle: "Could not download this verification bundle.",
  signout: "Could not sign out. Try again.",
};

export function EvidenceSession({
  access,
  checkId,
  bundleAvailable,
  onEnd,
}: {
  access: WorkspaceAccess;
  checkId?: string;
  bundleAvailable?: boolean;
  onEnd: () => void;
}) {
  const [busy, setBusy] = useState<SessionAction>();
  const [error, setError] = useState("");
  const pending = useRef(false);
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  async function run(action: SessionAction) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(action);
    setError("");
    try {
      if (action === "signout") {
        await changeSession();
        if (!signal.aborted) onEnd();
      } else if (checkId) {
        const bundle = action === "bundle";
        const download = bundle ? downloadVerificationBundle : exportCheck;
        const blob = await download(checkId, access.workspaceId, signal);
        if (signal.aborted) return;
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = bundle ? "evidence-bundle.tar" : "evidence.json";
        link.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError(sessionErrors[action]);
      }
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(undefined);
    }
  }

  return (
    <VStack gap={2}>
      <HStack gap={3} wrap="wrap" justify="between" vAlign="center">
        <Text>Workspace <bdi>{access.workspaceId}</bdi> · {access.role === "operator" ? "Operator" : "Reviewer"}</Text>
        <HStack gap={2} wrap="wrap">
          {access.role === "operator" && (
            <Button label="GitHub connection" href="/?view=github" variant="ghost" />
          )}
          {checkId && (
            <Button label="Download evidence" variant="secondary"
              isLoading={busy === "export"} isDisabled={busy !== undefined}
              onClick={() => void run("export")} />
          )}
          {checkId && bundleAvailable && (
            <Button label="Download verification bundle" variant="secondary"
              isLoading={busy === "bundle"} isDisabled={busy !== undefined}
              onClick={() => void run("bundle")} />
          )}
          <Button label="Sign out" variant="ghost"
            isLoading={busy === "signout"} isDisabled={busy !== undefined}
            onClick={() => void run("signout")} />
        </HStack>
      </HStack>
      {error && <Text as="p" role="alert">{error}</Text>}
    </VStack>
  );
}
