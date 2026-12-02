import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState, type FormEvent } from "react";
import { ApiError, changeSession, exportCheck, type WorkspaceAccess } from "./api";

export function EvidenceSignIn({ onSuccess }: { onSuccess: () => void }) {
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
    <form className="evidence-sign-in" onSubmit={(event) => void submit(event)}>
      <VStack gap={4}>
        <Heading level={2}>Sign in to view evidence</Heading>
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
}: {
  access: WorkspaceAccess;
  checkId?: string;
  onEnd: () => void;
}) {
  const [busy, setBusy] = useState<"export" | "signout">();
  const [error, setError] = useState("");
  const pending = useRef(false);

  async function run(action: "export" | "signout") {
    if (pending.current) return;
    pending.current = true;
    setBusy(action);
    setError("");
    try {
      if (action === "signout") {
        await changeSession();
        onEnd();
      } else if (checkId) {
        const blob = await exportCheck(checkId, access.workspaceId);
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "evidence.json";
        link.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) {
        onEnd();
      } else {
        setError(action === "signout" ? "Could not sign out. Try again." : "Could not download this evidence.");
      }
    } finally {
      pending.current = false;
      setBusy(undefined);
    }
  }

  return (
    <VStack gap={2}>
      <HStack gap={3} wrap="wrap" justify="between" vAlign="center">
        <Text>Workspace <bdi>{access.workspaceId}</bdi> · {access.role === "operator" ? "Operator" : "Reviewer"}</Text>
        <HStack gap={2} wrap="wrap">
          {checkId && (
            <Button label="Download evidence" variant="secondary"
              isLoading={busy === "export"} isDisabled={busy !== undefined}
              onClick={() => void run("export")} />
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
