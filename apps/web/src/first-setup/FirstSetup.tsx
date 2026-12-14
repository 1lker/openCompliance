import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState, type FormEvent } from "react";
import { ApiError } from "../shared/apiError";
import { Actions, ContentStack } from "../ui/layout";
import { createFirstAdministrator, type FirstAdministrator } from "./transport";

type SetupFailure = { title: string; description?: string };

function setupFailure(failure: unknown): SetupFailure {
  if (failure instanceof ApiError && failure.status === 404) {
    return {
      title: "This setup link no longer works",
      description: "A newer link replaced it, or setup is already done.",
    };
  }
  if (failure instanceof ApiError && failure.status === 400) {
    return { title: "Check your name and email, then try again." };
  }
  return { title: "Could not create the administrator. Try again." };
}

/**
 * The first screen of a new deployment: whoever opens the setup link the server printed names the
 * workspace and themselves, and becomes its first administrator.
 */
export default function FirstSetup({ setupCode, onCreated }: {
  /** The code of the setup link the page was opened with. */
  setupCode?: string;
  onCreated: (administrator: FirstAdministrator) => void;
}) {
  const [workspaceName, setWorkspaceName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [failure, setFailure] = useState<SetupFailure | null>(null);
  const [busy, setBusy] = useState(false);
  const [nameMissing, setNameMissing] = useState(false);
  const submitting = useRef(false);

  if (!setupCode) {
    return (
      <ContentStack>
        <Text as="p" color="secondary">
          This deployment has no administrator yet. Open the setup link the server printed when it started; it
          creates the first one.
        </Text>
        <Text as="p" color="secondary">
          Find it with <Code>docker compose logs app</Code>, or print a new one
          with <Code>docker compose exec app open-compliance-api setup-link</Code>.
        </Text>
      </ContentStack>
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current || !setupCode) return;
    if (!displayName.trim()) {
      setNameMissing(true);
      return;
    }
    submitting.current = true;
    setBusy(true);
    setFailure(null);
    try {
      onCreated(await createFirstAdministrator({
        setupCode,
        workspaceName: workspaceName.trim() || undefined,
        displayName: displayName.trim(),
        contactEmail: contactEmail.trim() || undefined,
      }));
    } catch (error) {
      setFailure(setupFailure(error));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <ContentStack>
        <Text as="p" color="secondary">
          Name your workspace and yourself. You become its first administrator and invite everyone else from Members.
        </Text>
        <FormLayout defaultOptionality="required">
          <TextInput label="Workspace name" value={workspaceName} onChange={setWorkspaceName} isOptional
            isDisabled={busy} autoComplete="organization" description="Usually your company's name." />
          <TextInput label="Your name" value={displayName} isRequired hasAutoFocus isDisabled={busy} autoComplete="name"
            onChange={(value) => { setDisplayName(value); setNameMissing(false); }}
            status={nameMissing ? { type: "error", message: "Enter your name." } : undefined} />
          <TextInput label="Work email" type="email" value={contactEmail} onChange={setContactEmail} isOptional
            isDisabled={busy} autoComplete="email" inputMode="email" />
        </FormLayout>
        {failure && <Banner status="error" role="alert" title={failure.title} description={failure.description} />}
        <Actions>
          <Button type="submit" variant="primary" label="Create administrator" isLoading={busy} />
        </Actions>
      </ContentStack>
    </form>
  );
}
