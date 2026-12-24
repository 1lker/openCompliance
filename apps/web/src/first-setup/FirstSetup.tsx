import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState, type FormEvent } from "react";
import { ApiError } from "../shared/apiError";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { Actions, ContentStack } from "../ui/layout";
import { createFirstAdministrator, type FirstAdministrator } from "./transport";

type SetupFailure = { title: string; description?: string };

function setupFailure(failure: unknown): SetupFailure {
  if (failure instanceof ApiError && failure.status === 404) {
    return {
      title: "setup.expired",
      description: "setup.superseded",
    };
  }
  if (failure instanceof ApiError && failure.status === 400) {
    return { title: "setup.check" };
  }
  return { title: "setup.failed" };
}

/**
 * The first screen of a new deployment: whoever opens the setup link the server printed names the
 * workspace and themselves, and becomes its first administrator.
 */
export default function FirstSetup({ setupCode, hostInstall, onCreated }: {
  /** The code of the setup link the page was opened with. */
  setupCode?: string;
  /** The one-step cloud install set the server up: name its commands, not the Docker Compose ones. */
  hostInstall: boolean;
  onCreated: (administrator: FirstAdministrator) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [workspaceName, setWorkspaceName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [failure, setFailure] = useState<SetupFailure | null>(null);
  const [busy, setBusy] = useState(false);
  const [nameMissing, setNameMissing] = useState(false);
  // The email is what the password belongs to, and nobody can add it to a member later.
  const [emailMissing, setEmailMissing] = useState(false);
  const submitting = useRef(false);

  if (!setupCode) {
    return (
      <ContentStack>
        <Text as="p" color="secondary">
          {t("setup.missing")}
        </Text>
        <Text as="p" color="secondary">
          <Trans ns="workspace-admin" i18nKey="setup.commands" components={{
            logs: <Code>{t(hostInstall ? "setup.hostLogs" : "setup.logs")}</Code>,
            create: <Code>{t(hostInstall ? "setup.hostCreateLink" : "setup.createLink")}</Code>,
          }} />
        </Text>
      </ContentStack>
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current || !setupCode) return;
    if (!displayName.trim()) {
      setNameMissing(true);
      focusFirstInvalidNextFrame(event.currentTarget);
      return;
    }
    if (!contactEmail.trim()) {
      setEmailMissing(true);
      focusFirstInvalidNextFrame(event.currentTarget);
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
        contactEmail: contactEmail.trim(),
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
          {t("setup.intro")}
        </Text>
        <FormLayout defaultOptionality="required">
          <TextInput label={t("setup.workspace")} value={workspaceName} onChange={setWorkspaceName} isOptional
            isDisabled={busy} autoComplete="organization" />
          <TextInput label={t("setup.name")} value={displayName} isRequired hasAutoFocus isDisabled={busy} autoComplete="name"
            onChange={(value) => { setDisplayName(value); setNameMissing(false); }}
            status={nameMissing ? { type: "error", message: t("setup.required") } : undefined} />
          <TextInput label={t("setup.email")} description={t("setup.emailHelp")} type="email" value={contactEmail} isRequired
            onChange={(value) => { setContactEmail(value); setEmailMissing(false); }}
            status={emailMissing ? { type: "error", message: t("setup.emailRequired") } : undefined}
            isDisabled={busy} autoComplete="email" inputMode="email" />
        </FormLayout>
        {failure && <Banner status="error" role="alert" title={t(failure.title)} description={failure.description ? t(failure.description) : undefined} />}
        <Actions>
          <Button type="submit" variant="primary" label={t("setup.create")} isLoading={busy} />
        </Actions>
      </ContentStack>
    </form>
  );
}
