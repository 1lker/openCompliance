import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, PageHeaderActions, SecretCard, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import {
  convertManifest,
  githubAppInstallUrl,
  manifestReturn,
  startAppCreation,
  validOwner,
  type CreatedApp,
} from "./appManifest";
import type { RepositoryScope } from "./repositories";

const DEFAULT_NAME = "Open Compliance";

/**
 * The App's details and private key, shown once, with the settings the server administrator sets. Closing
 * before the key is downloaded or copied asks first, because the key cannot be shown again.
 */
function CreatedAppDrawer({ app, workspaceId, onClose }: { app: CreatedApp; workspaceId: string; onClose: () => void }) {
  const keyFile = `${app.slug}.private-key.pem`;
  const [saved, setSaved] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const { copy, isCopied } = useClipboard({ announce: "Copied private key" });
  function download() {
    const url = URL.createObjectURL(new Blob([app.privateKey], { type: "application/x-pem-file" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = keyFile;
    link.click();
    URL.revokeObjectURL(url);
    setSaved(true);
  }
  function copyKey() {
    void copy(app.privateKey).then((copied) => { if (copied) setSaved(true); });
  }
  const installHref = githubAppInstallUrl(app.htmlUrl);
  return (
    <>
      <InfoDrawer
        title="GitHub App created"
        mark={{ kind: "connector", id: "github" }}
        subtitle={app.name}
        isOpen
        onClose={() => (saved ? onClose() : setConfirming(true))}
        footer={installHref ? <Button label="Install the App" variant="primary" href={installHref} /> : undefined}
      >
        <ContentStack>
          <Banner
            status="warning"
            title="Save the private key now"
            description="Open Compliance does not keep it, and this panel shows it only once. GitHub can generate a new key on the App's settings page."
          />
          <SecretCard>
            <Facts placement="peek">
              <MetadataListItem label="App ID"><Identifier value={app.appId} label="App ID" /></MetadataListItem>
              {app.owner && <MetadataListItem label="Owner"><Code size="inherit">{app.owner}</Code></MetadataListItem>}
              <MetadataListItem label="Private key">
                <Actions>
                  <Button label="Download key" variant="secondary" onClick={download} />
                  <Button
                    label={isCopied ? "Key copied" : "Copy key"}
                    variant="secondary"
                    onClick={copyKey}
                    icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
                  />
                </Actions>
              </MetadataListItem>
            </Facts>
          </SecretCard>
        </ContentStack>
        <PeekBlock title="Next steps">
          <TightStack>
            <Text as="p">1. Put the key file on the server, readable only by the app, and set:</Text>
            <Text as="p"><Code size="inherit">OPEN_COMPLIANCE_GITHUB_APP_ID={app.appId}</Code></Text>
            <Text as="p"><Code size="inherit">OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE=/run/secrets/{keyFile}</Code></Text>
            <Text as="p">2. Install the App on the repositories in scope and set <Code size="inherit">OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID</Code> to the number at the end of the installation page address, and <Code size="inherit">OPEN_COMPLIANCE_GITHUB_WORKSPACE</Code> to this workspace:</Text>
            <Identifier value={workspaceId} label="workspace ID" />
            <Text as="p">3. Restart the app, then verify and select repositories on this screen.</Text>
          </TightStack>
        </PeekBlock>
      </InfoDrawer>
      <OverlayPresence value={confirming}>
        <ConfirmDialog
          onClose={() => setConfirming(false)}
          title="Close without the key?"
          description="The private key is not saved anywhere, and this panel cannot show it again."
          actionLabel="Close without key"
          onConfirm={() => {
            setConfirming(false);
            onClose();
          }}
        />
      </OverlayPresence>
    </>
  );
}

/**
 * Creates the installation's GitHub App in one step from the shipped manifest: read-only permissions, no webhook.
 * GitHub returns here with a one-time code, which the server exchanges for the App ID and private key.
 */
export function useCreateGitHubApp(
  scope: RepositoryScope,
  onAccessFailure: (failure: unknown) => boolean,
) {
  const [editing, setEditing] = useState(false);
  const [owner, setOwner] = useState("");
  const [name, setName] = useState(DEFAULT_NAME);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [created, setCreated] = useState<CreatedApp>();
  const [returnFailure, setReturnFailure] = useState<string>();
  const handled = useRef(false);
  const accessFailure = useRef(onAccessFailure);
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const returnSearch = useRef(search);
  const navigate = useRef(onNavigateSearch);

  useEffect(() => {
    accessFailure.current = onAccessFailure;
    navigate.current = onNavigateSearch;
  });

  useEffect(() => {
    if (handled.current) return;
    handled.current = true;
    const { returned, rest } = manifestReturn(returnSearch.current);
    if (!returned) return;
    navigate.current(rest, { replace: true, settled: true });
    if ("mismatch" in returned) {
      setReturnFailure("GitHub returned to a different browser session. Create the App again from this browser.");
      return;
    }
    const controller = new AbortController();
    convertManifest(scope, returned.code, controller.signal).then(setCreated, (failure: unknown) => {
      if (controller.signal.aborted || accessFailure.current(failure)) return;
      setReturnFailure("GitHub did not accept the code. It works once and expires after an hour; create the App again.");
    });
  }, [scope]);

  const trimmedOwner = owner.trim();
  const trimmedName = name.trim();
  const missing = !validOwner(trimmedOwner)
    ? "Enter the organization as it appears in its GitHub address."
    : trimmedName === "" ? "Enter a name for the App." : undefined;

  /** Closing the drawer leaves nothing behind: it opens again as it did the first time. */
  function close() {
    setEditing(false);
    setOwner("");
    setName(DEFAULT_NAME);
    setError(undefined);
  }

  async function submit() {
    setBusy(true);
    setError(undefined);
    try {
      await startAppCreation(trimmedOwner, trimmedName, withRequestTimeout());
    } catch (failure) {
      if (!onAccessFailure(failure)) setError("Could not read the App manifest. Try again.");
      setBusy(false);
    }
  }

  const action = <Button label="Create GitHub App" variant="primary" onClick={() => setEditing(true)} />;
  const notice = returnFailure ? <Banner status="error" role="alert" title={returnFailure} /> : undefined;
  const overlays = (
    <>
      <OverlayPresence value={editing}>
        <FormDrawer title="Create GitHub App" subtitle="GitHub opens with the permissions filled in. Review them there and create the App."
          onClose={close} onSubmit={() => void submit()} submitLabel="Continue to GitHub"
          isSubmitting={busy} isDirty={trimmedOwner !== "" || trimmedName !== DEFAULT_NAME} disabledReason={missing} error={error}>
          <TextInput label="Organization" isOptional value={owner} onChange={setOwner} isDisabled={busy}
            description="The organization login from github.com/<organization>. Leave empty to create the App on your personal account." />
          <TextInput label="App name" value={name} onChange={setName} isDisabled={busy}
            description="Names are unique on GitHub, so add your organization's name if this one is taken." />
          <PeekBlock title="Read-only permissions">
            <Text as="p" color="secondary">Metadata, Pull requests, Administration, Contents and Code scanning alerts on repositories, and Administration and Members on the organization. No webhook, no write access.</Text>
          </PeekBlock>
        </FormDrawer>
      </OverlayPresence>
      <OverlayPresence value={created}>
        {(activeApp) => (
          <CreatedAppDrawer app={activeApp} workspaceId={scope.workspaceId} onClose={() => setCreated(undefined)} />
        )}
      </OverlayPresence>
    </>
  );

  return { action, notice, overlays };
}

export default function CreateGitHubApp({ scope, onAccessFailure }: {
  scope: RepositoryScope;
  onAccessFailure: (failure: unknown) => boolean;
}) {
  const { action, notice, overlays } = useCreateGitHubApp(scope, onAccessFailure);
  return (
    <>
      {notice}
      <PageHeaderActions>{action}</PageHeaderActions>
      {overlays}
    </>
  );
}
