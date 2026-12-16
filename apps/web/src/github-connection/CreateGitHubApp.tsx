import { useTranslation } from "react-i18next";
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
import { Actions, ContentStack, Facts, MachineText, PageHeaderActions, SecretCard, SettingCode, TightStack } from "../ui/layout";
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const keyFile = `${app.slug}.private-key.pem`;
  const [saved, setSaved] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const { copy, isCopied } = useClipboard({ announce: tProvider("providers.github.copiedPrivateKey") });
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
        title={tProvider("providers.github.githubAppCreated")}
        mark={{ kind: "connector", id: "github" }}
        subtitle={app.name}
        isOpen
        onClose={() => (saved ? onClose() : setConfirming(true))}
        footer={<Button label={tProvider("providers.github.installTheApp")} variant="primary" href={installHref} />}
      >
        <ContentStack>
          <Banner
            status="warning"
            title={tProvider("providers.github.saveThePrivateKeyNow")}
            description={tProvider("providers.github.openComplianceDoesNotKeepItAndThis")}
          />
          <SecretCard>
            <Facts placement="peek">
              <MetadataListItem label={tProvider("providers.github.appID")}><Identifier value={app.appId} label={tProvider("providers.github.appID")} /></MetadataListItem>
              {app.owner && <MetadataListItem label={tProvider("providers.github.owner")}><MachineText>{app.owner}</MachineText></MetadataListItem>}
              <MetadataListItem label={tProvider("providers.github.privateKey")}>
                <Actions>
                  <Button label={tProvider("providers.github.downloadKey")} variant="secondary" onClick={download} />
                  <Button
                    label={isCopied ? tProvider("providers.github.keyCopied") : tProvider("providers.github.copyKey")}
                    variant="secondary"
                    onClick={copyKey}
                    icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
                  />
                </Actions>
              </MetadataListItem>
            </Facts>
          </SecretCard>
        </ContentStack>
        <PeekBlock title={tProvider("providers.github.nextSteps")}>
          <TightStack>
            <Text as="p">{tProvider("providers.github.value1PutTheKeyFileOnTheServer")}</Text>
            <Text as="p"><Code size="inherit">{tProvider("providers.github.appEnvironment", { id: app.appId })}</Code></Text>
            <Text as="p"><Code size="inherit">{tProvider("providers.github.keyEnvironment", { file: keyFile })}</Code></Text>
            <Text as="p">{tProvider("providers.github.value2InstallTheAppOnTheRepositoriesIn")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID" /> {tProvider("providers.github.toTheNumberAtTheEndOfThe")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_WORKSPACE" /> {tProvider("providers.github.toThisWorkspace")}</Text>
            <Identifier value={workspaceId} label={tProvider("providers.github.workspaceID")} />
            <Text as="p">{tProvider("providers.github.value3RestartTheAppThenVerifyAndSelect")}</Text>
          </TightStack>
        </PeekBlock>
      </InfoDrawer>
      <OverlayPresence value={confirming}>
        <ConfirmDialog
          onClose={() => setConfirming(false)}
          title={tProvider("providers.github.closeWithoutTheKey")}
          description={tProvider("providers.github.thePrivateKeyIsNotSavedAnywhereAnd")}
          actionLabel={tProvider("providers.github.closeWithoutKey")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
      setReturnFailure(tProvider("providers.github.githubReturnedToADifferentBrowserSessionCreate"));
      return;
    }
    const controller = new AbortController();
    convertManifest(scope, returned.code, controller.signal).then(setCreated, (failure: unknown) => {
      if (controller.signal.aborted || accessFailure.current(failure)) return;
      setReturnFailure(tProvider("providers.github.githubDidNotAcceptTheCodeItWorks"));
    });
  }, [scope]);

  const trimmedOwner = owner.trim();
  const trimmedName = name.trim();
  const missing = !validOwner(trimmedOwner)
    ? tProvider("providers.github.enterTheOrganizationAsItAppearsInIts")
    : trimmedName === "" ? tProvider("providers.github.enterANameForTheApp") : undefined;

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
      if (!onAccessFailure(failure)) setError(tProvider("providers.github.couldNotReadTheAppManifestTryAgain"));
      setBusy(false);
    }
  }

  const action = <Button label={tProvider("providers.github.createGitHubApp")} variant="primary" onClick={() => setEditing(true)} />;
  const notice = returnFailure ? <Banner status="error" role="alert" title={returnFailure} /> : undefined;
  const overlays = (
    <>
      <OverlayPresence value={editing}>
        <FormDrawer title={tProvider("providers.github.createGitHubApp")} subtitle={tProvider("providers.github.githubOpensWithThePermissionsFilledInReview")}
          onClose={close} onSubmit={() => void submit()} submitLabel={tProvider("providers.github.continueToGitHub")}
          isSubmitting={busy} isDirty={trimmedOwner !== "" || trimmedName !== DEFAULT_NAME} disabledReason={missing} error={error}>
          <TextInput label={tProvider("providers.common.organization")} isOptional value={owner} onChange={setOwner} isDisabled={busy}
            description={tProvider("providers.github.theOrganizationLoginFromGithubComOrganizationLeave")} />
          <TextInput label={tProvider("providers.github.appName")} value={name} onChange={setName} isDisabled={busy}
            description={tProvider("providers.github.namesAreUniqueOnGitHubSoAddYour")} />
          <PeekBlock title={tProvider("providers.common.readOnlyPermissions")}>
            <Text as="p" color="secondary">{tProvider("providers.github.metadataPullRequestsAdministrationContentsAndCodeScanning")}</Text>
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
