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
import { FormSection } from "../ui/forms/FormSection";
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
  const { t } = useTranslation("evidence-connectors");
  const keyFile = `${app.slug}.private-key.pem`;
  const [saved, setSaved] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const { copy, isCopied } = useClipboard({ announce: t("providers.github.copiedPrivateKey") });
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
        title={t("providers.github.githubAppCreated")}
        mark={{ kind: "connector", id: "github" }}
        subtitle={app.name}
        isOpen
        onClose={() => (saved ? onClose() : setConfirming(true))}
        footer={<Button label={t("providers.github.installTheApp")} variant="primary" href={installHref} />}
      >
        <ContentStack>
          <Banner
            status="warning"
            title={t("providers.github.saveThePrivateKeyNow")}
            description={t("providers.github.openComplianceDoesNotKeepItAndThis")}
          />
          <SecretCard>
            <Facts placement="peek">
              <MetadataListItem label={t("providers.github.appID")}><Identifier value={app.appId} label={t("providers.github.appID")} /></MetadataListItem>
              {app.owner && <MetadataListItem label={t("providers.github.owner")}><MachineText>{app.owner}</MachineText></MetadataListItem>}
              <MetadataListItem label={t("providers.github.privateKey")}>
                <Actions>
                  <Button label={t("providers.github.downloadKey")} variant="secondary" onClick={download} />
                  <Button
                    label={isCopied ? t("providers.github.keyCopied") : t("providers.github.copyKey")}
                    variant="secondary"
                    onClick={copyKey}
                    icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
                  />
                </Actions>
              </MetadataListItem>
            </Facts>
          </SecretCard>
        </ContentStack>
        <PeekBlock title={t("providers.github.nextSteps")}>
          <TightStack>
            <Text as="p">{t("providers.github.value1PutTheKeyFileOnTheServer")}</Text>
            <Text as="p"><Code size="inherit">{t("providers.github.appEnvironment", { id: app.appId })}</Code></Text>
            <Text as="p"><Code size="inherit">{t("providers.github.keyEnvironment", { file: keyFile })}</Code></Text>
            <Text as="p">{t("providers.github.value2InstallTheAppOnTheRepositoriesIn")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID" /> {t("providers.github.toTheNumberAtTheEndOfThe")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_WORKSPACE" /> {t("providers.github.toThisWorkspace")}</Text>
            <Identifier value={workspaceId} label={t("providers.github.workspaceID")} />
            <Text as="p">{t("providers.github.value3RestartTheAppThenVerifyAndSelect")}</Text>
          </TightStack>
        </PeekBlock>
      </InfoDrawer>
      <OverlayPresence value={confirming}>
        <ConfirmDialog
          onClose={() => setConfirming(false)}
          title={t("providers.github.closeWithoutTheKey")}
          description={t("providers.github.thePrivateKeyIsNotSavedAnywhereAnd")}
          actionLabel={t("providers.github.closeWithoutKey")}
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
  const { t } = useTranslation("evidence-connectors");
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
      setReturnFailure(t("providers.github.githubReturnedToADifferentBrowserSessionCreate"));
      return;
    }
    const controller = new AbortController();
    convertManifest(scope, returned.code, controller.signal).then(setCreated, (failure: unknown) => {
      if (controller.signal.aborted || accessFailure.current(failure)) return;
      setReturnFailure(t("providers.github.githubDidNotAcceptTheCodeItWorks"));
    });
  }, [scope]);

  const trimmedOwner = owner.trim();
  const trimmedName = name.trim();
  const missing = !validOwner(trimmedOwner)
    ? t("providers.github.enterTheOrganizationAsItAppearsInIts")
    : trimmedName === "" ? t("providers.github.enterANameForTheApp") : undefined;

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
      if (!onAccessFailure(failure)) setError(t("providers.github.couldNotReadTheAppManifestTryAgain"));
      setBusy(false);
    }
  }

  const action = <Button label={t("providers.github.createGitHubApp")} variant="primary" onClick={() => setEditing(true)} />;
  const notice = returnFailure ? <Banner status="error" role="alert" title={returnFailure} /> : undefined;
  const overlays = (
    <>
      <OverlayPresence value={editing}>
        <FormDrawer title={t("providers.github.createGitHubApp")}
          onClose={close} onSubmit={() => void submit()} submitLabel={t("providers.github.continueToGitHub")}
          isSubmitting={busy} isDirty={trimmedOwner !== "" || trimmedName !== DEFAULT_NAME} disabledReason={missing} error={error}>
          <FormSection title={t("providers.common.app")} description={t("providers.github.githubOpensWithThePermissionsFilledInReview")}>
          <TextInput label={t("providers.common.organization")} isOptional value={owner} onChange={setOwner} isDisabled={busy}
            description={t("providers.github.theOrganizationLoginFromGithubComOrganizationLeave")} />
          <TextInput label={t("providers.github.appName")} value={name} onChange={setName} isDisabled={busy}
            description={t("providers.github.namesAreUniqueOnGitHubSoAddYour")} />
          </FormSection>
          <FormSection title={t("providers.common.readOnlyPermissions")}>
            <Text as="p" color="secondary">{t("providers.github.metadataPullRequestsAdministrationContentsAndCodeScanning")}</Text>
          </FormSection>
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
