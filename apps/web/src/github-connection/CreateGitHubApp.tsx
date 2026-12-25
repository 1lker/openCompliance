import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type MouseEvent } from "react";
import {
  connectorSettingsKey,
  connectorSettingsQueryOptions,
  readAgainAfterConnectorReload,
  saveConnectorSettings,
  type ConnectorSettings,
} from "../connectors/connectorSettings";
import { connectorText } from "../connectors/connectorText";
import { NoEncryptionSecretBanner } from "../connectors/NoEncryptionSecretBanner";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { apiErrorCode } from "../shared/apiError";
import { saveBlob } from "../shared/download";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, FoldedRows, MachineText, PageHeaderActions, SecretCard, SettingCode, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import {
  convertManifest,
  findInstallations,
  forgetInstallUrl,
  githubAppInstallUrl,
  installReturn,
  manifestReturn,
  rememberedInstallUrl,
  rememberInstallUrl,
  startAppCreation,
  validOwner,
  type CreatedApp,
} from "./appManifest";
import type { RepositoryScope } from "./repositories";
import { useMissingInput } from "../ui/forms/useMissingInput";

const DEFAULT_NAME = "Open Compliance";
const APP_ID = "OPEN_COMPLIANCE_GITHUB_APP_ID";
const INSTALLATION_ID = "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID";
const ADDRESS = "OPEN_COMPLIANCE_GITHUB_URL";

/** Whether a saved address is github.com, which is also what an empty one means. */
const isGitHubDotCom = (address: string | null | undefined) =>
  address != null && URL.canParse(address) && new URL(address).origin === "https://github.com";

/**
 * An App is saved and no usable installation is: none at all, or one typed here that the server refused (a
 * client ID pasted for the installation ID, say).
 */
function lacksInstallation(settings: ConnectorSettings): boolean {
  const source = (key: string) => settings.fields.find((field) => field.key === key)?.source;
  if (source(APP_ID) === undefined || source(APP_ID) === "unset") return false;
  return source(INSTALLATION_ID) === "unset"
    || (source(INSTALLATION_ID) === "app" && (settings.refusal?.includes(INSTALLATION_ID) ?? false));
}

/** What a refused save says, by the server's error code. */
function saveFailure(failure: unknown): string {
  switch (apiErrorCode(failure)) {
    case "connector_setting_set_by_environment":
      return connectorText("connectors.theServerSetsOneOfTheseSettings");
    case "encryption_not_configured":
      return connectorText("connectors.theServerHasNoEncryptionSecretSo");
    case "connector_unavailable":
      return connectorText("connectors.thisServerDoesNotConnectRealAccounts");
    default:
      return connectorText("connectors.settingsCouldNotBeSaved", { name: "GitHub" });
  }
}

/**
 * The App's details and private key, shown once. The App ID and key are saved to the workspace's GitHub connection,
 * where the server keeps the key encrypted; the App is then installed and its installation ID entered in the page's
 * Connect form. The server settings stay folded below for a server that sets GitHub itself. Until the key
 * is saved there, or the person says they stored it, closing the panel or leaving it to install the App asks first,
 * because the key cannot be shown again. A click on download or copy does not count: a browser that asks first
 * (Safari) or blocks the download leaves no file.
 */
function CreatedAppDrawer({ app, scope, onClose }: { app: CreatedApp; scope: RepositoryScope; onClose: () => void }) {
  const { t } = useTranslation("evidence-connectors");
  const keyFile = `${app.slug}.private-key.pem`;
  const [stored, setStored] = useState(false);
  const [confirming, setConfirming] = useState<"close" | "install">();
  const { copy, isCopied } = useClipboard({ announce: t("providers.github.copiedPrivateKey") });
  const queryClient = useQueryClient();
  const toast = useActionToast();
  // The same access the page's Connect form reads the GitHub settings with, so the saved values show there.
  const access = { workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" } as const;
  const settings = useQuery(connectorSettingsQueryOptions(access, "github"));
  const connect = useMutation({
    mutationFn: async () => {
      const current = settings.data ?? await queryClient.fetchQuery(connectorSettingsQueryOptions(access, "github"));
      // An installation ID saved for an earlier App belongs to that App: the new one is entered after installing it.
      const staleInstallation = current.fields.some((field) =>
        field.key === "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID" && field.source === "app");
      return saveConnectorSettings(access, "github", [
        { key: "OPEN_COMPLIANCE_GITHUB_APP_ID", value: app.appId },
        { key: "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE", value: app.privateKey },
        // The App and its key belong to github.com, so they never go to another GitHub's address.
        ...(current.fields.some((field) => field.key === ADDRESS && field.source === "app") ? [{ key: ADDRESS, value: null }] : []),
        ...(staleInstallation ? [{ key: "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID", value: null }] : []),
      ]);
    },
    onSuccess: (next) => {
      rememberInstallUrl(app.htmlUrl);
      queryClient.setQueryData(connectorSettingsKey(access, "github"), next);
      readAgainAfterConnectorReload(queryClient);
      toast.done(t("providers.github.appSavedToTheConnection"));
    },
  });
  function download() {
    saveBlob(new Blob([app.privateKey], { type: "application/x-pem-file" }), keyFile);
  }
  const installHref = githubAppInstallUrl(app.htmlUrl);
  const connected = connect.isSuccess;
  /** GitHub opens in this tab, which ends the panel. A click that opens a new tab or window keeps it. */
  function askBeforeInstall(event: MouseEvent<HTMLElement>) {
    if (stored || !isPlainLinkClick(event)) return;
    event.preventDefault();
    setConfirming("install");
  }
  return (
    <>
      <InfoDrawer
        title={t("providers.github.githubAppCreated")}
        mark={{ kind: "connector", id: "github" }}
        subtitle={app.name}
        isOpen
        isBusy={connect.isPending}
        onClose={() => (stored || connected ? onClose() : setConfirming("close"))}
        footer={connected ? (
          <Button label={t("providers.github.installTheApp")} variant="primary" href={installHref} />
        ) : (
          <>
            <Button label={t("providers.github.installTheApp")} variant="secondary" href={installHref}
              isDisabled={connect.isPending} onClick={askBeforeInstall} />
            <Button label={t("providers.github.saveToTheConnection")} variant="primary"
              isLoading={connect.isPending} onClick={() => connect.mutate()} />
          </>
        )}
      >
        <ContentStack>
          {connect.isError
            ? <Banner status="error" role="alert" title={saveFailure(connect.error)} />
            : !connected && (
              <Banner
                status="warning"
                title={t("providers.github.saveThePrivateKeyNow")}
                description={t("providers.github.openComplianceDoesNotKeepItAndThis")}
              />
            )}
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
                    onClick={() => void copy(app.privateKey)}
                    icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
                  />
                </Actions>
              </MetadataListItem>
            </Facts>
          </SecretCard>
          {!connected && (
            <CheckboxInput label={t("providers.github.iStoredThisPrivateKey")} value={stored} onChange={setStored}
              isDisabled={connect.isPending} />
          )}
        </ContentStack>
        <PeekBlock title={t("providers.github.nextSteps")}>
          <TightStack>
            <Text as="p">{t("providers.github.connectStep1SaveTheAppIdAndKey")}</Text>
            <Text as="p">{t("providers.github.connectStep2InstallTheApp")}</Text>
            <Text as="p">{t("providers.github.connectStep3GitHubReturnsHere")}</Text>
          </TightStack>
        </PeekBlock>
        <FoldedRows label={t("connectors.setItUpOnTheServerInstead")}>
          <TightStack>
            <Text as="p">{t("providers.github.value1PutTheKeyFileOnTheServer")}</Text>
            <Text as="p"><Code size="inherit">{t("providers.github.appEnvironment", { id: app.appId })}</Code></Text>
            <Text as="p"><Code size="inherit">{t("providers.github.keyEnvironment", { file: keyFile })}</Code></Text>
            <Text as="p">{t("providers.github.value2InstallTheAppOnTheRepositoriesIn")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID" /> {t("providers.github.toTheNumberAtTheEndOfThe")} <SettingCode value="OPEN_COMPLIANCE_GITHUB_WORKSPACE" /> {t("providers.github.toThisWorkspace")}</Text>
            <Identifier value={scope.workspaceId} label={t("providers.github.workspaceID")} />
            <Text as="p">{t("providers.github.value3RestartTheAppThenVerifyAndSelect")}</Text>
          </TightStack>
        </FoldedRows>
      </InfoDrawer>
      <OverlayPresence value={confirming}>
        {(leaving) => (
          <ConfirmDialog
            onClose={() => setConfirming(undefined)}
            title={t(leaving === "install" ? "providers.github.goToGitHubWithoutTheKey" : "providers.github.closeWithoutTheKey")}
            description={t("providers.github.thePrivateKeyIsNotSavedAnywhereAnd")}
            actionLabel={t(leaving === "install" ? "providers.github.continueWithoutKey" : "providers.github.closeWithoutKey")}
            onConfirm={() => {
              setConfirming(undefined);
              if (leaving === "install") window.location.assign(installHref);
              else onClose();
            }}
          />
        )}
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
  const [nameEdited, setNameEdited] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [created, setCreated] = useState<CreatedApp>();
  const [returnFailure, setReturnFailure] = useState<string>();
  const handled = useRef(false);
  const accessFailure = useRef(onAccessFailure);
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const returnSearch = useRef(search);
  const navigate = useRef(onNavigateSearch);

  const queryClient = useQueryClient();
  const toast = useActionToast();
  const access = { workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" } as const;
  const settings = useQuery(connectorSettingsQueryOptions(access, "github"));
  // The one-click App is created on github.com, so a connection to another GitHub is not offered it.
  const readsAnotherGitHub = settings.data?.fields.some((field) => field.key === ADDRESS && field.source !== "unset" && !isGitHubDotCom(field.value)) ?? false;
  // The App is saved and no installation is: the page finds the installation itself, or asks for the install.
  const awaitsInstall = settings.data !== undefined && lacksInstallation(settings.data);
  const [foundInstallUrl, setFoundInstallUrl] = useState<string | null>(null);
  const installHref = awaitsInstall ? foundInstallUrl ?? rememberedInstallUrl() : null;
  const install = useMutation({
    mutationFn: async () => {
      const current = await queryClient.fetchQuery(connectorSettingsQueryOptions(access, "github"));
      // Only the step the page is waiting for: an installation the server took is never replaced.
      if (!lacksInstallation(current)) return "set" as const;
      const { appSaved, installUrl, installations } = await findInstallations(scope, withRequestTimeout());
      setFoundInstallUrl(installUrl);
      const [found, ...others] = installations;
      if (!appSaved || found === undefined) return "none" as const;
      if (others.length > 0) return "several" as const;
      return saveConnectorSettings(access, "github", [{ key: INSTALLATION_ID, value: found.id }]);
    },
    onSuccess: (next) => {
      if (typeof next === "string") return;
      forgetInstallUrl();
      queryClient.setQueryData(connectorSettingsKey(access, "github"), next);
      readAgainAfterConnectorReload(queryClient);
      toast.done(t("providers.github.appInstalledConnecting"));
    },
    onError: (failure) => {
      if (!accessFailure.current(failure)) setReturnFailure(t("providers.github.couldNotAskGitHubWhereTheAppIsInstalled"));
    },
  });
  const saveInstallation = useRef(install.mutate);
  const looked = useRef(false);

  // Opened while the App waits for its installation: look once, so an App installed elsewhere connects too.
  useEffect(() => {
    if (!awaitsInstall || looked.current) return;
    looked.current = true;
    saveInstallation.current();
  }, [awaitsInstall]);

  useEffect(() => {
    accessFailure.current = onAccessFailure;
    navigate.current = onNavigateSearch;
    saveInstallation.current = install.mutate;
  });

  useEffect(() => {
    if (handled.current) return;
    handled.current = true;
    const installed = installReturn(returnSearch.current);
    if (installed.returned) {
      navigate.current(installed.rest, { replace: true, settled: true });
      if (!looked.current) saveInstallation.current();
      looked.current = true;
      return;
    }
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
  // GitHub App names are unique across GitHub, so the organization goes in front of the suggested one.
  const suggestedName = validOwner(trimmedOwner) && trimmedOwner !== "" ? `${trimmedOwner} ${DEFAULT_NAME}` : DEFAULT_NAME;
  const trimmedName = nameEdited ? name.trim() : suggestedName;

  /** Closing the drawer leaves nothing behind: it opens again as it did the first time. */
  function close() {
    setEditing(false);
    setOwner("");
    setName(DEFAULT_NAME);
    setNameEdited(false);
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

  const action = readsAnotherGitHub ? undefined : <Button label={t("providers.github.createGitHubApp")} variant="primary" onClick={() => setEditing(true)} />;
  const notice = returnFailure
    ? <Banner status="error" role="alert" title={returnFailure} />
    : awaitsInstall && !install.isPending && typeof install.data === "string" && install.data !== "set"
      ? (
        <Banner
          status="info"
          title={install.data === "several"
            ? t("providers.github.theAppIsInstalledOnSeveralAccounts")
            : t("providers.github.installTheAppToFinish")}
          description={install.data === "several"
            ? t("providers.github.chooseConnectGitHubAndEnterTheInstallation")
            : t("providers.github.gitHubReturnsHereAndConnects")}
          endContent={install.data === "several" ? undefined : (
            <Actions>
              {installHref && <Button label={t("providers.github.installTheApp")} variant="primary" href={installHref} />}
              <Button label={t("providers.github.iInstalledItConnect")} variant="secondary"
                isLoading={install.isPending} onClick={() => install.mutate()} />
            </Actions>
          )}
        />
      )
      : undefined;
  const { showMissing, missingStatus } = useMissingInput(!validOwner(trimmedOwner) ? ["owner", t("providers.github.enterTheOrganizationAsItAppearsInIts")]
    : trimmedName === "" ? ["name", t("providers.github.enterANameForTheApp")] : null, editing);
  const overlays = (
    <>
      <OverlayPresence value={editing}>
        <FormDrawer title={t("providers.github.createGitHubApp")}
          onClose={close} onSubmit={() => void submit()} submitLabel={t("providers.github.continueToGitHub")}
          isSubmitting={busy} isDirty={trimmedOwner !== "" || nameEdited} onMissing={showMissing} error={error}>
          {settings.data?.canSaveSecrets === false && <NoEncryptionSecretBanner />}
          <FormSection title={t("providers.common.app")} description={t("providers.github.githubOpensWithThePermissionsFilledInReview")}>
          <TextInput label={t("providers.common.organization")} status={missingStatus("owner")} isOptional value={owner} onChange={setOwner} isDisabled={busy}
            labelTooltip={t("providers.github.theOrganizationLoginFromGithubComOrganizationLeave")} />
          <TextInput label={t("providers.github.appName")} status={missingStatus("name")} value={nameEdited ? name : suggestedName}
            onChange={(next) => { setNameEdited(true); setName(next); }} isDisabled={busy}
            labelTooltip={t("providers.github.namesAreUniqueOnGitHubSoAddYour")} />
          </FormSection>
          <FormSection title={t("providers.common.readOnlyPermissions")}>
            <Text as="p" color="secondary">{t("providers.github.metadataPullRequestsAdministrationContentsAndCodeScanning")}</Text>
          </FormSection>
        </FormDrawer>
      </OverlayPresence>
      <OverlayPresence value={created}>
        {(activeApp) => (
          <CreatedAppDrawer app={activeApp} scope={scope} onClose={() => setCreated(undefined)} />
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
      {action && <PageHeaderActions>{action}</PageHeaderActions>}
      {overlays}
    </>
  );
}
