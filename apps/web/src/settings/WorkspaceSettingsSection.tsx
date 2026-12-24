import { useTranslation } from "react-i18next";
import { Avatar } from "@astryxdesign/core/Avatar";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { authenticationQueryOptions } from "../data/authenticationQuery";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, InlineRow, SettingRow, SettingRows, SettingsGroup } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { WorkspaceLanguageRow } from "./LanguagePicker";
import { MessageTemplateRegister } from "./MessageTemplateRegister";
import { ownSignInWaysQuery } from "../password-sign-in/transport";
import { canManageSignIn, meets, reachesSection } from "../workspace-session/capabilities";
import { useSessionNames } from "../workspace-session/sessionNames";
import AiDraftingSettings from "./AiDraftingSettings";
import { ToggleCard } from "../ui/layout/SettingRow";
import { firstRunHidden, guidesFirstRun, hideFirstRun, showFirstRunAgain } from "../home/FirstRunGuide";
import { useActionToast } from "../ui/feedback";
import { FrameOrigins } from "./FrameOrigins";
import { SamlRow } from "./SamlSettings";
import { SessionSettingsRows } from "./SessionSettingsRows";
import { SignInProviderRows, SignInSecretsNotice } from "./SignInProviderRows";
import { TestSelectionSettings } from "./TestSelectionSettings";
import RolesSection from "./RolesSection";
import { WorkspaceAreas } from "./WorkspaceAreasRow";
import { WorkspaceBrandRow } from "./WorkspaceBrandRow";
import WorkspaceLogoDialog from "./WorkspaceLogoDialog";
import WorkspaceNameDialog from "./WorkspaceNameDialog";
import { WorkspacePeriodsSettings } from "./WorkspacePeriodsSettings";
import WorkspaceWebsiteDialog from "./WorkspaceWebsiteDialog";
import { logoSource, workspaceBrandQuery } from "./workspaceBrand";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * An administrator names the workspace here and sets its website and logo, which every member sees. The server sets the sign-in method.
 * The loading skeleton matches the row height while authentication resolves.
 */
function WorkspaceSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const { isExampleWorkspace } = useExampleIdentity(access);
  const { workspaceName } = useSessionNames(access);
  const [renaming, setRenaming] = useState(false);
  const [editing, setEditing] = useState<"website" | "logo" | null>(null);
  const authQuery = useQuery(authenticationQueryOptions(access));
  const readsWays = authQuery.data === false && !isExampleWorkspace;
  const waysQuery = useQuery({ ...ownSignInWaysQuery(access), enabled: readsWays });
  const ways = waysQuery.data;
  const failedRead = authQuery.isError ? authQuery : waysQuery;
  const { refetch } = failedRead;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);
  // A failed read is the Workspace page's one banner; the row says only that the method is not available.
  useWorkspaceRead("auth", {
    failed: failedRead.isError,
    hasResult: authQuery.data !== undefined && (!readsWays || ways !== undefined),
    isRetrying: failedRead.isFetching,
    retry,
  });

  const showsBrand = access.workspaceId !== "demo";
  const brandQuery = useQuery({ ...workspaceBrandQuery(access), enabled: showsBrand });
  const refetchBrand = brandQuery.refetch;
  const retryBrand = useCallback(() => {
    void refetchBrand();
  }, [refetchBrand]);
  useWorkspaceRead("brand", {
    failed: brandQuery.isError,
    hasResult: brandQuery.data !== undefined,
    isRetrying: brandQuery.isFetching,
    retry: retryBrand,
  });

  const workspaceLabel = workspaceName
    ?? (isExampleWorkspace ? t("settings.example") : access.workspaceId === "demo" ? t("settings.public") : t("settings.unnamed"));
  const canRename = reachesSection(access, "renameWorkspace");
  const nameRow = (
    <SettingRow
      label={t("settings.name")}
      value={
        <InlineRow justify="end">
          <Text>{workspaceLabel}</Text>
          {canRename && (
            <Button
              label={workspaceName ? t("settings.rename") : t("settings.giveName")}
              variant="secondary"
              onClick={() => setRenaming(true)}
            />
          )}
        </InlineRow>
      }
    />
  );
  const nameDialog = canRename && (
    <WorkspaceNameDialog access={access} name={workspaceName ?? ""} isOpen={renaming} onClose={() => setRenaming(false)} />
  );

  const brand = brandQuery.data;
  const brandValue = (shown: ReactNode, loading: string) => brandQuery.isPending
    ? <InlineTextSkeleton label={loading} />
    : brandQuery.isError && !brand
      ? <Text color="secondary">{t("settings.unavailable")}</Text>
      : shown;
  const websiteRow = (
    <SettingRow
      label={t("settings.website")}
      value={brandValue(
        <InlineRow justify="end">
          {brand?.website && <Link href={brand.website} target="_blank" rel="noreferrer">{brand.website}</Link>}
          {canRename && brand && (
            <Button
              label={brand.website ? t("settings.changeSite") : t("settings.addSite")}
              variant="secondary"
              onClick={() => setEditing("website")}
            />
          )}
        </InlineRow>,
        t("settings.loadingSite"),
      )}
    />
  );
  const logoRow = (
    <SettingRow
      label={t("settings.logo")}
      value={brandValue(
        <InlineRow justify="end">
          {brand?.logo && <Avatar src={logoSource(brand)} name={workspaceLabel} shape="rounded" size="md" tooltip={false} />}
          {canRename && brand && (
            <Button
              label={brand.logo ? t("settings.changeLogo") : t("settings.addLogo")}
              variant="secondary"
              onClick={() => setEditing("logo")}
            />
          )}
        </InlineRow>,
        t("settings.loadingLogo"),
      )}
    />
  );

  const [guideHidden, setGuideHidden] = useState(() => firstRunHidden(access));
  const toast = useActionToast();
  const guideRow = guidesFirstRun(access) && (
    <ToggleCard
      title={t("settings.guide")}
      description={t("settings.guideHint")}
      checked={!guideHidden}
      onChange={(shown) => {
        if (shown) showFirstRunAgain(access);
        else hideFirstRun(access);
        setGuideHidden(!shown);
        toast.done(shown ? t("settings.guideEnabled") : t("settings.guideHidden"));
      }}
    />
  );

  const signInValue = authQuery.isPending || waysQuery.isLoading ? (
    <InlineTextSkeleton label={t("settings.loadingMethod")} />
  ) : authQuery.isError || (readsWays && !ways) ? (
    <Text color="secondary">{t("settings.unavailable")}</Text>
  ) : (
    <Text>
      {authQuery.data
        ? t("settings.sso")
        : isExampleWorkspace
          ? t("settings.roster")
          : ways?.password
            ? t(ways.passkey ? "settings.linkPasswordPasskey" : "settings.linkPassword")
            : t("members.signInLink")}
    </Text>
  );

  return (
    <>
      {/* The page title already says Workspace, so these rows sit under it without a second heading. */}
      <ContentStack as="section" aria-label={t("settings.identity")}>
        <SettingRows aria-label={t("settings.identity")}>
          {nameRow}
          {/* A member who cannot change them sees the rows only once there is something to show. */}
          {showsBrand && (canRename || brand?.website) && websiteRow}
          {showsBrand && (canRename || brand?.logo) && logoRow}
          {showsBrand && canRename && brand && <WorkspaceBrandRow access={access} brand={brand} />}
          {access.workspaceId !== "demo" && reachesSection(access, "workspaceLanguage") && <WorkspaceLanguageRow access={access} />}
        </SettingRows>
        {guideRow}
      </ContentStack>
      <SettingsGroup title={t("settings.signInAndAccess")} isDescriptionShown
        description={showsBrand && meets(access, "workspace_administration:workspace") && !canManageSignIn(access)
          ? t("settings.signInAdministratorsOnly") : undefined}>
        {showsBrand && meets(access, "workspace_administration:workspace") && <SignInSecretsNotice access={access} />}
        <SettingRows aria-label={t("settings.signInAndAccess")}>
          <SettingRow label={t("settings.signIn")} labelTooltip={t("settings.serverNote")} value={signInValue} />
          {showsBrand && meets(access, "workspace_administration:workspace") && <SessionSettingsRows access={access} />}
          {showsBrand && meets(access, "workspace_administration:workspace") && <SignInProviderRows access={access} />}
          {showsBrand && meets(access, "workspace_administration:workspace") && <SamlRow access={access} />}
          {showsBrand && meets(access, "workspace_administration:workspace") && <FrameOrigins access={access} />}
        </SettingRows>
      </SettingsGroup>
      {showsBrand && meets(access, "workspace_administration:workspace") && <WorkspacePeriodsSettings access={access} />}
      {showsBrand && meets(access, "workspace_administration:workspace") && brand && (
        <WorkspaceAreas access={access} brand={brand} />
      )}
      {access.workspaceId !== "demo" && meets(access, "workspace_administration:workspace") && (
        <TestSelectionSettings access={access} />
      )}
      <AiDraftingSettings access={access} />
      {access.workspaceId !== "demo" && meets(access, "workspace_administration:workspace") && (
        <MessageTemplateRegister access={access} />
      )}
      {nameDialog}
      {canRename && brand && (
        <>
          <WorkspaceWebsiteDialog access={access} website={brand.website ?? ""} isOpen={editing === "website"} onClose={() => setEditing(null)} />
          <WorkspaceLogoDialog access={access} hasLogo={brand.logo !== null} isOpen={editing === "logo"} onClose={() => setEditing(null)} />
        </>
      )}
      {access.capabilities && meets(access, "workspace_administration:workspace") && <RolesSection access={access} />}
    </>
  );
}

export default WorkspaceSettingsSection;
