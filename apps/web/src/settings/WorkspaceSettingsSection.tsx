import { Avatar } from "@astryxdesign/core/Avatar";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { authenticationQueryOptions } from "../data/authenticationQuery";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, InlineRow, SettingRow, SettingRows } from "../ui/layout";
import { SET_BY_SERVER_NOTE } from "../ui/NotSetUp";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { MessageTemplateRegister } from "./MessageTemplateRegister";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { UNNAMED_WORKSPACE_LABEL, useSessionNames } from "../workspace-session/sessionNames";
import AiDraftingSettings from "./AiDraftingSettings";
import { firstRunHidden, guidesFirstRun, showFirstRunAgain } from "../home/FirstRunGuide";
import { useActionToast } from "../ui/feedback";
import { SamlRow } from "./SamlSettings";
import RolesSection from "./RolesSection";
import WorkspaceLogoDialog from "./WorkspaceLogoDialog";
import WorkspaceNameDialog from "./WorkspaceNameDialog";
import WorkspaceWebsiteDialog from "./WorkspaceWebsiteDialog";
import { logoSource, workspaceBrandQuery } from "./workspaceBrand";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * An administrator names the workspace here and sets its website and logo, which every member sees. The server sets the sign-in method.
 * The loading skeleton matches the row height while authentication resolves.
 */
export function WorkspaceSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace } = useExampleIdentity(access);
  const { workspaceName } = useSessionNames(access);
  const [renaming, setRenaming] = useState(false);
  const [editing, setEditing] = useState<"website" | "logo" | null>(null);
  const authQuery = useQuery(authenticationQueryOptions(access));
  const { refetch } = authQuery;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);
  // A failed read is the Workspace page's one banner; the row says only that the method is not available.
  useWorkspaceRead("auth", {
    failed: authQuery.isError,
    hasResult: authQuery.data !== undefined,
    isRetrying: authQuery.isFetching,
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
    ?? (isExampleWorkspace ? "Example workspace" : access.workspaceId === "demo" ? "Public demo" : UNNAMED_WORKSPACE_LABEL);
  const canRename = reachesSection(access, "renameWorkspace");
  const nameRow = (
    <SettingRow
      label="Name"
      value={
        <InlineRow justify="end">
          <Text>{workspaceLabel}</Text>
          {canRename && (
            <Button
              label={workspaceName ? "Change name" : "Name workspace"}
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
      ? <Text color="secondary">Not available</Text>
      : shown;
  const websiteRow = (
    <SettingRow
      label="Website"
      value={brandValue(
        <InlineRow justify="end">
          {brand?.website && <Link href={brand.website} target="_blank" rel="noreferrer">{brand.website}</Link>}
          {canRename && brand && (
            <Button
              label={brand.website ? "Change website" : "Add website"}
              variant="secondary"
              onClick={() => setEditing("website")}
            />
          )}
        </InlineRow>,
        "Loading website",
      )}
    />
  );
  const logoRow = (
    <SettingRow
      label="Logo"
      value={brandValue(
        <InlineRow justify="end">
          {brand?.logo && <Avatar src={logoSource(brand)} name={workspaceLabel} shape="rounded" size="md" tooltip={false} />}
          {canRename && brand && (
            <Button
              label={brand.logo ? "Change logo" : "Add logo"}
              variant="secondary"
              onClick={() => setEditing("logo")}
            />
          )}
        </InlineRow>,
        "Loading logo",
      )}
    />
  );

  // Hiding the guide on Home is remembered on this device; this row brings it back while its steps are still open.
  const [guideHidden, setGuideHidden] = useState(() => guidesFirstRun(access) && firstRunHidden(access));
  const toast = useActionToast();
  const guideRow = guideHidden && (
    <SettingRow
      label="Get started"
      description="Hidden on Home on this device"
      value={
        <Button
          label="Show on Home"
          variant="secondary"
          onClick={() => {
            showFirstRunAgain(access);
            setGuideHidden(false);
            toast.done("Get started is back on Home");
          }}
        />
      }
    />
  );

  const signInValue = authQuery.isPending ? (
    <InlineTextSkeleton label="Loading sign-in method" />
  ) : authQuery.isError ? (
    <Text color="secondary">Not available</Text>
  ) : (
    <Text>
      {authQuery.data
        ? "Single sign-on (OpenID Connect)"
        : isExampleWorkspace
          ? "Example roster (preview)"
          : "Access codes"}
    </Text>
  );

  return (
    <>
      {/* The page title already says Workspace, so these rows sit under it without a second heading. */}
      <ContentStack as="section" aria-label="Workspace identity">
        <SettingRows aria-label="Workspace identity">
          {nameRow}
          {/* A member who cannot change them sees the rows only once there is something to show. */}
          {showsBrand && (canRename || brand?.website) && websiteRow}
          {showsBrand && (canRename || brand?.logo) && logoRow}
          {guideRow}
          <SettingRow label="Sign-in method" description={SET_BY_SERVER_NOTE} value={signInValue} />
          {showsBrand && meets(access, "workspace_administration:workspace") && <SamlRow access={access} />}
        </SettingRows>
      </ContentStack>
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
