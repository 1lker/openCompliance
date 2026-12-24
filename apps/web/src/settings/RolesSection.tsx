import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { memberKeys } from "../members/queries";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useWorkspaceRead } from "./workspaceReads";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { ContentStack, SettingRow, SettingRows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { nameProblemText, workspaceNameProblem } from "./workspaceName";

type Catalog = Omit<components["schemas"]["WorkspaceRoles"], "access">;
type Grant = Catalog["options"][number];
type Role = Catalog["roles"][number];
type Holder = Catalog["members"][number];
type RoleRequest = components["schemas"]["RoleRequest"];
type Dialog = { action: "create" } | { action: "delete"; role: Role } | { action: "assign" | "remove"; holder: Holder };

function permission({ capability, reach }: Grant) {
  return translate("settings.permission", {
    capability: translate(`settings.capability.${capability}`),
    reach: translate(`settings.reach.${reach}`),
  });
}

function permissionId({ capability, reach }: Grant) {
  return `${capability}:${reach}`;
}

async function readRoles(access: WorkspaceAccess, after: string | null, options: RequestInit): Promise<Catalog> {
  const path = "/api/workspace/roles";
  const result = await requestControlPayload(after ? `${path}?after=${encodeURIComponent(after)}` : path, access, options);
  if (!Array.isArray(result.roles) || !Array.isArray(result.options) || !Array.isArray(result.members)
    || !Array.isArray(result.assigned) || !(result.nextAfter === null || typeof result.nextAfter === "string")) {
    throw new Error("Invalid roles response");
  }
  return { roles: result.roles, members: result.members, options: result.options, assigned: result.assigned, nextAfter: result.nextAfter };
}

export default function RolesSection({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const [dialog, open] = useState<Dialog>();
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const queryKey = ["workspace-roles", ...sessionScopeKey(access), after];
  const query = useQuery({ queryKey, queryFn: ({ signal }) => readRoles(access, after, { signal }) });
  useWorkspaceRead("roles", {
    failed: query.isError, hasResult: query.data !== undefined, isRetrying: query.isFetching,
    retry: () => void query.refetch(),
  });
  if (query.isPending) return <InlineTextSkeleton label={t("settings.loadingRoles")} />;
  if (!query.data) return null;
  const { options, roles, members, assigned, nextAfter } = query.data;
  const available = roles.filter((role) => role.grants.every((grant) => options.some((option) =>
    option.capability === grant.capability && option.reach === grant.reach)));
  return (
    <ContentStack as="section" aria-label={t("settings.permissionsTitle")}>
      <SettingRows aria-label={t("settings.permissionsTitle")}>
        <SettingRow label={t("settings.custom")}
          description={t("settings.profileEffect")}
          value={roles.length >= 50 ? <Text>{t("settings.limit")}</Text> :
            <Button label={t("settings.createRole")} variant="secondary" onClick={() => open({ action: "create" })} />} />
        {roles.map((role) => (
          <SettingRow key={role.id} label={role.name} description={role.grants.map(permission).join(", ")}
            value={available.includes(role) && !assigned.includes(role.id) &&
              <Button label={t("settings.deleteRole")} variant="secondary" onClick={() => open({ action: "delete", role })} />} />
        ))}
      </SettingRows>
      {roles.length > 0 && <SettingRows aria-label={t("settings.assignments")}>
        {members.map((holder) => (
          <SettingRow key={holder.person.id} label={<Person person={holder.person} inline showId />}
            description={roles.find((role) => role.id === holder.roleId)?.name ?? t("settings.noRole")}
            value={!holder.readOnly && (holder.roleId || available.length > 0) &&
              <Button label={holder.roleId ? t("settings.removeRole") : t("settings.assignRole")} variant="secondary"
                onClick={() => open({ action: holder.roleId ? "remove" : "assign", holder })} />} />
        ))}
      </SettingRows>}
      {after && <Button label={t("settings.previous")} variant="secondary" onClick={() => setCursors(cursors.slice(0, -1))} />}
      {nextAfter && roles.length > 0 && <Button label={t("settings.next")} variant="secondary" onClick={() => setCursors([...cursors, nextAfter])} />}
      {dialog && <RoleDialog dialog={dialog} after={after} access={access} options={options} available={available} onClose={() => open(undefined)} />}
    </ContentStack>
  );
}

function RoleDialog({ dialog, after, access, options, available, onClose }: {
  dialog: Dialog; after: string | null; access: WorkspaceAccess; options: Grant[]; available: Role[]; onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [roleId, setRoleId] = useState("");
  const [problem, setProblem] = useState("");
  const pending = useRef<{ key: string; requestId: string } | undefined>(undefined);
  const save = useMutation({
    mutationFn: (change: RoleRequest["change"]) => {
      const key = JSON.stringify(change);
      if (!pending.current || pending.current.key !== key) {
        pending.current = { key, requestId: createRequestId() };
      }
      const { workspaceId, memberId } = access;
      return readRoles(access, after, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId, memberId, requestId: pending.current.requestId, change } satisfies RoleRequest),
        signal: withRequestTimeout(),
      });
    },
    onSuccess: (data) => {
      const family = ["workspace-roles", ...sessionScopeKey(access)];
      void client.invalidateQueries({ queryKey: family, refetchType: "none" });
      client.setQueryData([...family, after], data);
      void client.invalidateQueries({ queryKey: memberKeys.all(access) });
      void client.invalidateQueries({ queryKey: ["member-owned-work", ...sessionScopeKey(access)] });
      toast.done(t("settings.rolesUpdated"));
      onClose();
    },
  });
  const { showMissing, missingStatus } = useMissingInput<"name" | "permissions" | "role">(
    dialog.action === "create" && !name.trim() ? ["name", nameProblemText("settings.nameRequired")]
      : dialog.action === "create" && !selected.length ? ["permissions", t("settings.permissionRequired")]
        : dialog.action === "assign" && !roleId ? ["role", t("settings.chooseRole")] : null, dialog);
  const title = { create: t("settings.createRole"), delete: t("settings.deleteRole"), assign: t("settings.assignRole"), remove: t("settings.removeRole") }[dialog.action];
  function submit() {
    if (save.isPending) return;
    if (dialog.action === "create") {
      const message = workspaceNameProblem(name);
      if (message) return setProblem(message);
      if ([...name.trim()].length > 75) return setProblem("settings.nameLimit");
      const grants = options.filter((grant) => selected.includes(permissionId(grant)));
      if (new Set(grants.map((grant) => grant.capability)).size !== grants.length) return setProblem("settings.oneReach");
      save.mutate({ action: dialog.action, name, grants });
    } else if (dialog.action === "delete") {
      save.mutate({ action: dialog.action, id: dialog.role.id });
    } else {
      const id = dialog.holder.roleId ?? roleId;
      if (!id) return;
      save.mutate({ action: dialog.action, id, member: dialog.holder.person.id });
    }
  }
  return (
    <FormDialog
      cancelLabel={t("cancel")} title={title} submitLabel={title} onClose={onClose} onSubmit={submit} onMissing={showMissing} isSubmitting={save.isPending}
      error={problem ? nameProblemText(problem) : save.isError
        ? t(apiErrorCode(save.error) === "member_has_more_rights" ? "members.refusal.member_has_more_rights" : "settings.roleFailed")
        : undefined}>
      {dialog.action === "create" ? <>
        <TextInput label={t("settings.name")} value={name} isRequired hasAutoFocus isDisabled={save.isPending} status={missingStatus("name")}
          onChange={(value) => { setName(value ?? ""); setProblem(""); }} />
        <CheckboxList label={t("settings.permissions")} description={t("settings.chooseReach")} value={selected} isRequired
          status={missingStatus("permissions")} isDisabled={save.isPending} onChange={(values) => { setSelected(values); setProblem(""); }}>
          {options.map((grant) => (
            <CheckboxListItem key={permissionId(grant)} label={<Text as="span">{permission(grant)}</Text>} value={permissionId(grant)} align="first-line" />
          ))}
        </CheckboxList>
      </> : dialog.action === "delete" ? <Text>{t("settings.deleteConfirmation", { name: dialog.role.name })}</Text> : <>
        <Person person={dialog.holder.person} showId />
        {dialog.action === "assign" && <Selector label={t("settings.customRole")} value={roleId} isRequired isDisabled={save.isPending} status={missingStatus("role")}
          options={available.map((role) => ({ value: role.id, label: role.name, description: role.grants.map(permission).join(", ") }))}
          onChange={(value) => { setRoleId(value ?? ""); setProblem(""); }} />}
        <Text>{t("settings.signsOut")}</Text>
      </>}
    </FormDialog>
  );
}
