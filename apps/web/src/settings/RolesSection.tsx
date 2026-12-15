import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { memberPresets, memberRoles } from "../members/transport";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, SettingRow, SettingRows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { Person, type PersonRecord } from "../ui/Person";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { workspaceNameProblem } from "./workspaceName";

type Grant = NonNullable<WorkspaceAccess["capabilities"]>[number];
type Role = { id: string; name: string; grants: Grant[] };
type Holder = { person: PersonRecord; roleId: string | null };
type Catalog = { options: Grant[]; roles: Role[]; members: Holder[] };
type Dialog = { action: "create" } | { action: "delete"; role: Role } | { action: "assign" | "remove"; holder: Holder };

function permission({ capability, reach }: Grant) {
  const label = capability.replaceAll("_", " ");
  return label.charAt(0).toUpperCase() + label.slice(1) + " · " + reach.replaceAll("_", " ");
}

async function readRoles(access: WorkspaceAccess, options: RequestInit): Promise<Catalog> {
  const result = await requestControlPayload("/api/workspace/roles", access, options);
  if (!Array.isArray(result.roles) || !Array.isArray(result.options) || !Array.isArray(result.members)) {
    throw new Error("Invalid roles response");
  }
  return { roles: result.roles, members: result.members, options: result.options };
}

export default function RolesSection({ access }: { access: WorkspaceAccess }) {
  const [dialog, open] = useState<Dialog>();
  const queryKey = ["workspace-roles", ...sessionScopeKey(access)];
  const query = useQuery({ queryKey, queryFn: ({ signal }) => readRoles(access, { signal }) });
  if (query.isPending) return <InlineTextSkeleton label="Loading roles" />;
  if (query.isError) return <Button label="Could not load roles. Retry" variant="secondary" onClick={() => void query.refetch()} />;
  const { options, roles, members } = query.data;
  const available = roles.filter((role) => role.grants.every((grant) => options.some((option) =>
    option.capability === grant.capability && option.reach === grant.reach)));
  return (
    <ContentStack as="section" aria-label="Roles and permissions">
      <SettingRows aria-label="Roles and permissions">
        <SettingRow label="Built-in roles and profiles" description="Read-only"
          value={<Text>{[...Object.values(memberRoles), ...Object.values(memberPresets).map((p) => p.label)].join(", ")}</Text>} />
        <SettingRow label="Custom roles" description="Each operator can have one additional role. Changing their built-in profile removes it."
          value={<Button label="Create role" variant="secondary" onClick={() => open({ action: "create" })} />} />
        {roles.map((role) => (
          <SettingRow key={role.id} label={role.name} description={role.grants.map(permission).join(", ")}
            value={available.includes(role) && !members.some((m) => m.roleId === role.id) &&
              <Button label="Delete role" variant="secondary" onClick={() => open({ action: "delete", role })} />} />
        ))}
      </SettingRows>
      {roles.length > 0 && <SettingRows aria-label="Operator assignments">
        {members.map((holder) => (
          <SettingRow key={holder.person.id} label={<Person person={holder.person} inline showId />}
            description={roles.find((role) => role.id === holder.roleId)?.name ?? "No custom role"}
            value={(holder.roleId || available.length > 0) &&
              <Button label={holder.roleId ? "Remove role" : "Assign role"} variant="secondary"
                onClick={() => open({ action: holder.roleId ? "remove" : "assign", holder })} />} />
        ))}
      </SettingRows>}
      {dialog && <RoleDialog dialog={dialog} access={access} options={options} available={available} onClose={() => open(undefined)} />}
    </ContentStack>
  );
}

function RoleDialog({ dialog, access, options, available, onClose }: {
  dialog: Dialog; access: WorkspaceAccess; options: Grant[]; available: Role[]; onClose: () => void;
}) {
  const client = useQueryClient();
  const toast = useActionToast();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [roleId, setRoleId] = useState("");
  const [problem, setProblem] = useState("");
  const save = useMutation({
    mutationFn: (body: object) => readRoles(access, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: withRequestTimeout(),
    }),
    onSuccess: (data) => {
      client.setQueryData(["workspace-roles", ...sessionScopeKey(access)], data);
      toast.done("Roles updated");
      onClose();
    },
  });
  const title = { create: "Create role", delete: "Delete role", assign: "Assign role", remove: "Remove role" }[dialog.action];
  function submit() {
    if (save.isPending) return;
    const { action } = dialog;
    if (dialog.action === "create") {
      const message = workspaceNameProblem(name);
      if (message) return setProblem(message);
      const grants = options.filter((grant) => selected.includes(permission(grant)));
      if (!grants.length) return setProblem("Choose at least one permission.");
      if (new Set(grants.map((grant) => grant.capability)).size !== grants.length) return setProblem("Choose only one reach per permission.");
      save.mutate({ action, name, grants });
    } else if (dialog.action === "delete") {
      save.mutate({ action, id: dialog.role.id });
    } else {
      const id = dialog.holder.roleId ?? roleId;
      if (!id) return setProblem("Choose a role.");
      save.mutate({ action, id, member: dialog.holder.person.id });
    }
  }
  return (
    <FormDialog title={title} submitLabel={title} onClose={onClose} onSubmit={submit} isSubmitting={save.isPending}
      error={problem || (save.isError ? "Could not save. Check for a duplicate name or changed permissions and try again." : undefined)}>
      {dialog.action === "create" ? <>
        <TextInput label="Name" value={name} isRequired hasAutoFocus isDisabled={save.isPending}
          onChange={(value) => { setName(value ?? ""); setProblem(""); }} />
        <CheckboxList label="Permissions" description="Choose one reach per permission." value={selected} isRequired
          isDisabled={save.isPending} onChange={(values) => { setSelected(values); setProblem(""); }}>
          {options.map(permission).map((label) => <CheckboxListItem key={label} label={label} value={label} />)}
        </CheckboxList>
      </> : dialog.action === "delete" ? <Text>Delete {dialog.role.name}? This cannot be undone.</Text> : <>
        <Person person={dialog.holder.person} showId />
        {dialog.action === "assign" && <Selector label="Custom role" value={roleId} isRequired isDisabled={save.isPending}
          options={available.map((role) => ({ value: role.id, label: role.name, description: role.grants.map(permission).join(", ") }))}
          onChange={(value) => { setRoleId(value ?? ""); setProblem(""); }} />}
        <Text>This signs the member out. Their built-in permissions stay the same.</Text>
      </>}
    </FormDialog>
  );
}
