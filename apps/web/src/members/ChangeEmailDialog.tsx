import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { hasDisplayName } from "../people/personRecord";
import { readSaml, samlKey } from "../settings/saml";
import { FormDialog } from "../ui/overlay/Dialogs";
import { memberLabel } from "./memberText";
import { isPendingInvitation } from "./signInLinkText";
import type { MemberRow, SignInMethod } from "./transport";
import { isEmail } from "./validation";

/** Gives a member another contact email, or their first, and says what ends with the old one. */
export default function ChangeEmailDialog({ access, member, isSelf, method, busy, error, onSubmit, onClose }: {
  access: WorkspaceAccess;
  member: MemberRow;
  isSelf: boolean;
  method: SignInMethod;
  busy: boolean;
  error: string;
  onSubmit: (email: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [email, setEmail] = useState(member.contactEmail ?? "");
  const [invalid, setInvalid] = useState(false);
  const name = hasDisplayName(member) ? memberLabel(member) : t("members.memberFallback");
  // The same address in another letter case ends nothing on the server.
  const typed = email.trim();
  const current = member.contactEmail ?? "";
  const rewritten = typed !== current && typed.toLowerCase() === current.trim().toLowerCase();
  const localSignIn = method === "accessCode";
  const saml = useQuery({
    queryKey: samlKey(access),
    queryFn: ({ signal }) => readSaml(access, signal),
    enabled: isSelf && localSignIn && current !== "",
  }).data?.connection;
  // Your session outlives the change unless the new address has to sign in with SAML and the present one does not.
  const samlDomains = isSelf && saml?.enforced && saml.recoveryMember !== member.memberId
    && !saml.domains.includes(current.trim().toLowerCase().split("@").at(-1) ?? "")
    ? saml.domains.join(", ") : "";
  const effects: string[] = !current ? (localSignIn ? [t("members.editEmail.first")] : [])
    : rewritten ? []
    : isPendingInvitation(member) ? [t("members.editEmail.invited")]
    : [
      isSelf ? t("members.editEmail.own") : t("members.editEmail.effect", { name }),
      ...(localSignIn ? [t("members.editEmail.unlinked")] : []),
      ...(samlDomains ? [t("members.editEmail.saml", { domains: samlDomains })] : []),
    ];

  function submit() {
    if (busy) return;
    if (!isEmail(typed)) {
      setInvalid(true);
      return;
    }
    if (typed === member.contactEmail) onClose();
    else onSubmit(typed);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("members.editEmail.title", { name: memberLabel(member) })}
      subtitle={hasDisplayName(member) ? undefined : member.memberId}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("members.editEmail.save")}
      isSubmitting={busy}
      isDirty={typed !== current}
      error={error || undefined}
    >
      <TextInput
        label={t("members.contactEmail")}
        type="email"
        inputMode="email"
        autoComplete="off"
        value={email}
        onChange={(value) => { setEmail(value ?? ""); setInvalid(false); }}
        hasAutoFocus
        isRequired
        isDisabled={busy}
        status={invalid ? { type: "error", message: t("members.editEmail.invalid") } : undefined}
      />
      {effects.length > 0 && <Text as="p" color="secondary">{effects.join(" ")}</Text>}
    </FormDialog>
  );
}
