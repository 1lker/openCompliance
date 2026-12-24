import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { GDPR_ROLES, type GdprProfile, type GdprProfileInput, type GdprWorkspaceRole } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** A blank text is sent as `null`; anything else trimmed. */
function textOrNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function tooLong(value: string, maximum: number): boolean {
  return [...value.trim()].length > maximum || /\p{Cc}/u.test(value.trim());
}

/** DESIGN.md pattern 2: the form that records the workspace's GDPR role. */
export default function GdprRoleDrawer({
  profile,
  busy,
  error,
  onSave,
  onClose,
}: {
  profile: GdprProfile | null;
  busy: boolean;
  error: string | undefined;
  onSave: (input: GdprProfileInput) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("privacy");
  const [role, setRole] = useState<GdprWorkspaceRole | "">(profile?.role ?? "");
  const [dpo, setDpo] = useState(profile?.dpoContact ?? "");
  const [representative, setRepresentative] = useState(profile?.representativeContact ?? "");
  const [authority, setAuthority] = useState(profile?.leadSupervisoryAuthority ?? "");

  const isDirty = role !== (profile?.role ?? "")
    || dpo !== (profile?.dpoContact ?? "")
    || representative !== (profile?.representativeContact ?? "")
    || authority !== (profile?.leadSupervisoryAuthority ?? "");

  function submit() {
    if (busy || !role) return;
    onSave({
      role,
      dpoContact: textOrNull(dpo),
      representativeContact: textOrNull(representative),
      leadSupervisoryAuthority: textOrNull(authority),
    });
  }

  const { showMissing, missingStatus } = useMissingInput(!role ? ["role", t("gdpr.choose")]
    : tooLong(dpo, TEXT_MAX) ? ["dpo", t("gdpr.contactLimit", { limit: formatInlineCount(TEXT_MAX) })]
      : tooLong(representative, TEXT_MAX) ? ["representative", t("gdpr.contactLimit", { limit: formatInlineCount(TEXT_MAX) })]
        : tooLong(authority, TITLE_MAX) ? ["authority", t("gdpr.authorityLimit", { limit: formatInlineCount(TITLE_MAX) })] : null);
  return (
    <FormDrawer
      title={t("gdpr.role")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("gdpr.save")}
      cancelLabel={t("actions.cancel")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing}
      error={error}
    >
      <RadioList label={t("gdpr.yourRole")} status={missingStatus("role")} labelTooltip={t("gdpr.roleHelp")} value={role} onChange={(value) => setRole(value as GdprWorkspaceRole)} isDisabled={busy}>
        {GDPR_ROLES.map((value) => (
          <RadioListItem
            key={value}
            value={value}
            label={t(`gdpr.roles.${value}`)}
            description={t(`gdpr.descriptions.${value}`)}
          />
        ))}
      </RadioList>
      <TextInput
        label={t("gdpr.officer")} status={missingStatus("dpo")}
        labelTooltip={t("gdpr.officerHelp")}
        value={dpo}
        onChange={setDpo}
        isDisabled={busy}
        isOptional
      />
      <TextInput
        label={t("gdpr.representative")} status={missingStatus("representative")}
        labelTooltip={t("gdpr.representativeHelp")}
        value={representative}
        onChange={setRepresentative}
        isDisabled={busy}
        isOptional
      />
      <TextInput
        label={t("gdpr.authority")} status={missingStatus("authority")}
        value={authority}
        onChange={setAuthority}
        isDisabled={busy}
        isOptional
      />
    </FormDrawer>
  );
}
