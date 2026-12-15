import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { GDPR_ROLE_LABELS, type GdprProfile, type GdprProfileInput, type GdprWorkspaceRole } from "./transport";

const ROLE_DESCRIPTIONS: Record<GdprWorkspaceRole, string> = {
  controller: "You decide why and how personal data is processed.",
  processor: "You process personal data only on your customers' instructions.",
  controller_and_processor: "You do both, for different processing.",
};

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
  const [role, setRole] = useState<GdprWorkspaceRole | "">(profile?.role ?? "");
  const [dpo, setDpo] = useState(profile?.dpoContact ?? "");
  const [representative, setRepresentative] = useState(profile?.representativeContact ?? "");
  const [authority, setAuthority] = useState(profile?.leadSupervisoryAuthority ?? "");

  const isDirty = role !== (profile?.role ?? "")
    || dpo !== (profile?.dpoContact ?? "")
    || representative !== (profile?.representativeContact ?? "")
    || authority !== (profile?.leadSupervisoryAuthority ?? "");
  const disabledReason = !role
    ? "Choose whether you act as a controller, a processor or both."
    : tooLong(dpo, TEXT_MAX) || tooLong(representative, TEXT_MAX)
      ? `Keep each contact on one line, up to ${TEXT_MAX} characters.`
      : tooLong(authority, TITLE_MAX)
        ? `Keep the supervisory authority to ${TITLE_MAX} characters.`
        : undefined;

  function submit() {
    if (busy || disabledReason || !role) return;
    onSave({
      role,
      dpoContact: textOrNull(dpo),
      representativeContact: textOrNull(representative),
      leadSupervisoryAuthority: textOrNull(authority),
    });
  }

  return (
    <FormDrawer
      title="GDPR role"
      subtitle="What the GDPR asks of you depends on your role."
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save GDPR role"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error}
    >
      <RadioList label="Your role" value={role} onChange={(value) => setRole(value as GdprWorkspaceRole)} isDisabled={busy}>
        {(Object.keys(GDPR_ROLE_LABELS) as GdprWorkspaceRole[]).map((value) => (
          <RadioListItem key={value} value={value} label={GDPR_ROLE_LABELS[value]} description={ROLE_DESCRIPTIONS[value]} />
        ))}
      </RadioList>
      <TextInput
        label="Data protection officer"
        description="Name and contact, when you have designated one."
        value={dpo}
        onChange={setDpo}
        isDisabled={busy}
        isOptional
      />
      <TextInput
        label="Representative in the Union"
        description="Name and contact, when you are established outside the Union."
        value={representative}
        onChange={setRepresentative}
        isDisabled={busy}
        isOptional
      />
      <TextInput
        label="Lead supervisory authority"
        value={authority}
        onChange={setAuthority}
        isDisabled={busy}
        isOptional
      />
    </FormDrawer>
  );
}
