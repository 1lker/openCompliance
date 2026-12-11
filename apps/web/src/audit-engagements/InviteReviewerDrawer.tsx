import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { validateDraft } from "../members/validation";
import { memberInSentence, memberLabel, memberOptionDescription } from "../people/personRecord";
import { createRequestId } from "../shared/requestId";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { EngagementReviewer, InvitedPerson } from "./types";
import { useReviewerDirectory } from "./useReviewerDirectory";

type Mode = "member" | "new";

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

/**
 * Invites one reviewer to the engagement: an existing reviewer chosen by name, or a new person added to
 * the workspace as a reviewer. A new person's member ID is made from their name; nobody types an ID.
 */
export default function InviteReviewerDrawer({ access, isOpen, team, busy, error, onSubmit, onClose }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  team: readonly EngagementReviewer[];
  busy: boolean;
  error: string;
  onSubmit: (input: { requestId: string; lead: boolean; person: InvitedPerson }, displayName: string) => void;
  onClose: () => void;
}) {
  const [reloadKey, setReloadKey] = useState(0);
  const directory = useReviewerDirectory(access, isOpen, reloadKey);
  const [modeChoice, setModeChoice] = useState<Mode | null>(null);
  const [memberId, setMemberId] = useState<string>();
  const [displayName, setDisplayName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [oidcSubject, setOidcSubject] = useState("");
  const [lead, setLead] = useState(false);
  const [errors, setErrors] = useState<Partial<Record<"member" | "displayName" | "contactEmail" | "oidcSubject", string>>>({});
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const generated = useRef<{ name: string; id: string } | undefined>(undefined);
  const form = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    setModeChoice(null);
    setMemberId(undefined);
    setDisplayName("");
    setContactEmail("");
    setOidcSubject("");
    setLead(false);
    setErrors({});
    request.current = undefined;
    generated.current = undefined;
  }, [isOpen]);

  const onTeam = useMemo(() => new Set(team.filter((reviewer) => reviewer.removedAt === null).map((reviewer) => reviewer.memberId)), [team]);
  const method = directory.status === "ready" ? directory.signInMethod : undefined;
  const options = directory.status === "ready"
    ? directory.reviewers.filter((member) => member.deactivatedAt === null).map((member): PickerPerson => ({
      memberId: member.memberId,
      displayName: memberLabel(member),
      detail: memberOptionDescription(member, onTeam.has(member.memberId) ? undefined : member.contactEmail),
      disabledReason: onTeam.has(member.memberId) ? "Already on the audit team" : undefined,
    }))
    : [];
  const eligibleOptions = options.filter((option) => option.disabledReason === undefined);
  const hasEligibleExisting = eligibleOptions.length > 0;
  const mode: Mode = modeChoice ?? (directory.status === "ready" && !hasEligibleExisting ? "new" : "member");
  const selectedEligible = memberId !== undefined && eligibleOptions.some((option) => option.memberId === memberId);

  const trimmedName = displayName.trim();
  const trimmedSubject = oidcSubject.trim();
  const disabledReason = directory.status !== "ready"
    ? undefined
    : mode === "member"
      ? !hasEligibleExisting
        ? "Choose New person to add a reviewer."
        : !selectedEligible
          ? "Choose a reviewer."
          : undefined
      : method === "oidc" && !trimmedName && !trimmedSubject
        ? "Enter a name and identity provider subject."
        : !trimmedName
          ? "Enter a name."
          : method === "oidc" && !trimmedSubject
            ? "Enter the identity provider subject."
            : undefined;

  function submit() {
    if (busy || !method || disabledReason !== undefined) return;
    let person: InvitedPerson;
    let name: string;
    if (mode === "member") {
      const chosen = directory.status === "ready"
        ? directory.reviewers.find((member) => member.memberId === memberId && !onTeam.has(member.memberId))
        : undefined;
      if (!chosen) {
        setErrors({ member: "Choose a reviewer." });
        return;
      }
      person = { kind: "member", memberId: chosen.memberId };
      name = memberInSentence(chosen);
    } else {
      if (generated.current?.name !== trimmedName) {
        generated.current = { name: trimmedName, id: createRequestId(trimmedName || "reviewer") };
      }
      const generatedId = generated.current.id;
      const result = validateDraft({ memberId: generatedId, displayName, contactEmail, role: "reviewer", presets: [], oidcSubject }, method);
      if (result.errors) {
        setErrors({ displayName: result.errors.displayName, contactEmail: result.errors.contactEmail, oidcSubject: result.errors.oidcSubject });
        window.requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
        return;
      }
      person = {
        kind: "new",
        newMemberId: result.input.newMemberId,
        displayName: result.input.displayName,
        contactEmail: result.input.contactEmail,
        oidcSubject: result.input.oidcSubject,
      };
      name = result.input.displayName;
    }
    const key = JSON.stringify({ person, lead });
    if (request.current?.key !== key) request.current = { key, id: createRequestId("invite") };
    onSubmit({ requestId: request.current.id, lead, person }, name);
  }

  return (
    <FormDrawer isOpen={isOpen} title="Invite reviewer" subtitle="They see this engagement once it is released, until its access ends." size="wide"
      onClose={onClose} onSubmit={submit} submitLabel="Invite reviewer" isSubmitting={busy}
      isDirty={memberId !== undefined || displayName !== "" || contactEmail !== "" || oidcSubject !== "" || lead}
      isSubmitDisabled={directory.status !== "ready" || disabledReason !== undefined}
      disabledReason={disabledReason}
      error={error || undefined} formRef={form}>
      {directory.status === "loading" && <RegionSkeleton label="Loading reviewers" rows={3} />}
      {directory.status === "error" && (
        <PageFailure
          kind="load"
          title="Reviewers could not be loaded"
          onRetry={() => setReloadKey((k) => k + 1)}
        />
      )}
      {directory.status === "ready" && (
        <>
          <RadioList label="Who" value={mode} isDisabled={busy}
            onChange={(value) => { setModeChoice(value === "new" ? "new" : "member"); setErrors({}); }}>
            <RadioListItem value="member" label="Existing reviewer" />
            <RadioListItem value="new" label="New person" />
          </RadioList>
          {mode === "member" ? (
            hasEligibleExisting ? (
              <PersonPicker label="Reviewer" people={options} value={selectedEligible ? (memberId ?? "") : ""} isDisabled={busy}
                placeholder="Search by name"
                onChange={(value) => { setMemberId(value || undefined); setErrors({}); }}
                status={fieldStatus(errors.member)} />
            ) : (
              <Text as="p" color="secondary">
                {options.length === 0
                  ? "No reviewers in this workspace yet."
                  : "Every reviewer in this workspace is already on the audit team."}
              </Text>
            )
          ) : (
            <>
              <TextInput label="Name" value={displayName} onChange={(value) => { setDisplayName(value); setErrors((current) => ({ ...current, displayName: undefined })); }}
                isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
              <TextInput label="Email" type="email" value={contactEmail} isOptional isDisabled={busy} autoComplete="off" inputMode="email"
                onChange={(value) => { setContactEmail(value); setErrors((current) => ({ ...current, contactEmail: undefined })); }}
                status={fieldStatus(errors.contactEmail)} />
              {method === "oidc" && (
                <TextInput label="Identity provider subject" value={oidcSubject} isDisabled={busy} autoComplete="off"
                  autoCapitalize="none" hasSpellCheck={false}
                  description="The subject your identity provider sends for this person. The invitation completes at their first sign-in."
                  onChange={(value) => { setOidcSubject(value); setErrors((current) => ({ ...current, oidcSubject: undefined })); }}
                  status={fieldStatus(errors.oidcSubject)} />
              )}
            </>
          )}
          {(mode === "new" || hasEligibleExisting) && (
            <CheckboxInput label="Lead reviewer" description="Can complete the engagement."
              value={lead} onChange={setLead} isDisabled={busy} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
