import { useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { translate } from "../i18n/workspaceAdmin";
import { validateDraft } from "../members/validation";
import { memberInSentence, memberLabel, memberOptionDescription } from "../people/personRecord";
import { createRequestId } from "../shared/requestId";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { EngagementReviewer, InvitedPerson } from "./types";
import { useReviewerDirectory } from "./useReviewerDirectory";
import { useMissingInput } from "../ui/forms/useMissingInput";

type Mode = "member" | "new";

/** The invitation goes to a mailbox outside the organization, so its domain has an ending, as the server requires. */
const DOMAIN_WITH_ENDING = /@[^@]+\.[^@.]+$/;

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
  const { t: auditT } = useTranslation("audit-engagements");
  const [reloadKey, setReloadKey] = useState(0);
  const directory = useReviewerDirectory(access, isOpen, reloadKey);
  const [modeChoice, setModeChoice] = useState<Mode | null>(null);
  const [memberId, setMemberId] = useState<string>();
  const [displayName, setDisplayName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [oidcSubject, setOidcSubject] = useState("");
  const [lead, setLead] = useState(false);
  const [errors, setErrors] = useState<Partial<Record<"displayName" | "contactEmail" | "oidcSubject", string>>>({});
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
    ? directory.reviewers.map((member): PickerPerson => ({
      memberId: member.memberId,
      displayName: memberLabel(member),
      detail: memberOptionDescription(member, onTeam.has(member.memberId) ? undefined : member.contactEmail),
      disabledReason: onTeam.has(member.memberId) ? auditT("alreadyOnTheAuditTeam") : undefined,
    }))
    : [];
  const eligibleOptions = options.filter((option) => option.disabledReason === undefined);
  const hasEligibleExisting = eligibleOptions.length > 0;
  // With nobody left to pick, Existing reviewer is disabled and the drawer stays on New person.
  const mode: Mode = directory.status === "ready" && !hasEligibleExisting ? "new" : modeChoice ?? "member";
  const selectedEligible = memberId !== undefined && eligibleOptions.some((option) => option.memberId === memberId);

  const trimmedName = displayName.trim();

  function submit() {
    if (busy || !method || (mode === "member" ? !selectedEligible : !trimmedName)) return;
    let person: InvitedPerson;
    let name: string;
    if (mode === "member") {
      const chosen = directory.status === "ready"
        ? directory.reviewers.find((member) => member.memberId === memberId && !onTeam.has(member.memberId))
        : undefined;
      if (!chosen) return;
      person = { kind: "member", memberId: chosen.memberId };
      name = memberInSentence(chosen);
    } else {
      if (generated.current?.name !== trimmedName) {
        generated.current = { name: trimmedName, id: createRequestId(trimmedName || "reviewer") };
      }
      const generatedId = generated.current.id;
      const result = validateDraft({ memberId: generatedId, displayName, contactEmail, role: "reviewer", presets: [], oidcSubject }, method);
      const contactEmailError = result.errors?.contactEmail
        ?? (contactEmail.trim() && !DOMAIN_WITH_ENDING.test(contactEmail.trim()) ? translate("members.validation.email") : undefined);
      if (result.errors || contactEmailError) {
        setErrors({ displayName: result.errors?.displayName, contactEmail: contactEmailError, oidcSubject: result.errors?.oidcSubject });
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

  const { showMissing, missingStatus } = useMissingInput(directory.status !== "ready" ? null
    : mode === "member" ? (selectedEligible ? null : ["reviewer", auditT("chooseAReviewer")])
      : trimmedName ? null : ["name", auditT("enterAName")], isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={auditT("inviteReviewer")} size="wide"
      onClose={onClose} onSubmit={submit} submitLabel={auditT("inviteReviewer")} isSubmitting={busy}
      isDirty={memberId !== undefined || displayName !== "" || contactEmail !== "" || oidcSubject !== "" || lead}
      isSubmitDisabled={directory.status !== "ready"}
      onMissing={showMissing}
      error={error || undefined} formRef={form}>
      {directory.status === "loading" && <RegionSkeleton label={auditT("loadingReviewers")} rows={3} />}
      {directory.status === "error" && (
        <PageFailure
          kind="load"
          title={auditT("reviewersCouldNotBeLoaded")}
          onRetry={() => setReloadKey((k) => k + 1)}
        />
      )}
      {directory.status === "ready" && (
        <>
          <RadioList label={auditT("who")} labelTooltip={auditT("theySeeThisEngagementOnceItIsReleasedUntil")} value={mode} isDisabled={busy}
            onChange={(value) => { setModeChoice(value === "new" ? "new" : "member"); setErrors({}); }}>
            <RadioListItem value="member" label={auditT("existingReviewer")} isDisabled={!hasEligibleExisting}
              description={hasEligibleExisting
                ? undefined
                : options.length === 0
                  ? auditT("noReviewersInThisWorkspaceYet2")
                  : auditT("everyReviewerInThisWorkspaceIsAlreadyOnThe")} />
            <RadioListItem value="new" label={auditT("newPerson")} />
          </RadioList>
          {mode === "member" ? (
            <PersonPicker label={auditT("reviewer")} status={missingStatus("reviewer")} people={options} value={selectedEligible ? (memberId ?? "") : ""} isDisabled={busy}
              placeholder={auditT("searchByName")}
              onChange={(value) => { setMemberId(value || undefined); setErrors({}); }} />
          ) : (
            <>
              <TextInput label={auditT("name")} value={displayName} onChange={(value) => { setDisplayName(value); setErrors((current) => ({ ...current, displayName: undefined })); }}
                isDisabled={busy} autoComplete="off" status={missingStatus("name") ?? (fieldStatus(errors.displayName))} />
              <TextInput label={auditT("email")} type="email" value={contactEmail} isOptional isDisabled={busy} autoComplete="off" inputMode="email"
                onChange={(value) => { setContactEmail(value); setErrors((current) => ({ ...current, contactEmail: undefined })); }}
                status={fieldStatus(errors.contactEmail)} />
              {method === "oidc" && (
                <TextInput label={auditT("identityProviderSubject")} value={oidcSubject} isOptional isDisabled={busy} autoComplete="off"
                  autoCapitalize="none" hasSpellCheck={false}
                  labelTooltip={auditT("onlyWhenYouKnowItWithoutItTheirFirst")}
                  onChange={(value) => { setOidcSubject(value); setErrors((current) => ({ ...current, oidcSubject: undefined })); }}
                  status={fieldStatus(errors.oidcSubject)} />
              )}
            </>
          )}
          <CheckboxInput label={auditT("leadReviewer")} description={auditT("canCompleteTheEngagement")}
            value={lead} onChange={setLead} isDisabled={busy} />
        </>
      )}
    </FormDrawer>
  );
}
