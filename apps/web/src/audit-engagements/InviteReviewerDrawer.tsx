import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { validateDraft } from "../members/validation";
import { createRequestId } from "./helpers";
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
  const directory = useReviewerDirectory(access, isOpen);
  const [mode, setMode] = useState<Mode>("member");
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
    setMode("member");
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
    ? directory.reviewers.filter((member) => member.deactivatedAt === null).map((member) => ({
      value: member.memberId,
      label: member.displayName?.trim() || member.memberId,
      description: onTeam.has(member.memberId) ? "Already on the audit team" : member.contactEmail ?? undefined,
      isDisabled: onTeam.has(member.memberId),
    }))
    : [];

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !method) return;
    let person: InvitedPerson;
    let name: string;
    if (mode === "member") {
      const chosen = directory.status === "ready" ? directory.reviewers.find((member) => member.memberId === memberId) : undefined;
      if (!chosen) {
        setErrors({ member: "Choose a reviewer." });
        return;
      }
      person = { kind: "member", memberId: chosen.memberId };
      name = chosen.displayName?.trim() || chosen.memberId;
    } else {
      const trimmedName = displayName.trim();
      if (generated.current?.name !== trimmedName) {
        generated.current = { name: trimmedName, id: createRequestId(trimmedName || "reviewer") };
      }
      const generatedId = generated.current.id;
      const result = validateDraft({ memberId: generatedId, displayName, contactEmail, role: "reviewer", oidcSubject }, method);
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

  function close() {
    if (!busy) onClose();
  }

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) close(); }} purpose="form" label="Invite reviewer" width={480}>
      <DrawerHeader
        title="Invite reviewer"
        subtitle="They see this engagement once it is released, until its access ends."
        onOpenChange={(open) => { if (!open) close(); }}
      />
      <form ref={form} noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          {directory.status === "loading" && <Spinner label="Loading reviewers" />}
          {directory.status === "error" && (
            <Banner status="error" role="alert" title="Reviewers could not be loaded" description="Close this panel and try again." />
          )}
          {directory.status === "ready" && (
            <FormLayout defaultOptionality="required">
              <RadioList label="Who" value={mode} isDisabled={busy}
                onChange={(value) => { setMode(value === "new" ? "new" : "member"); setErrors({}); }}>
                <RadioListItem value="member" label="Existing reviewer" />
                <RadioListItem value="new" label="New person" />
              </RadioList>
              {mode === "member" ? (
                options.length > 0 ? (
                  <Selector label="Reviewer" options={options} value={memberId} width="100%" isDisabled={busy}
                    placeholder="Choose by name"
                    onChange={(value) => { setMemberId(value ?? undefined); setErrors({}); }}
                    status={fieldStatus(errors.member)} />
                ) : (
                  <Text as="p" type="supporting" color="secondary">
                    No reviewers in this workspace yet. Choose New person to add one.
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
              <CheckboxInput label="Lead reviewer" description="The lead reviewer can complete the engagement."
                value={lead} onChange={setLead} isDisabled={busy} />
            </FormLayout>
          )}
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
            <Button type="submit" label="Invite reviewer" variant="primary" isLoading={busy}
              isDisabled={busy || directory.status !== "ready" || (mode === "member" && options.length === 0)} />
          </HStack>
        </VStack>
      </form>
    </Drawer>
  );
}
