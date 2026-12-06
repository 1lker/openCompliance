import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { newRequestId } from "../framework-packs/transport";
import { bounded } from "../program-scope/useScopeRecords";
import type { StarterLibrary } from "../starter-controls/transport";
import { Mark } from "../ui/marks/Mark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads } from "./queries";
import { planTemplate, type SkippedControl } from "./templatePlan";
import type { PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, writePolicy, type PolicyRevision } from "./transport";

/** A list read through the query cache, as the drawer needs it. */
export type TemplateRead<T> = { data: T | undefined; status: string; refetch: () => void };

/** The draft a template created, and the controls it names that the draft is not linked to. */
export type TemplateDraft = { revision: PolicyRevision; template: PolicyTemplate; notLinked: SkippedControl[] };

/**
 * One template's attempt to become a draft. The request ids belong to the template, so a retry replays the same
 * draft whatever the workspace's controls have become since; the link id follows the controls it links.
 */
type Attempt = { create: string; link: string; controls: string; saved?: PolicyRevision; reported?: boolean };

/**
 * Starts a policy from a starter template: an ordinary draft with the template's text, linked to the adopted
 * starter controls the template names. The draft can be saved with placeholders; the server refuses to submit it
 * while one is left.
 */
export default function TemplateDrawer({ access, isOpen, initialId, templates, library, onClose, onCreated, onSaved, onScopeFailure }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  /** The template chosen when the drawer opens. */
  initialId?: string;
  templates: TemplateRead<PolicyTemplate[]>;
  library: TemplateRead<StarterLibrary>;
  onClose: () => void;
  onCreated: (draft: TemplateDraft) => void;
  /** A draft was saved that the drawer has not linked yet: the register must show it even if the drawer closes now. */
  onSaved: () => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [chosen, setChosen] = useState<string>();
  const [error, setError] = useState("");
  const attempts = useRef(new Map<string, Attempt>());
  const lifetime = useRef<AbortController | null>(null);

  const create = useMutation({
    mutationFn: async ({ template, controlIds, attempt, signal }: {
      template: PolicyTemplate; controlIds: string[]; attempt: Attempt; signal: AbortSignal;
    }) => {
      const draft = normalizePolicyDraft(template.title, template.content);
      if (!draft) throw new Error("The template cannot be saved as a policy");
      const revision = await writePolicy(access, { kind: "create", draft }, attempt.create, signal);
      attempt.saved = revision;
      const links = controlIds.length > 0 ? await linkPolicyControls(access, revision.policyId, controlIds, attempt.link, signal) : [];
      return { revision, links };
    },
    onSuccess: ({ revision, links }) => invalidateLinkReads(queryClient, access, revision.policyId, links),
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setChosen(initialId);
    setError("");
    attempts.current = new Map();
    create.reset();
    return () => controller.abort();
  }, [isOpen]);

  const failed = (read: TemplateRead<unknown>) => read.status === "error" || read.status === "unavailable";
  const template = templates.data?.find(({ id }) => id === chosen);
  const plan = template && library.data ? planTemplate(template, library.data) : undefined;
  const options = (templates.data ?? []).map(({ id, title }) => ({ value: id, label: title }));
  const missing = !template ? "Choose a template."
    : !plan ? (failed(library) ? "The controls could not be loaded." : "Loading the controls.") : "";
  const retryable = [templates, library].filter((read) => read.status === "error");
  const loadFailure = failed(templates) ? "Could not load the templates." : failed(library) ? "Could not load the controls." : undefined;

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !template || !plan || create.isPending) return;
    const controlIds = plan.links.map((link) => link.controlId);
    const controls = controlIds.join(",");
    const attempt = attempts.current.get(template.id) ?? { create: newRequestId(), link: newRequestId(), controls };
    if (attempt.controls !== controls) Object.assign(attempt, { link: newRequestId(), controls });
    attempts.current.set(template.id, attempt);
    setError("");
    try {
      const { revision } = await create.mutateAsync({ template, controlIds, attempt, signal: bounded(signal) });
      attempts.current.delete(template.id);
      onCreated({ revision, template, notLinked: plan.skipped });
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        attempts.current.delete(template.id);
        setError("This request conflicts with a saved operation. Choose the template again.");
      } else if (attempt.saved) {
        if (!attempt.reported) {
          attempt.reported = true;
          onSaved();
        }
        setError("The draft was saved, but it could not be linked to its controls. Try again to finish linking it.");
      } else {
        setError("Could not create the draft. Try again.");
      }
    }
  }

  return (
    <FormDrawer isOpen={isOpen} title="Start from a template" size="wide" isDirty={chosen !== initialId}
      subtitle="Creates a draft you can edit. Nothing is in force until it is approved."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Create draft" isSubmitting={create.isPending}
      disabledReason={missing || undefined} error={error || undefined}>
      {loadFailure && (
        <Banner status="error" role="alert" collapsible={false} title={loadFailure}
          description={retryable.length === 0 ? "Reload the page to try again." : undefined}
          endContent={retryable.length > 0 ? <Button label="Retry" variant="secondary" onClick={() => retryable.forEach((read) => read.refetch())} /> : undefined} />
      )}
      <Selector label="Template" options={options} value={chosen}
        onChange={(value) => { setChosen(value ?? undefined); setError(""); }}
        hasSearch searchPlaceholder="Search templates by title" isDisabled={create.isPending || !templates.data}
        isLoading={!templates.data && !failed(templates)}
        placeholder={templates.data ? "Choose a template" : "Loading templates"} emptyText="No templates match." width="100%" />
      {template && plan && <TemplateSummary template={template} plan={plan} />}
    </FormDrawer>
  );
}

function TemplateSummary({ template, plan }: { template: PolicyTemplate; plan: ReturnType<typeof planTemplate> }) {
  const count = template.placeholders.length;
  return (
    <VStack gap={4}>
      <Text as="p" dir="auto">{template.purpose}</Text>
      <MetadataList>
        <MetadataListItem label="Placeholders to fill in">{count}</MetadataListItem>
        <MetadataListItem label="Active frameworks">
          {plan.frameworks.length === 0 ? (
            <Text as="span" color="secondary">None lists this policy</Text>
          ) : (
            <VStack gap={2}>
              {plan.frameworks.map((served) => (
                <Text as="span" key={`${served.framework}/${served.edition}`}>
                  <Mark kind="framework" id={served.framework}><Text as="span">{served.name}</Text></Mark>
                  <Text as="span" type="supporting" color="secondary"> {served.codes.join(", ")}</Text>
                </Text>
              ))}
            </VStack>
          )}
        </MetadataListItem>
      </MetadataList>
      {count > 0 && (
        <Text as="p" type="supporting" color="secondary">
          The draft can be saved with placeholders left. It cannot be submitted for review until each one is replaced.
        </Text>
      )}
      <Divider />
      <VStack gap={2}>
        <Heading level={3} accessibilityLevel={2}>Linked to</Heading>
        {plan.links.length === 0 ? (
          <Text as="p" color="secondary">The draft is linked to no control.</Text>
        ) : (
          <List aria-label="Controls the draft is linked to" hasDividers edge="flush">
            {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
          </List>
        )}
      </VStack>
      {plan.skipped.length > 0 && (
        <>
          <Divider />
          <VStack gap={2}>
            <Heading level={3} accessibilityLevel={2}>Not linked</Heading>
            <Text as="p" type="supporting" color="secondary">
              {plan.skipped.length === 1 ? "This control is not added yet. Add it, then link the policy to it."
                : "These controls are not added yet. Add them, then link the policy to them."}
            </Text>
            <List aria-label="Controls the draft is not linked to" hasDividers edge="flush">
              {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
            </List>
          </VStack>
        </>
      )}
    </VStack>
  );
}
