import { Divider } from "@astryxdesign/core/Divider";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { StarterLibrary } from "../starter-controls/transport";
import { ContentStack, Facts, PageFailure, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads, policyKeys, policyLinkKeys } from "./queries";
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
    onSuccess: ({ revision, links }) => {
      queryClient.removeQueries({ queryKey: policyKeys.list(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: policyLinkKeys.policyChoices(access), exact: true });
      return invalidateLinkReads(queryClient, access, revision.policyId, links);
    },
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
  const missing = !templates.data
    ? (failed(templates) ? "The templates could not be loaded." : "Loading the templates.")
    : !template ? "Choose a template."
      : !plan ? (failed(library) ? "The controls could not be loaded." : "Loading the controls.") : "";
  const failedReads: { label: string; read: TemplateRead<unknown> }[] = [
    ...(failed(templates) ? [{ label: "templates", read: templates }] : []),
    ...(failed(library) ? [{ label: "controls", read: library }] : []),
  ];
  const loadFailure = failedReads.length === 2
    ? "Could not load the templates and controls."
    : failedReads[0]
      ? `Could not load the ${failedReads[0].label}.`
      : undefined;
  const canRetry = failedReads.length > 0 && failedReads.every(({ read }) => read.status === "error");

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !template || !plan || create.isPending) return;
    const controlIds = plan.links.map((link) => link.controlId);
    const controls = controlIds.join(",");
    const attempt = attempts.current.get(template.id) ?? { create: createRequestId(), link: createRequestId(), controls };
    if (attempt.controls !== controls) Object.assign(attempt, { link: createRequestId(), controls });
    attempts.current.set(template.id, attempt);
    setError("");
    try {
      const { revision } = await create.mutateAsync({ template, controlIds, attempt, signal: withRequestTimeout(signal) });
      attempts.current.delete(template.id);
      onCreated({ revision, template, notLinked: plan.skipped });
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") {
        attempts.current.delete(template.id);
        setError("This request conflicts with a saved operation. Choose the template again.");
      } else if (attempt.saved) {
        if (!attempt.reported) {
          attempt.reported = true;
          void queryClient.invalidateQueries({ queryKey: policyKeys.list(access), exact: true });
          void queryClient.invalidateQueries({ queryKey: policyLinkKeys.policyChoices(access), exact: true });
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
        <PageFailure
          kind="load"
          title={loadFailure}
          description={!canRetry ? "Reload the page to try again." : undefined}
          onRetry={canRetry ? () => failedReads.forEach(({ read }) => read.refetch()) : undefined}
        />
      )}
      <Selector label="Template" options={options} value={chosen}
        onChange={(value) => { setChosen(value ?? undefined); setError(""); }}
        hasSearch searchPlaceholder="Search templates by title" isDisabled={create.isPending || !templates.data}
        isLoading={!templates.data && !failed(templates)}
        placeholder={templates.data ? "Choose a template" : failed(templates) ? "Templates could not be loaded" : "Loading templates"} emptyText="No templates match." />
      {template && plan && <TemplateSummary template={template} plan={plan} />}
    </FormDrawer>
  );
}

function TemplateSummary({ template, plan }: { template: PolicyTemplate; plan: ReturnType<typeof planTemplate> }) {
  const count = template.placeholders.length;
  return (
    <ContentStack>
      <Text as="p" dir="auto">{template.purpose}</Text>
      <Facts
        placement="stack"
        items={[
          { label: "Placeholders to fill in", value: <Text as="span" hasTabularNumbers>{count}</Text> },
          {
            label: "Active frameworks",
            value: plan.frameworks.length === 0 ? (
              <Text as="span" color="secondary">None lists this policy</Text>
            ) : (
              <TightStack>
                {plan.frameworks.map((served) => (
                  <Mark key={`${served.framework}/${served.edition}`} kind="framework" id={served.framework}>
                    <Text>
                      {served.name}
                      {served.codes.length > 0 && (
                        <>{" "}<Text as="span" type="supporting" color="secondary">{served.codes.join(", ")}</Text></>
                      )}
                    </Text>
                  </Mark>
                ))}
              </TightStack>
            ),
          },
        ]}
      />
      {count > 0 && (
        <Text as="p" color="secondary">
          The draft can be saved with placeholders left. It cannot be submitted for review until each one is replaced.
        </Text>
      )}
      <Divider />
      <PeekBlock title="Linked to">
        {plan.links.length === 0 ? (
          <Text as="p" color="secondary">The draft is linked to no control.</Text>
        ) : (
          <Rows aria-label="Controls the draft is linked to">
            {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
          </Rows>
        )}
      </PeekBlock>
      {plan.skipped.length > 0 && (
        <>
          <Divider />
          <PeekBlock title="Not linked">
            <Text as="p" color="secondary">
              {plan.skipped.length === 1 ? "This control is not added yet. Add it, then link the policy to it."
                : "These controls are not added yet. Add them, then link the policy to them."}
            </Text>
            <Rows aria-label="Controls the draft is not linked to">
              {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
            </Rows>
          </PeekBlock>
        </>
      )}
    </ContentStack>
  );
}
