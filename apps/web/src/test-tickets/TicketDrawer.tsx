import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { customRuleHref } from "../custom-rules/useDefineCustomRule";
import { testRecordHref } from "../test-catalog/route";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  draftedTicket, mayIdentify, mayStillExist, TICKET_DESCRIPTION_MAX, TICKET_PROVIDER_NAMES, TICKET_TITLE_MAX, ticketFailure,
} from "./text";
import { openTestTicket, ticketKeys, type TestTicket, type TicketDraft } from "./transport";

/** Rows the description opens with: enough to read a usual draft without scrolling inside the field. */
const DESCRIPTION_ROWS = 14;

/** Where a new ticket goes, in one line: `Jira, example.atlassian.net, Platform (PLAT), Task`. */
export function destinationText({ provider, accountName, targetName, issueTypeName }: TicketDraft["destination"]): string {
  return [TICKET_PROVIDER_NAMES[provider], accountName, targetName, issueTypeName].filter(Boolean).join(", ");
}

/**
 * The ticket exactly as it will be sent (DESIGN.md pattern 1.6, form drawer). The person reads and edits it here;
 * nothing leaves Open Compliance until they press the button.
 */
export function TicketDrawer({ access, ruleId, custom, draft, last, onClose }: {
  access: WorkspaceAccess;
  ruleId: string;
  custom: boolean;
  draft: TicketDraft;
  /** The latest ticket opened from the test. Where it may still be open, the person confirms that they want another. */
  last: TestTicket | null;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const { provider } = draft.destination;
  const name = TICKET_PROVIDER_NAMES[provider];
  const [drafted] = useState(() => draftedTicket(
    draft, `${window.location.origin}${custom ? customRuleHref(ruleId) : testRecordHref(ruleId)}`,
  ));
  const [title, setTitle] = useState(drafted.title);
  const [description, setDescription] = useState(drafted.description);
  const [named, setNamed] = useState(false);
  const [another, setAnother] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const earlier = last && mayStillExist(last) ? last : undefined;

  // The checkbox swaps the drafted list for the other one. Once the person edited that list, the text is theirs.
  const current = named ? drafted.failing.named : drafted.failing.counted;
  const listEdited = !description.includes(current);
  const include = (names: boolean) => {
    setNamed(names);
    setDescription(description.replace(current, () => (names ? drafted.failing.named : drafted.failing.counted)));
  };

  const open = useMutation({
    mutationFn: () => openTestTicket(access, ruleId, {
      title: title.trim(), description: description.trim(), destination: draft.destination, another: Boolean(earlier) && another,
    }),
    onSuccess: (view) => {
      queryClient.setQueryData(ticketKeys.test(access, ruleId), view);
      onClose();
      toast.done(t("tickets.opened", { key: view.ticket?.key ?? name }));
    },
    // Another member may have opened one meanwhile, or the tracker may have created this one.
    onError: () => void queryClient.invalidateQueries({ queryKey: ticketKeys.test(access, ruleId) }),
  });

  const problem = (value: string, max: number, empty: string) => {
    if (!submitted) return undefined;
    if (value.trim() === "") return { type: "error" as const, message: empty };
    return [...value.trim()].length > max
      ? { type: "error" as const, message: t("tickets.tooLong", { max }) } : undefined;
  };
  const valid = (value: string, max: number) => value.trim() !== "" && [...value.trim()].length <= max;

  return (
    <FormDrawer
      title={t("tickets.open")}
      subtitle={destinationText(draft.destination)}
      size="wide"
      submitLabel={t("tickets.openIn", { name })}
      isSubmitting={open.isPending}
      isDirty={title !== drafted.title || description !== drafted.description}
      error={open.error ? ticketFailure(open.error, provider, "open") : undefined}
      onSubmit={() => {
        setSubmitted(true);
        if (!open.isPending && (!earlier || another) && valid(title, TICKET_TITLE_MAX) && valid(description, TICKET_DESCRIPTION_MAX)) open.mutate();
      }}
      onClose={onClose}
    >
      <Banner status="info" title={t("tickets.leaves", { name })} description={t("tickets.leavesHint")} />
      {earlier && (
        <CheckboxInput
          label={t("tickets.another")}
          description={earlier.key
            ? t("tickets.anotherHint", { key: earlier.key, name: TICKET_PROVIDER_NAMES[earlier.provider] })
            : t("tickets.anotherHintNoLink", { name: TICKET_PROVIDER_NAMES[earlier.provider] })}
          value={another}
          isRequired
          isDisabled={open.isPending}
          status={submitted && !another ? { type: "error", message: t("tickets.anotherRequired") } : undefined}
          onChange={setAnother}
        />
      )}
      <TextInput label={t("tickets.title")} value={title} onChange={setTitle} isDisabled={open.isPending}
        status={problem(title, TICKET_TITLE_MAX, t("tickets.titleRequired"))} />
      <TextArea label={t("tickets.description")} value={description} onChange={setDescription} rows={DESCRIPTION_ROWS}
        isDisabled={open.isPending} status={problem(description, TICKET_DESCRIPTION_MAX, t("tickets.descriptionRequired"))} />
      {mayIdentify(draft) && (
        <CheckboxInput
          label={t("tickets.names")}
          description={listEdited ? t("tickets.namesEdited") : t("tickets.namesHint", { name })}
          value={named}
          isDisabled={open.isPending || listEdited}
          onChange={include}
        />
      )}
    </FormDrawer>
  );
}
