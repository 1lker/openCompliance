import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useBlocker } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../requestTimeout";
import { useActionToast } from "../ui/feedback";
import { Actions, InlineRow, PageFailure, Region, SettingControlPair, SettingRow, SettingRows } from "../ui/layout";
import { DiscardChangesDialog } from "../ui/overlay/Dialogs";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import {
  notificationChoiceKeys,
  readMyPreferences,
  readWorkspaceDefaults,
  saveMyPreferences,
  saveWorkspaceDefaults,
  type ChoiceInput,
  type DigestCadence,
  type MyNotificationPreferences,
  type NotificationCategory,
  type NotificationChoice,
  type WorkspaceDefault,
} from "./choicesTransport";

/** What each kind of event is, in the member's words, and what it covers. */
export const categoryText: Record<NotificationCategory, { label: string; description: string }> = {
  assignments: {
    label: "Assigned to me",
    description: "Evidence requests, tasks and policies given to you, and comments that mention you.",
  },
  approvals: {
    label: "Approvals",
    description: "When your approval is asked for, and when a decision is recorded.",
  },
  due_reminders: {
    label: "Reminders",
    description: "Reminders about work due or overdue, such as a policy to acknowledge.",
  },
  auditor_follow_ups: {
    label: "Auditor follow-ups",
    description: "Questions an auditor asks, the replies, and when one is resolved.",
  },
  failed_checks: {
    label: "Failed checks",
    description: "Checks that failed, one message for each collection run.",
  },
  connector_health: {
    label: "Connector health",
    description: "A connector that needs attention or lost its access.",
  },
  engagement_access: {
    label: "Audit access",
    description: "When you are given access to an audit.",
  },
};

const choiceLabels: Record<NotificationChoice, string> = {
  immediate: "As it happens",
  digest: "In the digest",
  off: "Off",
};

/** The email choice as its menu says it, so the menu reads on its own at every width. */
const emailLabels: Record<NotificationChoice, string> = {
  immediate: "Email as it happens",
  digest: "Email in the digest",
  off: "No email",
};

export function choiceLabel(choice: NotificationChoice) {
  return choiceLabels[choice];
}

const cadenceLabels: Record<DigestCadence, string> = { daily: "Daily", weekly: "Weekly", off: "Off" };

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function hour(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

function emailOptions(defaultChoice: NotificationChoice) {
  return (["immediate", "digest", "off"] as const).map((value) => ({
    value,
    label: value === defaultChoice ? `${emailLabels[value]} (default)` : emailLabels[value],
  }));
}

function digestDescription(preferences: MyNotificationPreferences, cadence: DigestCadence) {
  const at = hour(preferences.digestHourUtc);
  if (cadence === "daily") return `Your due work and the updates you chose, every day from ${at}.`;
  if (cadence === "weekly") {
    return `Your due work and the updates you chose, every ${WEEKDAYS[preferences.weeklyDigestDay - 1]} from ${at}.`;
  }
  return "No digest. Updates set to Email in the digest are not sent.";
}

function emailNote(preferences: MyNotificationPreferences) {
  if (!preferences.emailConfigured) {
    return "Your inbox works now. Email is not set up on this server yet; your email choices apply once it is.";
  }
  if (!preferences.hasContactEmail) {
    return "You have no contact email on file, so email cannot reach you yet. An administrator adds it in Members.";
  }
  return "Events show in your inbox and reach your contact email as you choose.";
}

function sameChoices(a: ChoiceInput[], b: ChoiceInput[]) {
  return a.length === b.length && a.every((entry, index) => (
    entry.category === b[index]?.category && entry.choice === b[index]?.choice && entry.inApp === b[index]?.inApp
  ));
}

/**
 * Holds a form's unsaved edits until Save changes: leaving the page or closing Settings while it has any asks
 * first (DESIGN.md 1.6's discard prompt), and so does closing the tab.
 */
function useUnsavedGuard(isDirty: boolean, subject: string) {
  const blocker = useBlocker({
    shouldBlockFn: () => isDirty,
    enableBeforeUnload: () => isDirty,
    withResolver: true,
  });
  return (
    <DiscardChangesDialog
      isOpen={blocker.status === "blocked"}
      subject={subject}
      onKeepEditing={() => blocker.reset?.()}
      onDiscard={() => blocker.proceed?.()}
    />
  );
}

/** One kind of event's row: its in-app switch and its email menu, each named for the event. */
function ChoiceRow({ category, inApp, choice, defaultChoice, defaultInApp, emailPurpose, inAppPurpose, onChange }: {
  category: NotificationCategory;
  inApp: boolean;
  choice: NotificationChoice;
  defaultChoice: NotificationChoice;
  defaultInApp: boolean;
  /** How the email menu is named: `email` for a member, `default email for members` for the defaults. */
  emailPurpose: string;
  /** How the in-app switch is named: `in the app` for a member, `in the app by default` for the defaults. */
  inAppPurpose: string;
  onChange: (next: { inApp: boolean; choice: NotificationChoice }) => void;
}) {
  const text = categoryText[category];
  return (
    <SettingRow
      label={text.label}
      description={text.description}
      value={(
        <SettingControlPair
          first={(
            <InlineRow as="span" wrap="nowrap">
              <Switch
                label={`${text.label}: ${inAppPurpose}`}
                isLabelHidden
                size="sm"
                value={inApp}
                onChange={(checked) => onChange({ inApp: checked, choice })}
              />
              <Text type="supporting" color="secondary" aria-hidden>
                {defaultInApp === inApp ? "In the app (default)" : "In the app"}
              </Text>
            </InlineRow>
          )}
          second={(
            <Selector
              label={`${text.label}: ${emailPurpose}`}
              isLabelHidden
              value={choice}
              options={emailOptions(defaultChoice)}
              onChange={(value) => {
                if (value && value !== choice) onChange({ inApp, choice: value as NotificationChoice });
              }}
            />
          )}
        />
      )}
    />
  );
}

/** Save changes and Discard under a form, with how many changes wait. */
function SaveBar({ isDirty, isSaving, saveLabel, onSave, onDiscard }: {
  isDirty: boolean;
  isSaving: boolean;
  saveLabel: string;
  onSave: () => void;
  onDiscard: () => void;
}) {
  return (
    <Actions align="end" aria-label={saveLabel}>
      {isDirty && <Text type="supporting" color="secondary" role="status">Unsaved changes</Text>}
      {isDirty && <Button label="Discard" variant="ghost" isDisabled={isSaving} onClick={onDiscard} />}
      <Button
        label="Save changes"
        variant="primary"
        isDisabled={!isDirty}
        isLoading={isSaving}
        onClick={onSave}
      />
    </Actions>
  );
}

/**
 * Settings, Notifications, for every member: for each kind of event that can reach their role, whether it shows in
 * their in-app inbox and how it reaches them by email, and how often their digest comes. DESIGN.md pattern 16: one
 * event per row, edited as one form that Save changes keeps.
 */
export function MyNotificationChoices({ access }: { access: WorkspaceAccess }) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = notificationChoiceKeys.mine(access);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readMyPreferences(access, signal),
  });
  const saved = query.data;
  const [draft, setDraft] = useState<{ categories: ChoiceInput[]; digest: DigestCadence } | null>(null);
  const savedInput = saved ? {
    categories: saved.categories.map(({ category, choice, inApp }) => ({ category, choice, inApp })),
    digest: saved.digest,
  } : null;
  const current = draft ?? savedInput;
  const isDirty = Boolean(draft && savedInput
    && (!sameChoices(draft.categories, savedInput.categories) || draft.digest !== savedInput.digest));
  const save = useMutation({
    mutationFn: (next: { categories: ChoiceInput[]; digest: DigestCadence }) =>
      saveMyPreferences(access, next, withRequestTimeout()),
    onSuccess: (result) => {
      queryClient.setQueryData(key, result);
      setDraft(null);
      toast.done("Notification choices saved");
    },
    onError: () => toast.failed("Could not save your notification choices. Try again."),
  });
  const guard = useUnsavedGuard(isDirty, "your notification choices");
  useEffect(() => {
    if (draft && !isDirty) setDraft(null);
  }, [draft, isDirty]);

  if (query.isPending) {
    return (
      <Region title="Your notifications">
        <InlineTextSkeleton label="Loading your notification choices" />
      </Region>
    );
  }
  if (!saved || !current) {
    return (
      <Region title="Your notifications">
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load your notification choices"
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Region>
    );
  }
  const edit = (next: Partial<{ categories: ChoiceInput[]; digest: DigestCadence }>) =>
    setDraft({ ...current, ...next });

  return (
    <>
      <Region title="Your notifications" description={emailNote(saved)}>
        <SettingRows aria-label="Your notifications" controls="paired">
          {saved.categories.map((entry) => {
            const edited = current.categories.find((item) => item.category === entry.category) ?? entry;
            return (
              <ChoiceRow
                key={entry.category}
                category={entry.category}
                inApp={edited.inApp}
                choice={edited.choice}
                defaultChoice={entry.defaultChoice}
                defaultInApp={entry.defaultInApp}
                emailPurpose="email"
                inAppPurpose="in the app"
                onChange={(next) => edit({
                  categories: current.categories.map((item) => (
                    item.category === entry.category ? { ...item, ...next } : item
                  )),
                })}
              />
            );
          })}
        </SettingRows>
      </Region>
      <Region title="Digest">
        <SettingRows aria-label="Digest">
          <SettingRow
            label="Digest email"
            description={digestDescription(saved, current.digest)}
            value={(
              <Selector
                label="Digest email: how often"
                isLabelHidden
                value={current.digest}
                options={(["daily", "weekly", "off"] as const).map((value) => ({
                  value,
                  label: value === "daily" ? `${cadenceLabels[value]} (default)` : cadenceLabels[value],
                }))}
                onChange={(value) => {
                  if (value && value !== current.digest) edit({ digest: value as DigestCadence });
                }}
              />
            )}
          />
        </SettingRows>
        <SaveBar
          isDirty={isDirty}
          isSaving={save.isPending}
          saveLabel="Save your notification choices"
          onSave={() => save.mutate(current)}
          onDiscard={() => setDraft(null)}
        />
      </Region>
      {guard}
    </>
  );
}

/**
 * Settings, Notifications, for administrators: what members get for each kind of event, in the app and by email,
 * until they choose for themselves. A member is only asked about the events that can reach their role.
 */
export function WorkspaceNotificationDefaults({ access }: { access: WorkspaceAccess }) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = notificationChoiceKeys.defaults(access);
  const mineKey = notificationChoiceKeys.mine(access);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readWorkspaceDefaults(access, signal),
  });
  const saved = query.data;
  const [draft, setDraft] = useState<ChoiceInput[] | null>(null);
  const savedInput = saved?.map(({ category, choice, inApp }) => ({ category, choice, inApp })) ?? null;
  const current = draft ?? savedInput;
  const isDirty = Boolean(draft && savedInput && !sameChoices(draft, savedInput));
  const save = useMutation({
    mutationFn: (next: ChoiceInput[]) => saveWorkspaceDefaults(access, next, withRequestTimeout()),
    onSuccess: (result: WorkspaceDefault[]) => {
      queryClient.setQueryData(key, result);
      setDraft(null);
      // The administrator's own choices follow the defaults they did not change.
      void queryClient.invalidateQueries({ queryKey: mineKey, exact: true });
      toast.done("Defaults saved");
    },
    onError: () => toast.failed("Could not save the defaults. Try again."),
  });
  const guard = useUnsavedGuard(isDirty, "the defaults for members");
  useEffect(() => {
    if (draft && !isDirty) setDraft(null);
  }, [draft, isDirty]);

  const title = "Defaults for members";
  const description = "What each member gets until they choose for themselves. Members see only the events their role can receive.";
  if (query.isPending) {
    return (
      <Region title={title} description={description}>
        <InlineTextSkeleton label="Loading notification defaults" />
      </Region>
    );
  }
  if (!saved || !current) {
    return (
      <Region title={title} description={description}>
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load the notification defaults"
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Region>
    );
  }
  return (
    <Region title={title} description={description}>
      <SettingRows aria-label={title} controls="paired">
        {saved.map((entry) => {
          const edited = current.find((item) => item.category === entry.category) ?? entry;
          return (
            <ChoiceRow
              key={entry.category}
              category={entry.category}
              inApp={edited.inApp}
              choice={edited.choice}
              defaultChoice={entry.productDefault}
              defaultInApp
              emailPurpose="default email for members"
              inAppPurpose="in the app by default"
              onChange={(next) => setDraft(current.map((item) => (
                item.category === entry.category ? { ...item, ...next } : item
              )))}
            />
          );
        })}
      </SettingRows>
      <SaveBar
        isDirty={isDirty}
        isSaving={save.isPending}
        saveLabel="Save the defaults for members"
        onSave={() => save.mutate(current)}
        onDiscard={() => setDraft(null)}
      />
      {guard}
    </Region>
  );
}
