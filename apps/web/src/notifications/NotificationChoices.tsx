import { Selector } from "@astryxdesign/core/Selector";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../requestTimeout";
import { useActionToast } from "../ui/feedback";
import { PageFailure, Region, SettingRow, SettingRows } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import {
  notificationChoiceKeys,
  readMyPreferences,
  readWorkspaceDefaults,
  saveMyPreferences,
  saveWorkspaceDefaults,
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

export function choiceLabel(choice: NotificationChoice) {
  return choiceLabels[choice];
}

const cadenceLabels: Record<DigestCadence, string> = { daily: "Daily", weekly: "Weekly", off: "Off" };

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function hour(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

function choiceOptions(defaultChoice: NotificationChoice) {
  return (["immediate", "digest", "off"] as const).map((value) => ({
    value,
    label: value === defaultChoice ? `${choiceLabels[value]} (default)` : choiceLabels[value],
  }));
}

function digestDescription(preferences: MyNotificationPreferences, cadence: DigestCadence) {
  const at = hour(preferences.digestHourUtc);
  if (cadence === "daily") return `Your due work and the updates you chose, every day from ${at}.`;
  if (cadence === "weekly") {
    return `Your due work and the updates you chose, every ${WEEKDAYS[preferences.weeklyDigestDay - 1]} from ${at}.`;
  }
  return "No digest. Updates set to In the digest are not sent.";
}

function emailNote(preferences: MyNotificationPreferences) {
  if (!preferences.emailConfigured) {
    return "Email is not set up on this server yet. Your choices apply once it is.";
  }
  if (!preferences.hasContactEmail) {
    return "You have no contact email on file, so email cannot reach you yet. An administrator adds it in Members.";
  }
  return "Messages go to your contact email.";
}

/**
 * Settings, Notifications, for every member (IAN-237): how each kind of event that can reach their role reaches them,
 * as it happens, in their digest or not at all, and how often their digest comes. DESIGN.md pattern 16, one event per
 * row; each change saves on its own and says so in a toast.
 */
export function MyNotificationChoices({ access }: { access: WorkspaceAccess }) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = notificationChoiceKeys.mine(access);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readMyPreferences(access, signal),
  });
  const save = useMutation({
    mutationFn: (next: MyNotificationPreferences) => saveMyPreferences(access, {
      categories: next.categories.map(({ category, choice }) => ({ category, choice })),
      digest: next.digest,
    }, withRequestTimeout()),
    onMutate: (next) => {
      const previous = queryClient.getQueryData<MyNotificationPreferences>(key);
      queryClient.setQueryData(key, next);
      return { previous };
    },
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      toast.done("Notification choice saved");
    },
    onError: (_, __, context) => {
      if (context?.previous) queryClient.setQueryData(key, context.previous);
      toast.failed("Could not save your notification choice. Try again.");
    },
  });

  if (query.isPending) {
    return (
      <Region title="Your notifications">
        <InlineTextSkeleton label="Loading your notification choices" />
      </Region>
    );
  }
  if (!query.data) {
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
  const preferences = query.data;
  const choose = (category: NotificationCategory, choice: NotificationChoice) => {
    save.mutate({
      ...preferences,
      categories: preferences.categories.map((entry) => (
        entry.category === category ? { ...entry, choice, source: "member" } : entry
      )),
    });
  };
  const chooseCadence = (digest: DigestCadence) => save.mutate({ ...preferences, digest });

  return (
    <>
      <Region title="Your notifications" description={emailNote(preferences)}>
        <SettingRows aria-label="Your notifications">
          {preferences.categories.map((entry) => {
            const text = categoryText[entry.category];
            return (
              <SettingRow
                key={entry.category}
                label={text.label}
                description={text.description}
                value={(
                  <Selector
                    label={`${text.label}: how it reaches you`}
                    isLabelHidden
                    value={entry.choice}
                    options={choiceOptions(entry.defaultChoice)}
                    onChange={(value) => {
                      if (value && value !== entry.choice) choose(entry.category, value as NotificationChoice);
                    }}
                  />
                )}
              />
            );
          })}
        </SettingRows>
      </Region>
      <Region title="Digest">
        <SettingRows aria-label="Digest">
          <SettingRow
            label="Digest email"
            description={digestDescription(preferences, preferences.digest)}
            value={(
              <Selector
                label="Digest email: how often"
                isLabelHidden
                value={preferences.digest}
                options={(["daily", "weekly", "off"] as const).map((value) => ({
                  value,
                  label: value === "daily" ? `${cadenceLabels[value]} (default)` : cadenceLabels[value],
                }))}
                onChange={(value) => {
                  if (value && value !== preferences.digest) chooseCadence(value as DigestCadence);
                }}
              />
            )}
          />
        </SettingRows>
      </Region>
    </>
  );
}

/**
 * Settings, Notifications, for administrators: what members get for each kind of event until they choose for
 * themselves. A member is asked only about the events that can reach their role.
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
  const save = useMutation({
    mutationFn: (next: WorkspaceDefault[]) => saveWorkspaceDefaults(
      access,
      next.map(({ category, choice }) => ({ category, choice })),
      withRequestTimeout(),
    ),
    onMutate: (next) => {
      const previous = queryClient.getQueryData<WorkspaceDefault[]>(key);
      queryClient.setQueryData(key, next);
      return { previous };
    },
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      // The administrator's own choices follow the defaults they did not change.
      void queryClient.invalidateQueries({ queryKey: mineKey, exact: true });
      toast.done("Default saved");
    },
    onError: (_, __, context) => {
      if (context?.previous) queryClient.setQueryData(key, context.previous);
      toast.failed("Could not save the default. Try again.");
    },
  });

  const title = "Defaults for members";
  const description = "What each member gets until they choose for themselves. Members see only the events their role can receive.";
  if (query.isPending) {
    return (
      <Region title={title} description={description}>
        <InlineTextSkeleton label="Loading notification defaults" />
      </Region>
    );
  }
  if (!query.data) {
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
  const defaults = query.data;
  return (
    <Region title={title} description={description}>
      <SettingRows aria-label={title}>
        {defaults.map((entry) => {
          const text = categoryText[entry.category];
          return (
            <SettingRow
              key={entry.category}
              label={text.label}
              description={text.description}
              value={(
                <Selector
                  label={`${text.label}: default for members`}
                  isLabelHidden
                  value={entry.choice}
                  options={choiceOptions(entry.productDefault)}
                  onChange={(value) => {
                    if (!value || value === entry.choice) return;
                    save.mutate(defaults.map((item) => (
                      item.category === entry.category ? { ...item, choice: value as NotificationChoice } : item
                    )));
                  }}
                />
              )}
            />
          );
        })}
      </SettingRows>
    </Region>
  );
}
