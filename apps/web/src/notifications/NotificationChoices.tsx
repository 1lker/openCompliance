import { formatHourUtc } from "../ui/format";
import { i18n } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../requestTimeout";
import { useActionToast } from "../ui/feedback";
import { Actions, InlineRow, Notice, PageFailure, Region, SettingControlPair, SettingRow, SettingRows } from "../ui/layout";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { SettingRowsSkeleton } from "../ui/states/PageSkeleton";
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

const t = i18n.getFixedT(null, "shell-home");

/** The rows a compliance manager's choices take while they load. */
const CHOICE_ROWS = 6;

/** What each kind of event is, in the member's words, and what it covers. */
export const categoryText: Record<NotificationCategory, { label: string; description: string }> = {
  assignments: {
    get label() { return t("notifications.assignedToMe"); },
    get description() { return t("notifications.assignedHelp"); },
  },
  approvals: {
    get label() { return t("notifications.approvals"); },
    get description() { return t("notifications.approvalsHelp"); },
  },
  due_reminders: {
    get label() { return t("notifications.reminders"); },
    get description() { return t("notifications.remindersAboutWorkDueOrOverdue"); },
  },
  auditor_follow_ups: {
    get label() { return t("home.auditorFollowUps"); },
    get description() { return t("notifications.followUpsHelp"); },
  },
  failed_checks: {
    get label() { return t("home.failedChecks"); },
    get description() { return t("notifications.checksThatFailedOneMessageFor"); },
  },
  connector_health: {
    get label() { return t("notifications.connectorHealth"); },
    get description() { return t("notifications.connectorHelp"); },
  },
  engagement_access: {
    get label() { return t("notifications.auditAccess"); },
    get description() { return t("notifications.whenYouAreGivenAccessTo"); },
  },
};

const choiceLabels: Record<NotificationChoice, string> = {
  get immediate() { return t("notifications.asItHappens"); },
  get digest() { return t("notifications.inTheDigest"); },
  get off() { return t("notifications.off"); },
};

/** The email choice as its menu says it, so the menu reads on its own at every width. */
const emailLabels: Record<NotificationChoice, string> = {
  get immediate() { return t("notifications.emailAsItHappens"); },
  get digest() { return t("notifications.emailInTheDigest"); },
  get off() { return t("notifications.noEmail"); },
};

export function choiceLabel(choice: NotificationChoice) {
  return choiceLabels[choice];
}

const cadenceLabels: Record<DigestCadence, string> = { get daily() { return t("notifications.daily"); }, get weekly() { return t("notifications.weekly"); }, get off() { return t("notifications.off"); } };

const weekdays = () => [t("notifications.monday"), t("notifications.tuesday"), t("notifications.wednesday"), t("notifications.thursday"), t("notifications.friday"), t("notifications.saturday"), t("notifications.sunday")];

function emailOptions(defaultChoice: NotificationChoice) {
  return (["immediate", "digest", "off"] as const).map((value) => ({
    value,
    label: value === defaultChoice ? t("notifications.default", { label: emailLabels[value] }) : emailLabels[value],
  }));
}

// A rich label lets the translated default marker wrap with its choice.
function emailLabel(option: SelectorOptionData) {
  return <Text as="span">{option.label}</Text>;
}

function digestDescription(preferences: MyNotificationPreferences, cadence: DigestCadence) {
  const at = formatHourUtc(preferences.digestHourUtc);
  if (cadence === "daily") return t("notifications.dailyAt", { at });
  if (cadence === "weekly") {
    return t("notifications.weeklyAt", { at, day: weekdays()[preferences.weeklyDigestDay - 1] });
  }
  return t("notifications.digestOff");
}

/** What stops email from reaching this member, said as the section's one notice; nothing when email works. */
function emailNote(preferences: MyNotificationPreferences) {
  if (!preferences.emailConfigured) {
    return t("notifications.emailNotConfigured");
  }
  if (!preferences.hasContactEmail) {
    return t("notifications.noContact");
  }
  return null;
}

/** Why the member's last Slack message was not sent; nothing while Slack finds them. */
function slackNote(preferences: MyNotificationPreferences) {
  // Without a contact address nobody can be found; the email note already says that.
  if (!preferences.slackConnected || !preferences.hasContactEmail) return null;
  if (preferences.slackProblem === "slack_person_not_found") return t("notifications.slackMessages.youNotFound");
  if (preferences.slackProblem === "slack_person_unclear") return t("notifications.slackMessages.youUnclear");
  return null;
}

function sameChoices(a: ChoiceInput[], b: ChoiceInput[]) {
  return a.length === b.length && a.every((entry, index) => (
    entry.category === b[index]?.category && entry.choice === b[index]?.choice && entry.inApp === b[index]?.inApp
    && entry.slack === b[index]?.slack
  ));
}

/** A small switch with its channel's name beside it; its own name also says which event it is for. */
function ChannelSwitch({ label, name, value, onChange }: {
  label: string;
  name: string;
  value: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <InlineRow as="span" wrap="nowrap">
      <Switch label={label} isLabelHidden size="sm" value={value} onChange={onChange} />
      <Text type="supporting" color="secondary" aria-hidden>{name}</Text>
    </InlineRow>
  );
}

/** One kind of event's row: its in-app switch, its Slack switch where set up, and its email menu, each named for the event. */
function ChoiceRow({ category, inApp, slack, choice, defaultChoice, emailPurpose, inAppPurpose, onChange }: {
  category: NotificationCategory;
  inApp: boolean;
  /** Left out where the workspace sends no direct Slack messages. */
  slack?: boolean;
  choice: NotificationChoice;
  defaultChoice: NotificationChoice;
  /** How the email menu is named: `email` for a member, `default email for members` for the defaults. */
  emailPurpose: string;
  /** How the in-app switch is named: `in the app` for a member, `in the app by default` for the defaults. */
  inAppPurpose: string;
  onChange: (next: { inApp?: boolean; slack?: boolean; choice?: NotificationChoice }) => void;
}) {
  const text = categoryText[category];
  return (
    <SettingRow
      label={text.label}
      labelTooltip={text.description}
      value={(
        <SettingControlPair
          first={(
            <ChannelSwitch
              label={t("notifications.purpose", { label: text.label, purpose: inAppPurpose })}
              name={t("notifications.inTheApp")}
              value={inApp}
              onChange={(checked) => onChange({ inApp: checked })}
            />
          )}
          middle={slack !== undefined && (
            <ChannelSwitch
              label={t("notifications.purpose", { label: text.label, purpose: t("nav.slack") })}
              name={t("nav.slack")}
              value={slack}
              onChange={(checked) => onChange({ slack: checked })}
            />
          )}
          second={(
            <Selector
              label={t("notifications.purpose", { label: text.label, purpose: emailPurpose })}
              isLabelHidden
              value={choice}
              options={emailOptions(defaultChoice)}
              renderValue={() => <Text as="span">{emailLabels[choice]}</Text>}
              renderOption={(option) => <SelectorOption label={emailLabel(option)} />}
              onChange={(value) => {
                if (value && value !== choice) onChange({ choice: value as NotificationChoice });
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
      {isDirty && <Text type="supporting" color="secondary" role="status">{t("notifications.unsavedChanges")}</Text>}
      {isDirty && <Button label={t("notifications.discard")} variant="ghost" isDisabled={isSaving} onClick={onDiscard} />}
      <Button
        label={t("notifications.saveChanges")}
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
    categories: saved.categories.map(({ category, choice, inApp, slack }) => (
      saved.slackConnected ? { category, choice, inApp, slack } : { category, choice, inApp }
    )),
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
      toast.done(t("notifications.notificationChoicesSaved"));
    },
    onError: () => toast.failed(t("notifications.couldNotSaveYourNotificationChoices")),
  });
  const unsaved = useUnsavedText(isDirty, t("notifications.yourNotificationChoices"), { isSaving: save.isPending });
  useEffect(() => {
    if (draft && !isDirty) setDraft(null);
  }, [draft, isDirty]);

  if (query.isPending) {
    return (
      <>
        <Region title={t("notifications.yourNotifications")}>
          <SettingRowsSkeleton label={t("notifications.loadingYourNotificationChoices")} rows={CHOICE_ROWS} />
        </Region>
        <Region title={t("notifications.digest")}>
          <SettingRowsSkeleton rows={1} />
        </Region>
      </>
    );
  }
  if (!saved || !current) {
    return (
      <Region title={t("notifications.yourNotifications")}>
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("notifications.couldNotLoadYourNotificationChoices")}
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
      <Region title={t("notifications.yourNotifications")}>
        {emailNote(saved) && <Notice status="info" title={emailNote(saved)} />}
        {slackNote(saved) && <Notice status="warning" title={slackNote(saved)} />}
        <SettingRows aria-label={t("notifications.yourNotifications")} controls="paired">
          {saved.categories.map((entry) => {
            const edited = current.categories.find((item) => item.category === entry.category) ?? entry;
            return (
              <ChoiceRow
                key={entry.category}
                category={entry.category}
                inApp={edited.inApp}
                slack={saved.slackConnected ? edited.slack : undefined}
                choice={edited.choice}
                defaultChoice={entry.defaultChoice}
                emailPurpose={t("notifications.emailPurpose")}
                inAppPurpose={t("notifications.inTheAppLabel")}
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
      <Region title={t("notifications.digest")}>
        <SettingRows aria-label={t("notifications.digest")}>
          <SettingRow
            keepValueWhole
            label={t("notifications.digestEmail")}
            description={digestDescription(saved, current.digest)}
            value={(
              <Selector
                label={t("notifications.digestEmailHowOften")}
                isLabelHidden
                value={current.digest}
                options={(["daily", "weekly", "off"] as const).map((value) => ({
                  value,
                  label: value === "daily" ? t("notifications.default", { label: cadenceLabels[value] }) : cadenceLabels[value],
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
          saveLabel={t("notifications.saveYourNotificationChoices")}
          onSave={() => save.mutate(current)}
          onDiscard={() => setDraft(null)}
        />
      </Region>
      {unsaved.dialog}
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
      toast.done(t("notifications.defaultsSaved"));
    },
    onError: () => toast.failed(t("notifications.couldNotSaveTheDefaultsTry")),
  });
  const unsaved = useUnsavedText(isDirty, t("notifications.theDefaultsForMembers"), { isSaving: save.isPending });
  useEffect(() => {
    if (draft && !isDirty) setDraft(null);
  }, [draft, isDirty]);

  const title = t("notifications.defaultsForMembers");
  if (query.isPending) {
    return (
      <Region title={title}>
        <SettingRowsSkeleton label={t("notifications.loadingNotificationDefaults")} rows={CHOICE_ROWS} />
      </Region>
    );
  }
  if (!saved || !current) {
    return (
      <Region title={title}>
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("notifications.couldNotLoadTheNotificationDefaults")}
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Region>
    );
  }
  return (
    <Region title={title}>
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
              emailPurpose={t("notifications.defaultEmailForMembers")}
              inAppPurpose={t("notifications.inTheAppByDefault")}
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
        saveLabel={t("notifications.saveTheDefaultsForMembers")}
        onSave={() => save.mutate(current)}
        onDiscard={() => setDraft(null)}
      />
      {unsaved.dialog}
    </Region>
  );
}
