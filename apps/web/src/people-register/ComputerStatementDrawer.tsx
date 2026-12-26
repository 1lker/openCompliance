import { useTranslation } from "react-i18next";
import { translate } from "../i18n/people";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import {
  STATED_ANSWERS,
  STATED_PLATFORMS,
  STATED_SETTINGS,
  stateOwnComputer,
  type ComputerStatement,
  type StatedPlatform,
  type StatedSettingName,
  type StatementInput,
} from "./computerStatements";
import { platformLabels } from "./deviceSettings";
import { myDevicesQuery, peopleKeys } from "./queries";
import { answerLabels } from "./statedSettings";

/** What each system calls its own disk encryption, so a person can find it in the settings. */
const ENCRYPTION_NAMES: Partial<Record<StatedPlatform, string>> = { macos: "FileVault", windows: "BitLocker", linux: "LUKS" };

/** Where each system keeps the settings the questions are about; a system we don't know has no line. */
function whereToLook(platform: StatedPlatform | undefined): string | undefined {
  return platform && platform !== "other" ? translate(`ownComputer.whereToLook.${platform}`) : undefined;
}

function question(setting: StatedSettingName, platform: StatedPlatform | undefined): string {
  const name = platform && ENCRYPTION_NAMES[platform];
  return setting === "diskEncryption" && name
    ? translate("ownComputer.question.diskEncryptionNamed", { name })
    : translate(`ownComputer.question.${setting}`);
}

type DrawerProps = {
  access: WorkspaceAccess;
  onClose: () => void;
  onSaved: (message: string) => void;
  onAccessError: (failure: unknown) => void;
};

/** A person states the settings of their own work computer, or renews what they stated before. */
export function ComputerStatementDrawer(props: DrawerProps) {
  const { t } = useTranslation("people");
  const query = useQuery(myDevicesQuery(props.access));
  const own = query.data?.ownComputer;
  if (own?.asked) return <StatementForm {...props} previous={own.statement} />;
  return (
    <InfoDrawer title={t("ownComputer.stateTitle")} isOpen onClose={props.onClose}>
      {query.isPending ? <PeekSkeleton label={t("ownComputer.loading")} />
        : query.isError ? <PageFailure kind="load" title={t("ownComputer.couldNotLoad")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          : <PageFailure kind="denied" title={t("ownComputer.notAsked")} />}
    </InfoDrawer>
  );
}

function StatementForm({ access, previous, onClose, onSaved, onAccessError }: DrawerProps & { previous: ComputerStatement | null }) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<Partial<StatementInput>>(() => previous ? {
    platform: previous.platform,
    diskEncryption: previous.diskEncryption,
    screenLock: previous.screenLock,
    updates: previous.updates,
    malwareProtection: previous.malwareProtection,
  } : {});
  const [isDirty, setDirty] = useState(false);
  const save = useMutation({
    mutationFn: (input: StatementInput) => stateOwnComputer(access, input, withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.myDevices(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: peopleKeys.statements(access) });
      onSaved(t("ownComputer.saved"));
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) onAccessError(failure);
    },
  });
  const change = (next: Partial<StatementInput>) => {
    save.reset();
    setDirty(true);
    setDraft((current) => ({ ...current, ...next }));
  };
  const unanswered = STATED_SETTINGS.find((setting) => !draft[setting]);
  const { showMissing, missingStatus } = useMissingInput<"platform" | StatedSettingName>(
    !draft.platform ? ["platform", t("ownComputer.choosePlatform")]
      : unanswered ? [unanswered, t("ownComputer.chooseAnswer")] : null,
  );
  const lookIn = whereToLook(draft.platform);
  return (
    <FormDrawer
      title={t("ownComputer.stateTitle")}
      onClose={() => { if (!save.isPending) onClose(); }}
      onSubmit={() => save.mutate(draft as StatementInput)}
      submitLabel={t("ownComputer.save")}
      isSubmitting={save.isPending}
      isDirty={isDirty}
      onMissing={showMissing}
      error={save.isError ? t(isNotFoundError(save.error) ? "ownComputer.notAsked" : "ownComputer.couldNotSave") : undefined}
    >
      <Text as="p" color="secondary">{t("ownComputer.whoSees")}</Text>
      <Selector
        label={t("deviceList.operatingSystem")}
        options={STATED_PLATFORMS.map((platform) => ({ value: platform, label: platformLabels[platform] }))}
        value={draft.platform}
        onChange={(value) => change({ platform: value as StatedPlatform })}
        status={missingStatus("platform")}
        isDisabled={save.isPending}
        isRequired
      />
      {lookIn && <Text as="p" color="secondary">{lookIn}</Text>}
      {STATED_SETTINGS.map((setting) => (
        <RadioList
          key={setting}
          label={question(setting, draft.platform)}
          orientation="horizontal"
          value={draft[setting] ?? ""}
          onChange={(value) => change({ [setting]: value })}
          status={missingStatus(setting)}
          isDisabled={save.isPending}
          isRequired
        >
          {STATED_ANSWERS.map((answer) => <RadioListItem key={answer} value={answer} label={answerLabels[answer]} />)}
        </RadioList>
      ))}
    </FormDrawer>
  );
}
