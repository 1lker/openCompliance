import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { systemName } from "../access-reviews/accountText";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { dsrErrorKey, dsrKeys, removeDsrKeptAccount } from "./api";
import { formatDate } from "./format";
import type { DataSubjectRequestDetail, DsrKeptAccount } from "./types";

/** How People > Accounts names each state. */
const STATE_KEYS = {
  open: "accountList.stateOpen",
  blocked: "accountList.blocked",
  unlisted: "accountList.unlisted",
  closed: "accountList.closed",
} as const satisfies Record<DsrKeptAccount["state"], string>;

/** The entries of each account, in the order the server lists them. */
function byAccount(entries: DsrKeptAccount[]): DsrKeptAccount[][] {
  const accounts = new Map<string, DsrKeptAccount[]>();
  for (const entry of entries) {
    accounts.set(entry.groupId, [...(accounts.get(entry.groupId) ?? []), entry]);
  }
  return [...accounts.values()];
}

/**
 * What an erasure left in place, because it may be somebody else's who had the same email address or login: under each
 * account its entries, each with its own login, address and days. A person decides about every entry and can remove those
 * they choose once the account has closed, or once only the history names it. Whoever may not read people records learns
 * only that there are some.
 */
export function DsrKeptAccounts({ access, request, onAccessChange }: {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(["privacy", "people"]);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [choosing, setChoosing] = useState<DsrKeptAccount[]>();
  const [picked, setPicked] = useState<string[]>([]);
  const [removing, setRemoving] = useState<{ entries: DsrKeptAccount[]; isWhole: boolean }>();
  const { showMissing, missingStatus } = useMissingInput(
    picked.length > 0 ? null : ["entries", t("dsr.keptEntriesMissing")],
    choosing,
  );
  const detailKey = dsrKeys.detail(access, request.id);
  const removal = useMutation({
    mutationFn: ({ entries }: { entries: DsrKeptAccount[]; isWhole: boolean }) =>
      removeDsrKeptAccount(access, request.id, entries.map((entry) => entry.id), withRequestTimeout()),
    onSuccess: (response, { isWhole }) => {
      queryClient.setQueryData(detailKey, response);
      setRemoving(undefined);
      toast.done(t(isWhole ? "dsr.keptAccountRemoved" : "dsr.keptEntriesRemoved"));
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
      // It is gone or open again, so the list on the screen is out of date.
      else if (failure instanceof ApiError && (failure.status === 404 || failure.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: detailKey });
      }
    },
  });
  const accounts = byAccount(request.erasureKeptAccounts);
  if (request.erasureKeptCount === 0 && !removing) return null;

  const names = (entry: DsrKeptAccount) => [entry.account, entry.email].filter(Boolean).join(", ");
  const days = ({ fromPeopleSource, since, lastSeen }: DsrKeptAccount) => {
    if (!since) return undefined;
    if (fromPeopleSource) return t("dsr.keptAccountCreated", { date: formatDate(since) });
    return lastSeen && lastSeen !== since
      ? t("dsr.keptAccountSeen", { from: formatDate(since), to: formatDate(lastSeen) })
      : t("dsr.keptAccountSeenOn", { date: formatDate(since) });
  };
  const facts = (entry: DsrKeptAccount) => (
    <InlineFacts
      key={entry.id}
      items={[
        <bdi key="account">{entry.account}</bdi>,
        entry.email && <bdi key="email">{entry.email}</bdi>,
        t(STATE_KEYS[entry.state], { ns: "people" }),
        days(entry),
        entry.fromPeopleSource ? t("dsr.keptAccountSource") : false,
      ]}
    />
  );
  const startRemoval = (entries: DsrKeptAccount[]) => {
    removal.reset();
    if (entries.length === 1) {
      setRemoving({ entries, isWhole: true });
    } else {
      setPicked([]);
      setChoosing(entries);
    }
  };
  return (
    <TightStack>
      <Heading level={3}>{t("dsr.keptAccounts")}</Heading>
      <Text color="secondary">{t(accounts.length > 0 ? "dsr.keptAccountsHint" : "dsr.keptAccountsHidden")}</Text>
      {accounts.length > 0 && (
        <Rows aria-label={t("dsr.keptAccounts")}>
          {accounts.map((entries) => {
            const [latest] = entries;
            return latest && (
              <ListItem
                key={latest.groupId}
                align="first-line"
                label={(
                  <Mark kind="connector" id={latest.provider} inline lazy>{systemName(latest.provider)}</Mark>
                )}
                description={<TightStack>{entries.map(facts)}</TightStack>}
                endContent={latest.removable ? (
                  <MoreMenu
                    label={t("dsr.keptAccountActions", { account: `${systemName(latest.provider)}, ${names(latest)}` })}
                    alignment="end"
                    items={[{
                      label: t(entries.length > 1 ? "dsr.keptEntriesRemove" : "dsr.keptAccountRemove"),
                      variant: "destructive",
                      onClick: () => startRemoval(entries),
                    }]}
                  />
                ) : undefined}
              />
            );
          })}
        </Rows>
      )}
      <FormDialog
        isOpen={choosing !== undefined}
        title={t("dsr.keptEntriesChoose")}
        subtitle={choosing?.[0] && systemName(choosing[0].provider)}
        cancelLabel={t("actions.cancel")}
        submitLabel={t("dsr.keptEntriesRemove")}
        submitVariant="destructive"
        onMissing={showMissing}
        isDirty={false}
        onClose={() => setChoosing(undefined)}
        onSubmit={() => {
          const entries = choosing?.filter((entry) => picked.includes(entry.id)) ?? [];
          setChoosing(undefined);
          setRemoving({ entries, isWhole: false });
        }}
      >
        <CheckboxList
          label={t("dsr.keptEntriesLabel")}
          value={picked}
          onChange={setPicked}
          status={missingStatus("entries")}
        >
          {(choosing ?? []).map((entry) => (
            <CheckboxListItem key={entry.id} value={entry.id} align="first-line" label={names(entry)}
              description={<InlineFacts items={[t(STATE_KEYS[entry.state], { ns: "people" }), days(entry)]} />} />
          ))}
        </CheckboxList>
      </FormDialog>
      <ConfirmDialog
        cancelLabel={t("actions.cancel")}
        isOpen={removing !== undefined}
        title={t(removing?.isWhole ? "dsr.keptAccountConfirm" : "dsr.keptEntriesConfirm")}
        description={t(removing?.entries.some((entry) => entry.state === "unlisted")
          ? "dsr.keptAccountConfirmUnknown"
          : "dsr.keptAccountConfirmHint")}
        items={removing?.entries.map((entry) =>
          [`${systemName(entry.provider)}: ${names(entry)}`, days(entry)].filter(Boolean).join(", "))}
        actionLabel={t(removing?.isWhole ? "dsr.keptAccountRemove" : "dsr.keptEntriesRemove")}
        actionVariant="destructive"
        isBusy={removal.isPending}
        error={removal.isError ? t(dsrErrorKey(removal.error, "dsr.keptAccountRemoveFailed")) : undefined}
        onClose={() => setRemoving(undefined)}
        onConfirm={() => { if (removing) removal.mutate(removing); }}
      />
    </TightStack>
  );
}
