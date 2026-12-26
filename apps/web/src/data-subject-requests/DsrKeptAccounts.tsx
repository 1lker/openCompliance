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
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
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

/**
 * The accounts an erasure left in place, because somebody else has the same email address. A person decides about them
 * and can remove one once
 * it has closed, or once only the history names it. An account that changed hands has a row for each holder. Whoever may
 * not read people records learns only that there are some.
 */
export function DsrKeptAccounts({ access, request, onAccessChange }: {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(["privacy", "people"]);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [removing, setRemoving] = useState<DsrKeptAccount>();
  const detailKey = dsrKeys.detail(access, request.id);
  const removal = useMutation({
    mutationFn: (accountId: string) =>
      removeDsrKeptAccount(access, request.id, accountId, withRequestTimeout()),
    onSuccess: (response) => {
      queryClient.setQueryData(detailKey, response);
      setRemoving(undefined);
      toast.done(t("dsr.keptAccountRemoved"));
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
      // It is gone or open again, so the list on the screen is out of date.
      else if (failure instanceof ApiError && (failure.status === 404 || failure.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: detailKey });
      }
    },
  });
  const accounts = request.erasureKeptAccounts;
  if (request.erasureKeptCount === 0 && !removing) return null;
  return (
    <TightStack>
      <Heading level={3}>{t("dsr.keptAccounts")}</Heading>
      <Text color="secondary">{t(accounts.length > 0 ? "dsr.keptAccountsHint" : "dsr.keptAccountsHidden")}</Text>
      {accounts.length > 0 && (
        <Rows aria-label={t("dsr.keptAccounts")}>
          {accounts.map((kept) => (
            <ListItem
              key={kept.id}
              align="first-line"
              label={(
                <Mark kind="connector" id={kept.provider} inline lazy>{systemName(kept.provider)}</Mark>
              )}
              description={(
                <InlineFacts
                  items={[
                    <bdi key="account">{kept.account}</bdi>,
                    kept.email && <bdi key="email">{kept.email}</bdi>,
                    t(STATE_KEYS[kept.state], { ns: "people" }),
                    kept.since && t(kept.fromPeopleSource ? "dsr.keptAccountCreated" : "dsr.keptAccountFirstSeen", {
                      date: formatDate(kept.since),
                    }),
                    kept.fromPeopleSource ? t("dsr.keptAccountSource") : false,
                  ]}
                />
              )}
              endContent={kept.removable ? (
                <MoreMenu
                  label={t("dsr.keptAccountActions", { account: `${systemName(kept.provider)}, ${kept.account}${kept.email ? `, ${kept.email}` : ""}` })}
                  alignment="end"
                  items={[{
                    label: t("dsr.keptAccountRemove"),
                    variant: "destructive",
                    onClick: () => { removal.reset(); setRemoving(kept); },
                  }]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
      <ConfirmDialog
        cancelLabel={t("actions.cancel")}
        isOpen={removing !== undefined}
        title={t("dsr.keptAccountConfirm")}
        description={t(removing?.state === "unlisted" ? "dsr.keptAccountConfirmUnknown" : "dsr.keptAccountConfirmHint")}
        items={removing
          ? [`${systemName(removing.provider)}: ${[removing.account, removing.email].filter(Boolean).join(", ")}`]
          : undefined}
        actionLabel={t("dsr.keptAccountRemove")}
        actionVariant="destructive"
        isBusy={removal.isPending}
        error={removal.isError ? t(dsrErrorKey(removal.error, "dsr.keptAccountRemoveFailed")) : undefined}
        onClose={() => setRemoving(undefined)}
        onConfirm={() => { if (removing) removal.mutate(removing.id); }}
      />
    </TightStack>
  );
}
