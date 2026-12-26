import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { guide, SetupGuideLinks } from "../ui/GuideLinks";
import {
  ActionLink, Actions, EmptyState, Facts, InlineFacts, ListRow, Notice, PageFailure, Region, Rows, TextLink, TokenList,
} from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { customRuleHref } from "../custom-rules/useDefineCustomRule";
import { isRouteRestricted } from "../workspace-session/selectors";
import { createCustomList, customListsKey, readCustomLists, removeCustomList, sendPath, type CustomList } from "./transport";

/** Errors with a sentence of their own; any other one says that the action failed. */
const REFUSALS: Record<string, string> = {
  custom_list_name_taken: "ownLists.nameTaken",
  custom_list_limit: "ownLists.limit",
  custom_list_in_use: "ownLists.inUse",
  custom_list_held: "ownLists.held",
};

const SEND_GUIDE = guide("api", "records-from-your-own-systems");

/** A send of the list as a shell command: it runs as it stands once the token is in the variable. */
function sendExample(list: CustomList): string {
  return `curl -X POST "${window.location.origin}${sendPath(list)}" \\
  -H "Authorization: Bearer $OPEN_COMPLIANCE_API_TOKEN" \\
  -H "Idempotency-Key: send-$(date +%s)" \\
  -H "Content-Type: application/json" \\
  -d @- <<JSON
{
  "readAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "expectedCount": 1,
  "complete": true,
  "records": [
    {
      "id": "1001",
      "name": "Ada Example",
      "email": "ada@example.com",
      "serialNumber": "EXAMPLE-1001",
      "fields": { "active": true, "level": 3, "team": "Support" }
    }
  ]
}
JSON`;
}

/** Why a test on the list decides nothing now, if it does not. */
function faultKey({ latest }: CustomList): string | undefined {
  if (!latest) return "ownLists.neverSent";
  if (latest.recordCount === 0) return "ownLists.empty";
  if (latest.erased) return "ownLists.erased";
  if (!latest.complete) return "ownLists.notWhole";
  return latest.outdated ? "ownLists.outdated" : undefined;
}

function AddListDialog({ busy, error, onClose, onSubmit }: {
  busy: boolean;
  error: string | undefined;
  onClose: () => void;
  onSubmit: (name: string) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [name, setName] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const fits = name.trim() !== "" && codePointLength(name.trim()) <= TITLE_MAX;
  return (
    <FormDialog title={t("ownLists.add")} submitLabel={t("ownLists.add")} isSubmitting={busy} error={error} onClose={onClose}
      isDirty={name !== ""} onSubmit={() => { setSubmitted(true); if (fits) onSubmit(name.trim()); }}>
      <TextInput label={t("customTests.name")} value={name} onChange={setName} isDisabled={busy} hasAutoFocus
        labelTooltip={t("ownLists.nameHint")}
        status={submitted && !fits
          ? { type: "error", message: t("rules.invalidTitle", { limit: formatInlineCount(TITLE_MAX) }) } : undefined} />
    </FormDialog>
  );
}

/** A list in a read-only side panel: where to send it, its latest send, and the tests and tokens that use it. */
function ListPanel({ access, list, onClose, onRemove }: {
  access: WorkspaceAccess;
  list: CustomList;
  onClose: () => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { latest } = list;
  const fault = faultKey(list);
  const canCreateToken = !isRouteRestricted(access, "api-tokens", false);
  return (
    <InfoDrawer isOpen title={list.name} onClose={onClose}
      footer={(
        <Actions>
          <Button label={t("ownLists.remove")} variant="secondary" onClick={onRemove} isDisabled={list.tests.length > 0}
            tooltip={list.tests.length > 0 ? t("ownLists.inUse") : undefined} />
        </Actions>
      )}>
      {latest && fault && <Notice status="warning" title={t(fault)} />}
      <FormSection title={t("ownLists.latest")}>
        {!latest ? <Text color="secondary">{t("ownLists.neverSent")}</Text> : (
          <Facts items={[
            { label: t("ownLists.readAt"), value: <DateText value={latest.readAt} withTime /> },
            { label: t("ownLists.received"), value: <DateText value={latest.receivedAt} withTime /> },
            { label: t("ownLists.records"), value: latest.shrunkFrom === null ? formatInlineCount(latest.recordCount)
              : t("ownLists.shrunk", {
                count: latest.recordCount, value: formatInlineCount(latest.recordCount), before: formatInlineCount(latest.shrunkFrom),
              }) },
            { label: t("ownLists.sentBy"), value: <bdi>{latest.tokenName}</bdi> },
          ]} />
        )}
      </FormSection>
      {list.columns.length > 0 && (
        <FormSection title={t("ownLists.columns")}>
          <TokenList aria-label={t("ownLists.columns")}>{list.columns.map(({ name }) => <bdi key={name}>{name}</bdi>)}</TokenList>
        </FormSection>
      )}
      <FormSection title={t("ownLists.send")} description={t("ownLists.keepOut")} isDescriptionShown>
        <Facts items={[
          { label: t("ownLists.tokens"), value: list.tokens.length > 0
            ? <InlineFacts tone="body" items={list.tokens.map(({ id, name }) => <bdi key={id}>{name}</bdi>)} /> : t("ownLists.noToken") },
        ]} />
        {canCreateToken && (
          <ActionLink isFlush href={workspaceHref("api-tokens", { create: "push_records", list: list.id })} label={t("ownLists.createToken")} />
        )}
        <CodeBlock title={t("ownLists.example")} language="bash" isWrapped code={sendExample(list)} />
        <SetupGuideLinks isFlush guide={SEND_GUIDE} />
      </FormSection>
      <FormSection title={t("ownLists.tests")} count={list.tests.length || undefined}>
        {list.tests.length === 0 ? <Text color="secondary">{t("ownLists.noTests")}</Text> : (
          <Rows kind="links" aria-label={t("ownLists.tests")}>
            {list.tests.map(({ id, name }) => <ListRow key={id} title={<TextLink href={customRuleHref(id)}>{name}</TextLink>} />)}
          </Rows>
        )}
      </FormSection>
    </InfoDrawer>
  );
}

/** The lists the workspace sends from its own systems, for custom tests to read. */
export default function CustomLists({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const client = useQueryClient();
  const [adding, setAdding] = useState<string | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [removing, setRemoving] = useState<CustomList | null>(null);
  const lists = useQuery({
    queryKey: customListsKey(access),
    queryFn: ({ signal }) => readCustomLists(access, withRequestTimeout(signal)),
  });
  const onError = (failure: Error) => { if (isAuthError(failure)) onAccessChange(failure); };
  const refusal = (failure: Error | null, other: string) =>
    failure ? t(REFUSALS[apiErrorCode(failure) ?? ""] ?? other) : undefined;
  const create = useMutation({
    mutationFn: ({ name, requestId }: { name: string; requestId: string }) =>
      createCustomList(access, name, requestId, withRequestTimeout(new AbortController().signal)),
    onSuccess: (list) => {
      void client.invalidateQueries({ queryKey: customListsKey(access) });
      setAdding(null);
      setOpenId(list.id);
      toast.done(t("ownLists.added", { name: list.name }));
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: ({ id }: CustomList) => removeCustomList(access, id, withRequestTimeout(new AbortController().signal)),
    onSuccess: (left, { name }) => {
      client.setQueryData(customListsKey(access), left);
      setRemoving(null);
      toast.done(t("ownLists.removed", { name }));
    },
    onError,
  });
  const add = (
    <Button label={t("ownLists.add")} variant="secondary"
      onClick={() => { create.reset(); setAdding(crypto.randomUUID()); }} />
  );
  const hasLists = Boolean(lists.data?.length);
  return (
    <Region title={t("ownLists.title")} headingId="own-lists-heading" actions={hasLists ? add : undefined}>
      {!lists.data ? (
        lists.isError && !lists.isFetching
          ? <PageFailure kind="load" title={t("ownLists.loadFailed")} onRetry={() => void lists.refetch()} />
          : <RegionSkeleton label={t("ownLists.loading")} rows={2} />
      ) : !hasLists ? (
        <EmptyState variant="first-use" placement="region" headingLevel={3} hint={t("ownLists.emptyHint")} action={add}>
          {t("ownLists.none")}
        </EmptyState>
      ) : (
        <Rows kind="records" aria-label={t("ownLists.title")}>
          {lists.data.map((list) => {
            const fault = faultKey(list);
            return (
              <ListRow key={list.id} title={<bdi>{list.name}</bdi>} onActivate={() => setOpenId(list.id)}
                body={(
                  <InlineFacts items={[
                    fault && t(fault),
                    list.latest && list.latest.recordCount > 0
                      && t("ownLists.recordCount", { count: list.latest.recordCount, value: formatInlineCount(list.latest.recordCount) }),
                    list.tests.length > 0
                      && t("ownLists.testCount", { count: list.tests.length, value: formatInlineCount(list.tests.length) }),
                    list.latest && (
                      <Trans key="read" ns="policies-risks-checks" i18nKey="ownLists.readOn"
                        components={{ date: <DateText value={list.latest.readAt} withTime /> }} />
                    ),
                  ]} />
                )} />
            );
          })}
        </Rows>
      )}
      <OverlayPresence value={lists.data?.find(({ id }) => id === openId) ?? null}>
        {(list) => (
          <ListPanel access={access} list={list} onClose={() => setOpenId(null)}
            onRemove={() => { remove.reset(); setOpenId(null); setRemoving(list); }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={adding}>
        {(requestId) => (
          <AddListDialog busy={create.isPending} error={refusal(create.error, "ownLists.addFailed")}
            onClose={() => setAdding(null)} onSubmit={(name) => create.mutate({ name, requestId })} />
        )}
      </OverlayPresence>
      <OverlayPresence value={removing}>
        {(list) => (
          <ConfirmDialog title={t("ownLists.removeTitle", { name: list.name })} description={t("ownLists.removeHint")}
            actionLabel={t("ownLists.remove")} isBusy={remove.isPending} error={refusal(remove.error, "ownLists.removeFailed")}
            onClose={() => setRemoving(null)} onConfirm={() => remove.mutate(list)} />
        )}
      </OverlayPresence>
    </Region>
  );
}
