import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { i18n } from "../i18n";
import { isAuthError, type ApiError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { guide, GuideTextLinks } from "../ui/GuideLinks";
import { Actions, ContentStack, FoldedRows, InlineFacts, ListRow, Page, PageFailure, Rows, RowSection, RowSections, TextLink } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import { formatInlineCount } from "./labels";
import { vendorKeys, vendorSuggestionsQuery } from "./queries";
import { decideVendorSuggestion, type VendorAppList, type VendorSuggestion } from "./transport";

type Decision = { suggestion: VendorSuggestion; action: "dismiss" | "restore" };

/** The guide page that says how to let a provider's app list be read. */
const APP_LIST_GUIDES: Partial<Record<VendorAppList["provider"], string>> = {
  okta: "connectors/okta-setup",
  entra: "connectors/microsoft-entra-id-setup",
  google_workspace: "connectors/google-workspace-setup",
};

const decisionId = ({ key }: VendorSuggestion) => `vendor-suggestion-${key}`;

function listed(names: readonly string[]) {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names);
}

type Reason = VendorSuggestion["sources"][number]["reason"];

/** The groups in reading order: what nobody set up here on purpose comes before what is connected already. */
const GROUP_ORDER: readonly Reason[] = ["sign_in_app", "sends_mail", "connected"];

/** A vendor seen in several ways stands once, under the surest one. */
const SUREST_FIRST: readonly Reason[] = ["connected", "sign_in_app", "sends_mail"];

/** The identity providers or the domains a reason names among these sources; nothing for a connected service. */
function namesOf(suggestions: readonly VendorSuggestion[], reason: Reason): string[] {
  const names = suggestions.flatMap(({ sources }) => sources)
    .filter((source) => source.reason === reason && reason !== "connected")
    .map(({ provider, domain }) => domain ?? providerDisplay[provider].label);
  return [...new Set(names)].sort();
}

/** The suggestions by where they were seen. A row repeats nothing its group's heading says of every row. */
function useSuggestionGroups(suggestions: readonly VendorSuggestion[]) {
  const { t } = useTranslation("vendors");
  const text = (reason: Reason, names: readonly string[]) => {
    if (reason === "connected") return t("suggestions.connected");
    return reason === "sign_in_app"
      ? t("suggestions.signInApp", { provider: listed(names) })
      : t("suggestions.sendsMail", { domain: listed(names) });
  };
  return GROUP_ORDER.flatMap((reason) => {
    const rows = suggestions.filter(({ sources }) =>
      SUREST_FIRST.find((known) => sources.some((source) => source.reason === known)) === reason);
    if (rows.length === 0) return [];
    const label = text(reason, namesOf(rows, reason));
    const facts = (suggestion: VendorSuggestion) => SUREST_FIRST
      .filter((known) => suggestion.sources.some((source) => source.reason === known))
      .map((known) => text(known, namesOf([suggestion], known)))
      .filter((fact) => fact !== label);
    return [{ reason, label, rows, facts }];
  });
}

/**
 * Vendors the organization seems to use that the register does not hold. Each is added through the vendor form, or
 * dismissed; a dismissed one is not suggested again unless it is restored from the end of the list.
 */
export function VendorSuggestions({ access, tabs, primaryAction, secondaryActions, overlays, onAdd, onAccessChange }: {
  access: WorkspaceAccess;
  tabs: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  overlays?: ReactNode;
  onAdd: (suggestion: VendorSuggestion) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const narrow = useIsNarrow();
  const client = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(vendorSuggestionsQuery(access));
  const { data } = query;
  const groups = useSuggestionGroups(data?.suggestions ?? []);
  // The decided row goes and takes the focus with it, so the next one's button gets it.
  const focusNext = useRef<string | null>(null);
  useEffect(() => {
    if (focusNext.current) document.getElementById(focusNext.current)?.focus();
    focusNext.current = null;
  }, [data]);
  const decide = useMutation({
    mutationFn: ({ suggestion, action }: Decision) =>
      decideVendorSuggestion(access, suggestion.key, action, new AbortController().signal),
    onSuccess: (saved, { suggestion, action }) => {
      const order = groups.flatMap(({ rows }) => rows);
      const next = order[order.findIndex(({ key }) => key === suggestion.key) + 1];
      focusNext.current = action === "dismiss" && next ? decisionId(next) : null;
      client.setQueryData(vendorKeys.suggestions(access), saved);
      if (action === "dismiss") {
        toast.done(t("suggestions.dismissDone", { name: suggestion.name }), {
          undo: () => decide.mutate({ suggestion, action: "restore" }),
        });
      } else {
        toast.done(t("suggestions.restoreDone", { name: suggestion.name }));
      }
    },
    onError: (error, decision) => {
      if (isAuthError(error)) {
        onAccessChange(error);
        return;
      }
      toast.failed(t(`suggestions.${decision.action}Failed`, { name: decision.suggestion.name }), {
        retry: () => decide.mutate(decision),
      });
    },
  });

  const row = (suggestion: VendorSuggestion, action: Decision["action"], facts: string[] = []) => {
    const mark = vendorMark(suggestion.catalogVendorId);
    const { name } = suggestion;
    const actions = (
      <Actions>
        <Button
          variant="ghost"
          label={t(`suggestions.${action}Name`, { name })}
          isLoading={decide.isPending && decide.variables.suggestion.key === suggestion.key}
          id={decisionId(suggestion)}
          onClick={() => decide.mutate({ suggestion, action })}
        >
          {t(`suggestions.${action}`)}
        </Button>
        {action === "dismiss" && (
          <Button variant="secondary" label={t("suggestions.addName", { name })} onClick={() => onAdd(suggestion)}>
            {t("suggestions.add")}
          </Button>
        )}
      </Actions>
    );
    return (
      <ListRow
        key={suggestion.key}
        title={<Mark kind={mark?.kind ?? "vendor"} id={mark?.id ?? null} lazy placeholder>{name}</Mark>}
        meta={facts.length > 0 ? <InlineFacts items={facts} /> : undefined}
        wrapMeta
        // On a phone the two stand on the title's line, so a long list stays one line a vendor.
        {...(narrow ? { menu: actions } : { action: actions })}
      />
    );
  };

  const unread = data?.appLists.filter(({ state }) => state !== "read") ?? [];
  return (
    <Page
      type="register"
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      toolbar={tabs}
      notice={query.isError ? (
        <PageFailure
          kind={data ? "refresh" : "load"}
          announcement="alert"
          title={t("suggestions.loadFailed")}
          onRetry={() => void query.refetch()}
        />
      ) : undefined}
      overlays={overlays}
    >
      <ContentStack>
        {query.isPending && <PageSkeleton kind="register" label={t("suggestions.loading")} />}
        {unread.map(({ provider, state }) => {
          const page = APP_LIST_GUIDES[provider];
          const turnOnHref = provider === "google_workspace" && canOpenProviderSetup(access, provider)
            ? providerDisplay[provider].setup.href
            : null;
          return (
            <Text key={provider} as="p" type="supporting" color="secondary">
              {t(`suggestions.appList.${state}`, { provider: providerDisplay[provider].label })}
              {state === "not_granted" && turnOnHref && (
                <>{" "}<TextLink href={turnOnHref} type="inherit" color="inherit">{t("suggestions.openProvider", { provider: providerDisplay[provider].label })}</TextLink></>
              )}
              {state === "not_granted" && !turnOnHref && page && (
                <>{" "}<GuideTextLinks guide={guide(page, "vendor-suggestions")} label={t("suggestions.allowGuide")} /></>
              )}
            </Text>
          );
        })}
        {data && data.unreadDomains.length > 0 && (
          <Text as="p" type="supporting" color="secondary">
            {t("suggestions.unreadDomains", { domains: listed(data.unreadDomains) })}
          </Text>
        )}
        {data && (data.suggestions.length > 0 ? (
          <RowSections aria-label={t("suggestions.list")}>
            {groups.map(({ reason, label, rows, facts }) => (
              <RowSection key={reason} label={label} count={rows.length}>
                <Rows aria-label={label}>{rows.map((suggestion) => row(suggestion, "dismiss", facts(suggestion)))}</Rows>
              </RowSection>
            ))}
          </RowSections>
        ) : (
          <EmptyState headingLevel={2} title={t("suggestions.empty")} description={t("suggestions.emptyHint")} />
        ))}
        {data && data.dismissed.length > 0 && (
          <FoldedRows label={t("suggestions.dismissedCount", { number: formatInlineCount(data.dismissed.length) })}>
            <Rows aria-label={t("suggestions.dismissedList")}>
              {data.dismissed.map((suggestion) => row(suggestion, "restore"))}
            </Rows>
          </FoldedRows>
        )}
      </ContentStack>
    </Page>
  );
}
