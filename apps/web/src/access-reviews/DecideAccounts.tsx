import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useRef, useState, type ReactNode, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { Actions, ContentStack, FilterBar, FilterSelector, SelectionToolbarFrame, TightStack, ViewTabs } from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { OutcomeBody } from "../ui/layout/OutcomePanel";
import { TabCount } from "../ui/layout/TabCount";
import { focusAfterClosingModals } from "../ui/overlay/OverlayPresence";
import { SegmentedBar } from "../ui/SegmentedBar";
import { AboutReview } from "./AboutReview";
import { AccountRow } from "./AccountRow";
import { accountRisk, gapNote, systemGaps, type Attention } from "./accountRisk";
import { accountLabel, ownDecider } from "./accountText";
import { mayReachFar } from "./roleReach";
import { systemLabel } from "./systems";
import { keepAccessAccounts, type AccessDecision, type AccessReviewAccount, type AccessReviewDetail } from "./transport";

/** What a row's button opens: the decision dialog with a decision already chosen, or the completion dialog. */
export type AccountAction =
  | { kind: "decide"; account: AccessReviewAccount; decision?: AccessDecision }
  | { kind: "several"; accounts: readonly AccessReviewAccount[]; decision: AccessDecision }
  | { kind: "completion"; account: AccessReviewAccount };

const TABS = ["to_decide", "to_carry_out", "done"] as const;
type Tab = (typeof TABS)[number];

/** The groups of undecided accounts in the order they are worked through. */
const ATTENTION_ORDER: readonly Attention[] = ["first", "high", "unknown", "plain", "listed"];
/** An account with a warning or high access is decided on its own, so it is never overlooked among others. */
const DECIDED_ALONE: readonly Attention[] = ["first", "high"];
/** The most accounts the API decides in one call. */
const DECIDE_ACCOUNTS_MAX = 1000;

/** The tab an account waits in: a decision that still has to be carried out is not done. */
function accountTab(account: AccessReviewAccount): Tab {
  if (account.state === "to_decide") return "to_decide";
  return account.state === "removal_open" || (account.state === "changed" && !account.changedOn) ? "to_carry_out" : "done";
}

/**
 * An open review while it is worked on: how far it is, then the accounts grouped by the attention a decision needs.
 * An account keeps its access in one press only when its system reported everything about it and nothing stands out;
 * any other opens the decision dialog. Accounts without a warning or high access can also be selected for one decision. A fact no system reported is named as unknown, never counted as fine.
 */
export function DecideAccounts({ access, detail, emptyState, tabHref, decidedHere, onAction, onSaved, onStale, onAuthFailure }: {
  access: WorkspaceAccess;
  detail: AccessReviewDetail;
  /** What To decide says once every account is decided. */
  emptyState: ReactNode;
  tabHref: string;
  /** The accounts whose decision was just saved on this page; the list empties it once the focus has moved on. */
  decidedHere: RefObject<readonly string[]>;
  onAction: (action: AccountAction) => void;
  onSaved: (detail: AccessReviewDetail, accountIds: readonly string[]) => void;
  onStale: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("access-reviews");
  const toast = useActionToast();
  const { review } = detail;
  // An account that needs a second person waits for a decision again, for everybody but who decided it.
  const accounts = detail.accounts.map((account) => (account.decideAgain && detail.canDecide && !account.own && account.decidedBy?.id !== access.memberId
    ? { ...account, state: "to_decide" as const } : account));
  const waitingAgain = accounts.filter((account) => account.state === "to_decide" && account.decision).length;
  const inTabs: Record<Tab, AccessReviewAccount[]> = { to_decide: [], to_carry_out: [], done: [] };
  for (const account of accounts) inTabs[accountTab(account)].push(account);
  const [tab, setTab] = useState<Tab>("to_decide");
  const [system, setSystem] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [saving, setSaving] = useState<ReadonlySet<string>>(new Set());
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  const systems = [...new Set(accounts.flatMap((account) => account.provider ?? []))];
  const needle = query.trim().toLocaleLowerCase();
  const inTab = inTabs[tab];
  const shown = inTab.filter((account) => (!system || account.provider === system)
    && (!needle || [accountLabel(review, account), account.account, account.email, account.role, ...(account.groups ?? [])]
      .some((text) => text?.toLocaleLowerCase().includes(needle))));
  const gaps = systemGaps(accounts, review);
  const groups = ATTENTION_ORDER.map((attention) => ({
    attention,
    // People who left or are leaving come first; then the more a system left out about an account, the sooner it is looked at.
    rows: shown.filter((account) => accountRisk(account, review).attention === attention)
      .sort((left, right) => Number(Boolean(right.departure)) - Number(Boolean(left.departure))
        || accountRisk(right, review).missing.length - accountRisk(left, review).missing.length),
  })).filter((group) => group.rows.length > 0);

  // A decided account leaves the list with the button that was pressed, so the next row takes the focus: on its name,
  // where pressing Enter once too often opens a dialog and decides nothing.
  const listId = useId();
  const area = useRef<HTMLDivElement>(null);
  const rowId = (id: string) => `${listId}-${id}`;
  const listed = tab === "to_decide" ? groups.flatMap((group) => group.rows.map((account) => account.id)) : shown.map((account) => account.id);
  const lastListed = useRef(listed);
  useEffect(() => {
    // A colleague's decision arrives with a background read and leaves the focus where the member is working.
    const saved = decidedHere.current;
    decidedHere.current = [];
    const before = lastListed.current;
    const decided = before.filter((id) => saved.includes(id) && !listed.includes(id)).at(-1);
    // Nor does the member's own decision interrupt a search begun while it was being saved.
    if (decided === undefined || (document.activeElement instanceof HTMLInputElement && area.current?.contains(document.activeElement))) return;
    const last = before.indexOf(decided);
    const next = before.slice(last + 1).find((id) => listed.includes(id)) ?? listed.at(-1);
    return focusAfterClosingModals(() => (next && document.getElementById(rowId(next))?.querySelector<HTMLElement>("a, button")) || area.current);
    // A search, a filter or another tab changes the list without moving the focus.
  }, [detail]);
  useEffect(() => {
    lastListed.current = listed;
  });

  /** Keeps every account named, or none of them. */
  async function keep(rows: readonly AccessReviewAccount[]) {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setSaving(new Set(rows.map((row) => row.id)));
    try {
      const next = await keepAccessAccounts(access, review.id, rows.map((row) => row.id), withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      toast.done(rows.length === 1 ? t("keptToast") : t("keptMany", { count: rows.length, formattedCount: formatCount(rows.length) }));
      onSaved(next, rows.map((row) => row.id));
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = apiErrorCode(error);
      if (code === "access_review_own_account") toast.failed(t("ownDecision"));
      else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAuthFailure(error);
      else if (error instanceof ControlScopeError) onAuthFailure();
      else if (error instanceof ApiError && (error.status === 404 || error.status === 409)) onStale();
      else toast.failed(t("decisionFailed"));
    } finally {
      running.current = null;
      if (!controller.signal.aborted) setSaving(new Set());
    }
  }

  const mayDecide = (account: AccessReviewAccount) => detail.canDecide && !account.own;

  // The selection is kept through a search or a filter. An account someone else decided meanwhile drops out of it.
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set());
  const anchor = useRef<string | null>(null);
  // What a service account may do and who answers for it stand only in its own decision.
  const joins = (account: AccessReviewAccount) => mayDecide(account) && !account.serviceAccount
    && !DECIDED_ALONE.includes(accountRisk(account, review).attention) && !mayReachFar(account, review.source);
  const selected = inTabs.to_decide.filter((account) => selectedIds.has(account.id) && joins(account));
  const joining = tab === "to_decide" ? groups.flatMap((group) => group.rows).filter(joins).map((account) => account.id) : [];
  const isSelecting = tab === "to_decide" && selected.length > 0;
  const isFull = selected.length >= DECIDE_ACCOUNTS_MAX;

  function select(ids: readonly string[], isSelected: boolean) {
    const next = new Set(selected.map((account) => account.id));
    for (const id of ids) {
      if (!isSelected) next.delete(id);
      else if (next.size < DECIDE_ACCOUNTS_MAX) next.add(id);
    }
    setSelectedIds(next);
  }

  function toggle(id: string, isSelected: boolean, isRange: boolean) {
    const from = isRange && anchor.current ? joining.indexOf(anchor.current) : -1;
    const to = joining.indexOf(id);
    select(from < 0 ? [id] : joining.slice(Math.min(from, to), Math.max(from, to) + 1), isSelected);
    anchor.current = id;
  }

  function clearSelection() {
    // The bar leaves with the button that was pressed, so the focus goes to a row that was selected. Escape on a row
    // presses the same button and leaves the focus alone. Safari never focuses a clicked button, so the bar is no test.
    const isOnRow = document.activeElement?.closest(".oc-decision-row") != null;
    const first = joining.find((id) => selectedIds.has(id));
    setSelectedIds(new Set());
    anchor.current = null;
    if (isOnRow) return;
    ((first && document.getElementById(rowId(first))?.querySelector("input")) || area.current)?.focus();
  }

  function rowEnd(account: AccessReviewAccount, attention: Attention): ReactNode {
    if (!mayDecide(account)) return undefined;
    const name = accountLabel(review, account);
    const button = (key: string, label: string, onClick: () => void) => (
      <Button key={key} variant="secondary" label={label} aria-label={t("decideFor", { action: label, name })}
        isDisabled={saving.size > 0} onClick={onClick} />
    );
    if (tab === "to_decide") {
      return [
        button("change", t("changeShort"), () => onAction({ kind: "decide", account, decision: "change" })),
        button("revoke", t("removeShort"), () => onAction({ kind: "decide", account, decision: "revoke" })),
        button("keep", t("keepShort"), () => {
          if (attention === "plain") void keep([account]);
          else onAction({ kind: "decide", account, decision: "keep" });
        }),
      ];
    }
    if (tab === "done") return undefined;
    return (
      <>
        {button("completion", t(account.state === "changed" ? "recordChange" : "recordRemoval"), () => onAction({ kind: "completion", account }))}
        <MoreMenu alignment="end" label={t("actions", { name })}
          items={[{ label: t("changeDecision"), onClick: () => onAction({ kind: "decide", account }) }]} />
      </>
    );
  }

  const row = (account: AccessReviewAccount, attention: Attention) => (
    <AccountRow key={account.id} account={account} detail={detail} likelyKept={tab === "to_decide" && attention === "plain"} isBusy={saving.has(account.id)}
      ownDecider={account.own ? ownDecider(review, account, access.memberId) : undefined} rowId={rowId(account.id)}
      end={rowEnd(account, attention)} openHref={tabHref}
      selection={tab === "to_decide" && joins(account) ? {
        label: t("selectAccount", { name: accountLabel(review, account) }),
        isSelected: selectedIds.has(account.id),
        isSelecting,
        isDisabled: saving.size > 0 || (isFull && !selectedIds.has(account.id)),
        onToggle: (isSelected, isRange) => toggle(account.id, isSelected, isRange),
      } : undefined}
      // A removal or change that was carried out is on record and can't be decided again.
      onOpen={mayDecide(account) && account.state !== "removed" && !account.changedOn ? () => onAction({ kind: "decide", account }) : undefined} />
  );

  const groupTitle: Record<Attention, string> = {
    first: t("lookFirst"), high: t("highAccess"), unknown: t("factsMissing"), plain: t("nothingUnusual"), listed: t("accounts"),
  };
  const groupHint: Partial<Record<Attention, string>> = { high: t("highAccessHint"), plain: t("usualAccessHint") };
  const tabLabel: Record<Tab, string> = { to_decide: t("toDecide"), to_carry_out: t("toCarryOut"), done: t("doneTab") };
  const stateCount = (...states: AccessReviewAccount["state"][]) => accounts.filter((account) => states.includes(account.state)).length;

  return (
    <ContentStack containerRef={area} tabIndex={-1}>
      <TightStack>
        <Text hasTabularNumbers>
          {t("progress", { decided: formatCount(review.decidedCount - waitingAgain), total: formatCount(review.accountCount) })}
        </Text>
        <SegmentedBar
          isLead
          tone="solid"
          total={accounts.length}
          segments={[
            { label: t("removed"), count: stateCount("removed", "removal_open"), variant: "accent" },
            { label: t("changed"), count: stateCount("changed"), variant: "accent-soft" },
            { label: t("kept"), count: stateCount("kept"), variant: "neutral" },
            { label: t("toDecide"), count: inTabs.to_decide.length, variant: "open" },
          ]}
        />
        {detail.leaversUnread && <Text type="supporting" color="secondary">{t("leaversUnread")}</Text>}
      </TightStack>
      <ViewTabs
        label={t("accounts")}
        tabs={TABS.map((id) => ({ id, label: tabLabel[id], endContent: <TabCount value={inTabs[id].length} />, href: tabHref }))}
        currentId={tab}
        onSelect={(id) => setTab(TABS.find((item) => item === id) ?? "to_decide")}
        end={accounts.length > 1 && (
          <FilterBar label={t("accounts")}>
            <TextInput type="search" startIcon="search" label={t("searchAccounts")} isLabelHidden placeholder={t("searchAccounts")}
              value={query} onChange={setQuery} />
            {systems.length > 1 && (
              <FilterSelector label={t("system")} isLabelHidden placeholder={t("system")} hasClear value={system}
                options={systems.map((id) => ({ value: id, label: systemLabel(id) }))} onChange={(value) => setSystem(value ?? null)} />
            )}
          </FilterBar>
        )}
      />
      {isSelecting && (
        <SelectionToolbarFrame
          aria-label={t("decideSelected")}
          label={t("decideSelected")}
          hasChoices
          selection={{ selectedCount: selected.length, clearSelection }}
          clearLabel={t("clearSelected")}
          renderSelectionLabel={(count) => t(isFull ? "selectedMost" : "selectedAccounts", { count, formattedCount: formatCount(count) })}
          startContent={(
            <Actions>
              {([["change", "changeShort"], ["revoke", "removeShort"], ["keep", "keepShort"]] as const).map(([decision, label]) => (
                <Button key={decision} variant="secondary" label={t(label)} isDisabled={saving.size > 0}
                  onClick={() => onAction({ kind: "several", accounts: selected, decision })} />
              ))}
            </Actions>
          )}
        />
      )}
      <OutcomeBody>
        {shown.length === 0 && inTab.length > 0 ? (
          <OcEmptyState variant="no-results" headingLevel={2} hint={t("noAccountsMatchHint")}>{t("noAccountsMatch")}</OcEmptyState>
        ) : shown.length === 0 && tab === "to_decide" ? emptyState
        : shown.length === 0 ? (
          <EmptyState isCompact headingLevel={2} title={tab === "to_carry_out" ? t("nothingToCarryOut") : t("nothingDone")} />
        ) : tab !== "to_decide" ? (
          <DecisionGroup key={tab} title={tabLabel[tab]} count={shown.length} isTitleHidden={shown.length === inTab.length}>
            {shown.map((account) => row(account, "listed"))}
          </DecisionGroup>
        ) : groups.map(({ attention, rows }) => {
          const keepable = attention === "plain" ? rows.filter(mayDecide).slice(0, DECIDE_ACCOUNTS_MAX) : [];
          return (
            <DecisionGroup key={attention} title={groupTitle[attention]} count={rows.length} hint={attention === "unknown" ? gapNote(rows, gaps, review) : groupHint[attention]}
              action={keepable.length > 1 && (
                <Button variant="secondary" isDisabled={saving.size > 0} onClick={() => void keep(keepable)}
                  label={t("keepThese", { count: keepable.length, formattedCount: formatCount(keepable.length) })} />
              )}>
              {rows.map((account) => row(account, attention))}
            </DecisionGroup>
          );
        })}
        <AboutReview detail={detail} />
      </OutcomeBody>
    </ContentStack>
  );
}
