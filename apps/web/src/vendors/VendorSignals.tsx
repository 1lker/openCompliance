import { useTranslation } from "react-i18next";
import { WebsiteSource } from "./WebsiteSuggestions";
import { formatInlineCount, translate } from "./labels";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { myWorkQueuesListing } from "../my-work/queries";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, InlineFacts, InlineRow, ItemLines, PageFailure, TightStack } from "../ui/layout";
import { Actions } from "../ui/layout/Actions";
import type { GroupTone } from "../ui/layout/GroupMark";
import { OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personInSentence } from "../program-scope/ScopeRecords";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { isHttpsLink } from "./catalog";
import {
  addVendorSignalDomain,
  domainFromInput,
  markVendorSignalChangesSeen,
  SYSTEM_MEMBER,
  websiteDomain,
  MAX_SIGNAL_DOMAINS,
  publicSignalsKey,
  readVendorSignalsAgain,
  removeVendorSignalDomain,
  vendorPublicSignalsQuery,
  type BreachNotice,
  type DomainSignals,
  type SignalState,
  type VendorPublicSignals,
  type VendorSignalDomain,
} from "./publicSignals";
import { hasUnread, SignalChanges } from "./SignalChanges";
import { BREACH_SOURCE, BREACH_SOURCE_NAME } from "./constants";
import type { Vendor } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { useMissingInput } from "../ui/forms/useMissingInput";

const failureMessages: Record<string, string> = {
  get vendor_domain_limit() { return translate("domainLimit", { number: formatInlineCount(MAX_SIGNAL_DOMAINS) }); },
  get collection_paused() { return translate("collectionPaused"); },
  get vendor_ended() { return translate("endedSignals"); },
  get invalid_request() { return translate("domainExample"); },
};

function failureText(failure: unknown, fallback: string): string {
  const reason = failure instanceof ApiError ? failure.reason : undefined;
  return (reason && failureMessages[reason]) ?? fallback;
}

/**
 * A vendor's public signals (DESIGN.md "Record page": headed regions): what anyone can read about the vendor from
 * outside, per domain, each with the time it was read. The count says how many of the four signals hold; it is
 * never a rating.
 */
export function VendorSignals({ access, vendor, onAccessChange }: {
  access: WorkspaceAccess;
  vendor: Vendor;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  const key = publicSignalsKey(access, vendor.id);
  const signals = useQuery(vendorPublicSignalsQuery(access, vendor.id));
  const [adding, setAdding] = useState(false);
  const ended = vendor.status === "ended";
  const store = (next: VendorPublicSignals) => {
    client.setQueryData(key, next);
    // Any read can open or close a change, which My work lists.
    void client.invalidateQueries(myWorkQueuesListing(access, ["vendor_signal_change"]));
    void client.invalidateQueries({ queryKey: ["vendors"], exact: false, predicate: (query) => query.queryKey.includes("list") });
  };
  const readAgain = useMutation({
    mutationFn: () => readVendorSignalsAgain(access, vendor.id),
    onSuccess: (next) => {
      store(next);
      toast.done(tVendor("signalsRead"));
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(failureText(failure, tVendor("readFailed")), { retry: () => readAgain.mutate() });
    },
  });
  const markSeen = useMutation({
    mutationFn: (ids: readonly string[]) => markVendorSignalChangesSeen(access, vendor.id, ids),
    onSuccess: store,
    onError: (failure, ids) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(tVendor("signalChanges.seenFailed"), { retry: () => markSeen.mutate(ids) });
    },
  });
  const remove = useMutation({
    mutationFn: (domain: string) => removeVendorSignalDomain(vendor.id, domain),
    onSuccess: (next, domain) => {
      store(next);
      toast.done(tVendor("removed", { domain }));
    },
    onError: (failure, domain) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(tVendor("removeFailed", { domain }), { retry: () => remove.mutate(domain) });
    },
  });

  if (signals.status === "pending") return <RegionSkeleton label={tVendor("loadingPublicSignals")} rows={2} />;
  if (signals.status === "error" && !signals.data) {
    return <PageFailure kind="load" headingLevel={2} title={tVendor("signalsLoadFailed")} onRetry={() => void signals.refetch()} />;
  }
  const data = signals.data;
  const domains = data.domains;
  const full = domains.length >= MAX_SIGNAL_DOMAINS;
  const addButton = !ended && !full
    ? <Button label={tVendor("addDomain")} variant="secondary" onClick={() => setAdding(true)} />
    : null;
  const actions = domains.length > 0 && !ended ? (
    <>
      <Button label={tVendor("readAgain")} variant="secondary" isLoading={readAgain.isPending} onClick={() => readAgain.mutate()} />
      {addButton}
    </>
  ) : null;

  const trustPage = data.trustPage && isHttpsLink(data.trustPage) ? data.trustPage : undefined;
  const { notMet, isPartlyUnread } = signalGaps(domains, Boolean(trustPage));

  return (
    <ContentStack>
      {domains.length === 0 ? (
        <Region title={tVendor("publicSignals")} isTitleHidden>
          <EmptyState
            headingLevel={2}
            title={tVendor("noDomainsListed")}
            description={ended ? tVendor("endedWithoutDomain") : undefined}
            actions={addButton ?? undefined}
          />
        </Region>
      ) : data.summary && (
        <OutcomePanel
          lead={tVendor("signalsMetLead", { met: formatCount(data.summary.met), total: formatCount(data.summary.total) })}
          rest={notMet.length > 0 ? tVendor("signalsNotMet", { names: notMet.join(", ") }) : undefined}
        >
          <OutcomeDetails>
            <ContentStack>
              <InlineFacts items={[
                !ended && tVendor(data.schedule ? `signalChanges.${data.schedule}` : "signalChanges.unscheduled"),
                isPartlyUnread && tVendor("signalsPartlyUnread"),
                tVendor("signalsHint"),
              ]} />
              {actions && <Actions>{actions}</Actions>}
            </ContentStack>
          </OutcomeDetails>
        </OutcomePanel>
      )}
      {(domains.length > 0 || data.changes.length > 0) && (
        <SignalChanges changes={data.changes} domains={domains} isMarking={markSeen.isPending}
          onSeen={(ids, done) => markSeen.mutate(ids, { onSuccess: done })} />
      )}
      {domains.map((domain) => (
        <DomainItem key={domain.domain} domain={domain} canRemove={!ended}
          isRemoving={remove.isPending && remove.variables === domain.domain}
          onRemove={() => remove.mutate(domain.domain)} />
      ))}
      <ProofList label={tVendor("trustPage")}>
        <ProofRow
          tone={trustPage ? "good" : "attention"}
          title={tVendor("trustPage")}
          state={tVendor(trustPage ? "met" : "notRecorded")}
          detail={trustPage ? <TextLink type="supporting" href={trustPage} isExternalLink>{new URL(trustPage).hostname}</TextLink> : undefined}
        />
      </ProofList>
      <OverlayPresence value={adding ? vendor : null}>
        {(open) => (
          <AddDomainDrawer
            access={access}
            vendor={open}
            initial={domains.length === 0 ? websiteDomain(open) : ""}
            onClose={() => setAdding(false)}
            onAdded={(next, domain) => {
              store(next);
              setAdding(false);
              toast.done(tVendor("added", { domain }));
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}

function AddDomainDrawer({ access, vendor, initial, onClose, onAdded, onAccessChange }: {
  access: WorkspaceAccess;
  vendor: Vendor;
  initial: string;
  onClose: () => void;
  onAdded: (signals: VendorPublicSignals, domain: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendor-vetting");
  const { t: tVendor } = useTranslation("vendors");
  const [value, setValue] = useState(initial);
  const [touched, setTouched] = useState(false);
  const [error, setError] = useState<string>();
  const domain = domainFromInput(value);
  const add = useMutation({
    mutationFn: (name: string) => addVendorSignalDomain(access, vendor.id, name),
    onSuccess: (next, name) => onAdded(next, name),
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(failureText(failure, tVendor("addDomainFailed")));
    },
  });
  const fieldError = touched && value.trim() !== "" && !domain ? tVendor("domainExample") : undefined;
  const { showMissing, missingStatus } = useMissingInput(value.trim() === "" ? ["domain", tVendor("enterADomain")] : null);
  return (
    <FormDrawer
      title={tVendor("addDomain")}
      subtitle={vendor.name}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (domain) add.mutate(domain);
      }}
      submitLabel={tVendor("addAndRead")}
      isSubmitting={add.isPending}
      isDirty={value !== initial}
      error={error}
      onMissing={showMissing}
    >
      <TextInput
        label={tVendor("domainName")}
        labelTooltip={`${tVendor("domainHint")} ${t("domainHelp")}`}
        value={value}
        placeholder={tVendor("domainPlaceholder")}
        isDisabled={add.isPending}
        status={missingStatus("domain") ?? (fieldError ? { type: "error", message: fieldError } : undefined)}
        onChange={(next) => {
          setValue(next);
          setError(undefined);
        }}
        onBlur={() => setTouched(true)}
      />
    </FormDrawer>
  );
}

/** One domain: its name with the time it was read, then one row per signal, its state at the end of the line. */
function DomainItem({ domain, canRemove, isRemoving, onRemove }: {
  domain: VendorSignalDomain;
  canRemove: boolean;
  isRemoving: boolean;
  onRemove: () => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const signals = domain.signals;
  const added = domain.addedBy.id === SYSTEM_MEMBER
    ? tVendor("signalChanges.fromWebsite")
    : <>{tVendor("addedBy")} {personInSentence(domain.addedBy)}</>;
  const next = domain.nextReadAt && canRemove
    && <>{" "}{tVendor("signalChanges.nextRead")} <DateText value={domain.nextReadAt} /></>;
  return (
    <Region
      title={domain.domain}
      description={signals
        ? <Text type="supporting" color="secondary">{tVendor("read")} <DateText value={signals.readAt} withTime /> {added}{next}</Text>
        : <Text type="supporting" color="secondary">{tVendor("notReadYet")}{next && <> {next}</>}</Text>}
      menu={canRemove ? (
        <MoreMenu
          label={tVendor("moreActions", { name: domain.domain })}
          alignment="end"
          isDisabled={isRemoving}
          items={[{ label: tVendor("removeDomain"), onClick: onRemove }]}
        />
      ) : undefined}
    >
      {signals && <SignalRows domain={domain.domain} signals={signals} />}
    </Region>
  );
}

const SIGNAL_TONES: Record<SignalState, GroupTone> = { met: "good", not_met: "attention", unknown: "gap" };

/** What the sentence at the top names: the signals that are not met, and whether any could not be read. */
function signalGaps(domains: readonly VendorSignalDomain[], hasTrustPage: boolean) {
  const names = { email: "emailProtection", tls: "tls", securityTxt: "securityTxt" } as const;
  const keys = ["email", "tls", "securityTxt"] as const;
  const notMet = keys.filter((key) => domains.some(({ signals }) => signals?.[key].state === "not_met")).map((key) => translate(names[key]));
  return {
    notMet: hasTrustPage ? notMet : [...notMet, translate("trustPage")],
    isPartlyUnread: domains.some(hasUnread),
  };
}

function SignalRows({ domain, signals }: { domain: string; signals: DomainSignals }) {
  const { t } = useTranslation("vendor-vetting");
  const { t: tVendor } = useTranslation("vendors");
  // Passed tests are named on one line; a test that failed or could not be read keeps its own
  // line with the Email domains wording, which says what is wrong.
  const passedChecks = signals.email.checks.filter((check) => check.outcome === "passed");
  const otherChecks = signals.email.checks.filter((check) => check.outcome !== "passed");
  const hasBreaches = !!signals.breaches?.length;
  const row = (state: SignalState) => ({ tone: SIGNAL_TONES[state], state: tVendor(state) });
  return (
    <ProofList label={domain}>
      <ProofRow
        {...row(signals.email.state)}
        title={tVendor("emailProtection")}
        detail={passedChecks.length > 0
          ? <>{tVendor("passed")} {passedChecks.map((check) => check.title).join(", ")}</>
          : undefined}
        body={otherChecks.length > 0 ? (
          <TightStack>
            {otherChecks.map((check) => (
              <InlineRow key={check.title}>
                <CheckResultBadge result={check.outcome as CheckResult} size="supporting" />
                <Text type="supporting" color="secondary">
                  {check.outcome === "failed" ? check.summary : `${check.title}: ${check.summary}`}
                </Text>
              </InlineRow>
            ))}
          </TightStack>
        ) : undefined}
      />
      <ProofRow
        {...row(signals.tls.state)}
        title={tVendor("tls")}
        detail={(
          <InlineFacts items={[
            signals.tls.protocol,
            signals.tls.certificateExpiresAt && <>{tVendor("certificateExpires")} <DateText value={signals.tls.certificateExpiresAt} /></>,
            signals.tls.problem,
          ]} />
        )}
      />
      <ProofRow
        {...row(signals.securityTxt.state)}
        title={tVendor("securityTxt")}
        detail={(
          <InlineFacts items={[
            signals.securityTxt.contacts.length > 0
              && <>{tVendor("contact")} {joinNodes(signals.securityTxt.contacts.map((contact) => <ContactLink key={contact} contact={contact} />))}</>,
            signals.securityTxt.expiresAt && <>{tVendor("expires")} <DateText value={signals.securityTxt.expiresAt} /></>,
            signals.securityTxt.problem,
          ]} />
        )}
      />
      <ProofRow
        tone={signals.website ? "idle" : "gap"}
        title={t("references")}
        state={signals.website ? (signals.website.length === 0 ? tVendor("none") : undefined) : tVendor("signalNotRead")}
        body={signals.website?.length ? (
          <TightStack>
            {signals.website.map((item) => <WebsiteSource key={item.kind} item={item} />)}
          </TightStack>
        ) : undefined}
      />
      <ProofRow
        tone={!signals.breaches || signals.breachesUnreadable ? "gap" : hasBreaches ? "attention" : "good"}
        title={t("breaches")}
        state={!signals.breaches ? tVendor("signalNotRead") : hasBreaches || signals.breachesUnreadable ? undefined : tVendor("none")}
        detail={signals.breaches ? (
          <InlineFacts items={[
            !!signals.breachesUnreadable && t("breachesUnreadable", {
              count: signals.breachesUnreadable, number: formatCount(signals.breachesUnreadable),
            }),
            <>{t("source")} <TextLink type="supporting" href={BREACH_SOURCE} isExternalLink>{BREACH_SOURCE_NAME}</TextLink></>,
            signals.breachesReadAt && <>{tVendor("read")} <DateText value={signals.breachesReadAt} withTime /></>,
          ]} />
        ) : undefined}
        body={hasBreaches ? (
          <TightStack>
            {signals.breaches?.map((notice) => <BreachItem key={`${notice.title} ${notice.breachDate}`} notice={notice} />)}
          </TightStack>
        ) : undefined}
      />
    </ProofList>
  );
}

/** One listed breach, as the catalogue states it: a fact, with no severity and no state mark. */
function BreachItem({ notice }: { notice: BreachNotice }) {
  const { t } = useTranslation("vendor-vetting");
  return (
    <ItemLines
      lead={<Text weight="medium">{notice.title}</Text>}
      supporting={(
        <Text type="supporting" color="secondary">
          <DateText value={notice.breachDate} />{", "}
          {t("breachAccounts", { count: notice.accounts, number: formatCount(notice.accounts) })}
          {notice.verified ? "" : `, ${t("breachUnverified")}`}
        </Text>
      )}
      body={notice.dataClasses.length > 0
        ? <Text type="supporting" color="secondary">{notice.dataClasses.join(", ")}</Text>
        : undefined}
    />
  );
}

function joinNodes(nodes: ReactNode[]): ReactNode {
  return nodes.flatMap((node, index) => (index === 0 ? [node] : [", ", node]));
}

/** A security contact: an email or web address opens; a telephone number is shown as written. */
function ContactLink({ contact }: { contact: string }) {
  const lower = contact.toLowerCase();
  if (lower.startsWith("mailto:")) {
    return <TextLink type="supporting" href={contact}>{contact.slice("mailto:".length)}</TextLink>;
  }
  if (lower.startsWith("https://") && isHttpsLink(contact)) {
    return <TextLink type="supporting" href={contact} isExternalLink>{contact}</TextLink>;
  }
  return <Text as="span" type="supporting" color="secondary">{contact.replace(/^tel:/i, "")}</Text>;
}
