import { useTranslation } from "react-i18next";
import { WebsiteSource } from "./WebsiteSuggestions";
import { formatInlineCount, signalCount, translate } from "./labels";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, ItemLines, PageFailure, Rows, TightStack, type FactItem } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personInSentence } from "../program-scope/ScopeRecords";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { StatusMark } from "../ui/status/StatusMark";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { isHttpsLink } from "./catalog";
import {
  addVendorSignalDomain,
  domainFromInput,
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
import type { Vendor } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const failureMessages: Record<string, string> = {
  get vendor_domain_limit() { return translate("domainLimit", { number: formatInlineCount(MAX_SIGNAL_DOMAINS) }); },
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
    ? <Button label={tVendor("addDomain")} variant={domains.length === 0 ? "primary" : "secondary"} onClick={() => setAdding(true)} />
    : null;
  const actions = domains.length > 0 && !ended ? (
    <>
      <Button label={tVendor("readAgain")} variant="secondary" isLoading={readAgain.isPending} onClick={() => readAgain.mutate()} />
      {addButton}
    </>
  ) : null;

  return (
    <ContentStack>
      <Region
        title={tVendor("publicSignals")}
        isTitleHidden
        description={tVendor("signalsHint")}
        meta={data.summary ? <Text type="supporting" color="secondary" hasTabularNumbers>{signalCount(data.summary)}</Text> : undefined}
        actions={actions}
      >
        {domains.length === 0 ? (
          <EmptyState
            headingLevel={2}
            title={tVendor("noDomainsListed")}
            description={ended
              ? tVendor("endedWithoutDomain")
              : tVendor("addDomainHint")}
            actions={addButton ?? undefined}
          />
        ) : (
          <Rows aria-label={tVendor("domains")}>
            {domains.map((domain) => (
              <DomainItem key={domain.domain} domain={domain} canRemove={!ended}
                isRemoving={remove.isPending && remove.variables === domain.domain}
                onRemove={() => remove.mutate(domain.domain)} />
            ))}
          </Rows>
        )}
      </Region>
      <Region title={tVendor("trustPage")} level={2}>
        {data.trustPage && isHttpsLink(data.trustPage)
          ? <ActionLink isFlush href={data.trustPage} label={tVendor("openTheVendorSTrustPage")} isExternal />
          : <Text color="secondary">{tVendor("trustPageHint")}</Text>}
      </Region>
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
      disabledReason={value.trim() === "" ? tVendor("enterADomain") : undefined}
    >
      <TextInput
        label={tVendor("domainName")}
        labelTooltip={`${tVendor("domainHint")} ${t("domainHelp")}`}
        value={value}
        placeholder={tVendor("domainPlaceholder")}
        isDisabled={add.isPending}
        status={fieldError ? { type: "error", message: fieldError } : undefined}
        onChange={(next) => {
          setValue(next);
          setError(undefined);
        }}
        onBlur={() => setTouched(true)}
      />
    </FormDrawer>
  );
}

function DomainItem({ domain, canRemove, isRemoving, onRemove }: {
  domain: VendorSignalDomain;
  canRemove: boolean;
  isRemoving: boolean;
  onRemove: () => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const signals = domain.signals;
  return (
    <ListItem
      label={(
        <ItemLines
          lead={<Text weight="semibold">{domain.domain}</Text>}
          supporting={signals
            ? <Text type="supporting" color="secondary">{tVendor("read")} <DateText value={signals.readAt} withTime /> {tVendor("addedBy")} {personInSentence(domain.addedBy)}</Text>
            : <Text type="supporting" color="secondary">{tVendor("notReadYet")}</Text>}
        />
      )}
      endContent={canRemove ? (
        <MoreMenu
          label={tVendor("moreActions", { name: domain.domain })}
          alignment="end"
          isDisabled={isRemoving}
          items={[{ label: tVendor("removeDomain"), onClick: onRemove }]}
        />
      ) : undefined}
      description={signals ? <SignalFacts signals={signals} /> : undefined}
    />
  );
}

function SignalStatus({ state, detail }: { state: SignalState; detail?: string }) {
  const { t: tVendor } = useTranslation("vendors");
  return <StatusMark form={lifecycleEntry("public_signal", state).form} label={tVendor(state)} detail={detail} />;
}

function SignalFacts({ signals }: { signals: DomainSignals }) {
  const { t } = useTranslation("vendor-vetting");
  const { t: tVendor } = useTranslation("vendors");
  // Passed tests are named on one line; a test that failed or could not be read keeps its own
  // line with the Email domains wording, which says what is wrong.
  const passedChecks = signals.email.checks.filter((check) => check.outcome === "passed");
  const otherChecks = signals.email.checks.filter((check) => check.outcome !== "passed");
  const items: FactItem[] = [
    {
      label: tVendor("emailProtection"),
      value: (
        <TightStack>
          <SignalStatus state={signals.email.state} />
          {passedChecks.length > 0 && (
            <Text type="supporting" color="secondary">{tVendor("passed")} {passedChecks.map((check) => check.title).join(", ")}</Text>
          )}
          {otherChecks.map((check) => (
            <ItemLines
              key={check.title}
              lead={<CheckResultBadge result={check.outcome as CheckResult} size="supporting" />}
              supporting={tVendor("checkSummary", { title: check.title, summary: check.summary })}
            />
          ))}
        </TightStack>
      ),
    },
    {
      label: tVendor("tls"),
      value: (
        <TightStack>
          <SignalStatus state={signals.tls.state} detail={signals.tls.protocol ?? undefined} />
          {signals.tls.certificateExpiresAt && (
            <Text type="supporting" color="secondary">{tVendor("certificateExpires")} <DateText value={signals.tls.certificateExpiresAt} /></Text>
          )}
          {signals.tls.problem && <Text type="supporting" color="secondary">{signals.tls.problem}</Text>}
        </TightStack>
      ),
    },
    {
      label: tVendor("securityTxt"),
      value: (
        <TightStack>
          <SignalStatus state={signals.securityTxt.state} />
          {signals.securityTxt.contacts.length > 0 && (
            <Text type="supporting">{tVendor("contact")} {joinNodes(signals.securityTxt.contacts.map((contact) => <ContactLink key={contact} contact={contact} />))}</Text>
          )}
          {signals.securityTxt.expiresAt && (
            <Text type="supporting" color="secondary">{tVendor("expires")} <DateText value={signals.securityTxt.expiresAt} /></Text>
          )}
          {signals.securityTxt.problem && <Text type="supporting" color="secondary">{signals.securityTxt.problem}</Text>}
        </TightStack>
      ),
    },
  ];
  items.push({
    label: t("references"),
    value: signals.website?.length ? (
      <TightStack>
        {signals.website.map((item) => <WebsiteSource key={item.kind} item={item} />)}
      </TightStack>
    ) : <Text color="secondary">{t(signals.website ? "none" : "unavailable")}</Text>,
  });
  items.push({
    label: t("breaches"),
    value: (
      <TightStack>
        {signals.breaches?.map((notice) => <BreachItem key={`${notice.title} ${notice.breachDate}`} notice={notice} />)}
        {signals.breaches?.length === 0 && <Text color="secondary">{t("breachesNone")}</Text>}
        {signals.breaches
          ? <Text type="supporting" color="secondary">{t("source")} <TextLink href={BREACH_SOURCE} isExternalLink>{BREACH_SOURCE_NAME}</TextLink></Text>
          : <Text color="secondary">{t("breachesUnread")}</Text>}
      </TightStack>
    ),
  });
  return <Facts placement="stack" items={items} />;
}

/** The breach catalogue, named and linked wherever its notices show: its licence (CC BY 4.0) asks for it. */
const BREACH_SOURCE = "https://haveibeenpwned.com/";
const BREACH_SOURCE_NAME = "Have I Been Pwned";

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
    return <TextLink href={contact}>{contact.slice("mailto:".length)}</TextLink>;
  }
  if (lower.startsWith("https://") && isHttpsLink(contact)) {
    return <TextLink href={contact} isExternalLink>{contact}</TextLink>;
  }
  return <Text as="span">{contact.replace(/^tel:/i, "")}</Text>;
}
