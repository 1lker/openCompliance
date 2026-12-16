import { useTranslation } from "react-i18next";
import { WebsiteSource } from "./WebsiteSuggestions";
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
import { LifecycleText } from "../ui/status/LifecycleText";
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
  type DomainSignals,
  type VendorPublicSignals,
  type VendorSignalDomain,
} from "./publicSignals";
import type { Vendor } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const failureMessages: Record<string, string> = {
  vendor_domain_limit: `A vendor lists at most ${MAX_SIGNAL_DOMAINS} domains. Remove one first.`,
  vendor_ended: "This vendor has ended, so its signals are no longer read.",
  invalid_request: "Enter a domain such as vendor.example.",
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
      toast.done("Signals read");
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(failureText(failure, "The signals could not be read. Try again."), { retry: () => readAgain.mutate() });
    },
  });
  const remove = useMutation({
    mutationFn: (domain: string) => removeVendorSignalDomain(vendor.id, domain),
    onSuccess: (next, domain) => {
      store(next);
      toast.done(`${domain} removed`);
    },
    onError: (failure, domain) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(`${domain} could not be removed. Try again.`, { retry: () => remove.mutate(domain) });
    },
  });

  if (signals.status === "pending") return <RegionSkeleton label="Loading public signals" rows={2} />;
  if (signals.status === "error" && !signals.data) {
    return <PageFailure kind="load" headingLevel={2} title="The public signals could not be loaded." onRetry={() => void signals.refetch()} />;
  }
  const data = signals.data;
  const domains = data.domains;
  const full = domains.length >= MAX_SIGNAL_DOMAINS;
  const addButton = !ended && !full
    ? <Button label="Add domain" variant={domains.length === 0 ? "primary" : "secondary"} onClick={() => setAdding(true)} />
    : null;
  const actions = domains.length > 0 && !ended ? (
    <>
      <Button label="Read again" variant="secondary" isLoading={readAgain.isPending} onClick={() => readAgain.mutate()} />
      {addButton}
    </>
  ) : null;

  return (
    <ContentStack>
      <Region
        title="Public signals"
        isTitleHidden
        description="What anyone can read about this vendor from outside, without asking the vendor. These are facts with the time they were read, not a security rating."
        meta={data.summary ? <Text type="supporting" color="secondary" hasTabularNumbers>{data.summary.met} of {data.summary.total} signals</Text> : undefined}
        actions={actions}
      >
        {domains.length === 0 ? (
          <EmptyState
            headingLevel={2}
            title="No domains listed"
            description={ended
              ? "No domain was listed before this vendor ended."
              : "Add the vendor's domain to read its email protection, the TLS its website serves and its security.txt."}
            actions={addButton ?? undefined}
          />
        ) : (
          <Rows aria-label="Domains">
            {domains.map((domain) => (
              <DomainItem key={domain.domain} domain={domain} canRemove={!ended}
                isRemoving={remove.isPending && remove.variables === domain.domain}
                onRemove={() => remove.mutate(domain.domain)} />
            ))}
          </Rows>
        )}
      </Region>
      <Region title="Trust page" level={2}>
        {data.trustPage && isHttpsLink(data.trustPage)
          ? <ActionLink isFlush href={data.trustPage} label="Open the vendor's trust page" isExternal />
          : <Text color="secondary">None recorded. Edit the vendor's details to add its trust or security page.</Text>}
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
              toast.done(`${domain} added`);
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
      setError(failureText(failure, "The domain could not be added. Try again."));
    },
  });
  const fieldError = touched && value.trim() !== "" && !domain ? "Enter a domain such as vendor.example." : undefined;
  return (
    <FormDrawer
      title="Add domain"
      subtitle={`Read ${vendor.name}'s public signals for a domain it uses.`}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (domain) add.mutate(domain);
      }}
      submitLabel="Add and read"
      isSubmitting={add.isPending}
      isDirty={value !== initial}
      error={error}
      disabledReason={value.trim() === "" ? "Enter a domain." : undefined}
    >
      <TextInput
        label="Domain"
        description={t("domainHelp")}
        value={value}
        placeholder="vendor.example"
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
  const signals = domain.signals;
  return (
    <ListItem
      label={(
        <ItemLines
          lead={<Text weight="semibold">{domain.domain}</Text>}
          supporting={signals
            ? <Text type="supporting" color="secondary">Read <DateText value={signals.readAt} withTime /> · Added by {personInSentence(domain.addedBy)}</Text>
            : <Text type="supporting" color="secondary">Not read yet</Text>}
        />
      )}
      endContent={canRemove ? (
        <MoreMenu
          label={`More actions for ${domain.domain}`}
          alignment="end"
          isDisabled={isRemoving}
          items={[{ label: "Remove domain", onClick: onRemove }]}
        />
      ) : undefined}
      description={signals ? <SignalFacts signals={signals} /> : undefined}
    />
  );
}

function SignalFacts({ signals }: { signals: DomainSignals }) {
  const { t } = useTranslation("vendor-vetting");
  // Passed tests are named on one line; a test that failed or could not be read keeps its own
  // line with the Email domains wording, which says what is wrong.
  const passedChecks = signals.email.checks.filter((check) => check.outcome === "passed");
  const otherChecks = signals.email.checks.filter((check) => check.outcome !== "passed");
  const items: FactItem[] = [
    {
      label: "Email protection",
      value: (
        <TightStack>
          <LifecycleText kind="public_signal" state={signals.email.state} />
          {passedChecks.length > 0 && (
            <Text type="supporting" color="secondary">Passed: {passedChecks.map((check) => check.title).join(", ")}</Text>
          )}
          {otherChecks.map((check) => (
            <ItemLines
              key={check.title}
              lead={<CheckResultBadge result={check.outcome as CheckResult} size="supporting" />}
              supporting={`${check.title}: ${check.summary}`}
            />
          ))}
        </TightStack>
      ),
    },
    {
      label: "TLS",
      value: (
        <TightStack>
          <LifecycleText kind="public_signal" state={signals.tls.state} detail={signals.tls.protocol ?? undefined} />
          {signals.tls.certificateExpiresAt && (
            <Text type="supporting" color="secondary">Certificate expires <DateText value={signals.tls.certificateExpiresAt} /></Text>
          )}
          {signals.tls.problem && <Text type="supporting" color="secondary">{signals.tls.problem}</Text>}
        </TightStack>
      ),
    },
    {
      label: "security.txt",
      value: (
        <TightStack>
          <LifecycleText kind="public_signal" state={signals.securityTxt.state} />
          {signals.securityTxt.contacts.length > 0 && (
            <Text type="supporting">Contact {joinNodes(signals.securityTxt.contacts.map((contact) => <ContactLink key={contact} contact={contact} />))}</Text>
          )}
          {signals.securityTxt.expiresAt && (
            <Text type="supporting" color="secondary">Expires <DateText value={signals.securityTxt.expiresAt} /></Text>
          )}
          {signals.securityTxt.problem && <Text type="supporting" color="secondary">{signals.securityTxt.problem}</Text>}
        </TightStack>
      ),
    },
  ];
  if (signals.website) {
    items.push({
      label: t("references"),
      value: signals.website.length ? (
        <TightStack>
          {signals.website.map((item) => <WebsiteSource key={item.kind} item={item} />)}
        </TightStack>
      ) : <Text color="secondary">{t("none")}</Text>,
    });
  }
  return <Facts placement="stack" items={items} />;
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
