import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useIsFetching, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { assessmentKeys } from "../assessments/keys";
import { apiErrorCode } from "../shared/apiError";
import { canUploadDocuments } from "../controls/DocumentVersionPicker";
import { downloadHref } from "../evidence-documents/transport";
import { myWorkQueuesListing } from "../my-work/queries";
import { createRequestId } from "../shared/requestId";
import { RecordChangedError, saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { WrittenText } from "../ui/WrittenText";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, ListRow, PageFailure, Region, Rows, SettingRow, TextLink, TightStack } from "../ui/layout";
import { goToSection } from "../ui/layout/OutcomePanel";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { EmptyState } from "../ui/states/EmptyState";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { SectionDrawer, Stakeholder } from "./SectionDrawer";
import { formatInlineCount } from "./labels";
import { vendorKeys, vendorSectionQuery } from "./queries";
import { IctDrawer } from "./dora/IctDrawer";
import { withRecipientRenamed } from "./dora/facts";
import { IctContractFacts, IctMissing, IctProviderFacts, IctSubcontractorFacts } from "./dora/IctFacts";
import { doraRegisterKey } from "./dora/queries";
import type { IctSubcontractor } from "./dora/transport";
import { findSavedItem, isIctSection, itemKey, stakeholderRoles, vendorSection, type Agreement, type Item, type Section, type SectionName } from "./sections";
import { dataSharedLabels, reasonMessages, type Vendor } from "./transport";

function rowFacts(row: Item, access: WorkspaceAccess, vendor: Vendor) {
  if ("description" in row) return {
    meta: dataSharedLabels[row.dataShared], body: <WrittenText>{row.description}</WrittenText>,
  };
  if ("purpose" in row) return { meta: row.country, body: <WrittenText>{row.purpose}</WrittenText> };
  if ("reference" in row) return {
    status: <IctMissing reference={row.reference} access={access} vendorId={vendor.id} />,
    body: <IctContractFacts row={row} access={access} vendorId={vendor.id} />,
  };
  if ("provider" in row) return {
    status: <IctMissing subcontractor={row.name} access={access} vendorId={vendor.id} />,
    body: <IctSubcontractorFacts row={row} access={access} vendorId={vendor.id} vendorName={vendor.legalEntity ?? vendor.name} />,
  };
  if ("hasParent" in row || "person" in row) return {
    status: <IctMissing access={access} vendorId={vendor.id} />,
    body: <IctProviderFacts row={row} access={access} vendorId={vendor.id} />,
  };
  if ("memberId" in row) return { body: <Stakeholder vendor={vendor} access={access} id={row.memberId} /> };
  return { body: "kind" in row ? <AgreementFacts row={row} access={access} /> : undefined };
}

function AgreementFacts({ row, access }: { row: Agreement; access: WorkspaceAccess }) {
  const { t } = useTranslation("vendors");
  const file = row.file;
  const label = file && t("version", { title: t("records.file"), number: formatInlineCount(file.version) });
  return (
    <TightStack>
      <InlineFacts items={[
        t(`records.${row.kind}`),
        ...(row.signedOn ? [<>{t("records.signed")} <DateText value={row.signedOn} /></>] : []),
        ...(file ? [canUploadDocuments(access)
          ? <TextLink href={downloadHref(file.documentId, file.version)} download>{label}</TextLink> : label] : []),
      ]} />
      <DueText state="none" prefix={t("records.renewal")} date={row.renewalOn ?? null} noDateText={t("records.noRenewal")} />
    </TightStack>
  );
}

type Props = {
  /** Opens the vendor's own form, which holds its legal entity. */
  onEditVendor?: () => void;
  access: WorkspaceAccess;
  vendor: Vendor;
  section: SectionName;
  /** The page was opened at this section. */
  isLinked: boolean;
  /** The section holds nothing: one row of the list of what is not recorded yet, with its button, not a headed section. */
  isRow?: boolean;
  onAccessChange: (error?: ApiError) => void;
  /** Its form or its question opened or closed: the page leaves the section where it is while one is open. */
  onOpenChange: (isOpen: boolean) => void;
};

// Rows have no IDs. Keep their original positions and revision together across background reads.
type Action = {
  base: Section; index: number; remove?: string; requestId: string;
  /** Why the last save needs a new decision: the row is no longer in the section, or a colleague filled its role. */
  problem?: "gone" | "roleTaken";
};

const isAdded = ({ base, index }: Action) => index >= base.items.length;

/** Where the action's row stands in a newer section, and what keeps `item` from being saved there. */
function placeIn(action: Action, saved: Section, item?: Item) {
  const found = isAdded(action) ? undefined : findSavedItem(action.base, action.index, saved);
  const index = found && found.state !== "gone" ? found.index : saved.items.length;
  const isRoleTaken = !!item && "role" in item && saved.items.some((row, at) => at !== index && itemKey(row) === item.role);
  const problem: Action["problem"] = isRoleTaken ? "roleTaken" : found?.state === "gone" ? "gone" : undefined;
  return { found, index, problem };
}

/** How many rows a section takes: one person for each role, and one provider for each vendor. */
function maxRows(section: SectionName): number {
  if (section === "ictProvider") return 1;
  return section === "stakeholders" ? stakeholderRoles.length : 100;
}

/** What shows that the reader is already using the page, so a late arrival must not move it. */
const readerMoves = ["wheel", "touchmove", "pointerdown", "keydown"] as const;

/** The heading of a vendor's section, for the page to take the reader there. */
export const vendorSectionHeadingId = (vendorId: string, section: SectionName) => `vendor-${vendorId}-${section}`;

/** One kind of record on the vendor's details tab, with the button that adds to it. */
export function VendorSection({ access, vendor, section, isLinked, isRow, onEditVendor, onAccessChange, onOpenChange }: Props) {
  const { t } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  const [action, setAction] = useState<Action>();
  const close = () => {
    setAction(undefined);
    onOpenChange(false);
  };
  const query = useQuery(vendorSectionQuery(access, vendor.id, section));
  const headingId = vendorSectionHeadingId(vendor.id, section);
  // The page goes there once, after the vendor's records and the assessments above the section have come, unless the
  // reader has started to move on their own.
  const vendorReads = useIsFetching({ queryKey: vendorKeys.all(access) });
  const assessmentReads = useIsFetching({ queryKey: assessmentKeys.pages(access, "transfer") });
  const isSettled = vendorReads === 0 && assessmentReads === 0 && !query.isPending;
  const hasArrived = useRef(false);
  useEffect(() => {
    if (!isLinked) return;
    const stay = () => { hasArrived.current = true; };
    for (const type of readerMoves) window.addEventListener(type, stay, { passive: true });
    return () => { for (const type of readerMoves) window.removeEventListener(type, stay); };
  }, [isLinked]);
  useEffect(() => {
    if (!isLinked || !isSettled) return;
    // A frame later, because the record gives its own title the focus when it opens.
    const frame = requestAnimationFrame(() => {
      if (hasArrived.current) return;
      hasArrived.current = true;
      goToSection(headingId, { isArrival: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [isLinked, isSettled, headingId]);
  const key = vendorKeys.section(access, vendor.id, section);
  const save = useMutation({
    mutationFn: ({ item, ...sent }: Action & { item?: Item }) => saveOverRead({
      opened: sent.base,
      save: (read) => {
        const index = read === sent.base ? sent.index : placeIn(sent, read).index;
        const before = read.items[index];
        const items: Item[] = item && "provider" in item && before && "provider" in before && before.name !== item.name
          ? withRecipientRenamed(read.items as IctSubcontractor[], before.name, item.name) : [...read.items];
        if (!item) items.splice(index, 1);
        // The vendor's subcontractors follow a contract's new reference.
        else if ("reference" in item && before && "reference" in before && before.reference !== item.reference) {
          items[index] = { ...item, renamedFrom: before.reference };
        } else items[index] = item;
        return vendorSection(access, vendor.id, section, new AbortController().signal, {
          expectedRevision: read.revision, requestId: sent.requestId, items,
        });
      },
      reload: () => vendorSection(access, vendor.id, section, withRequestTimeout()),
      changesForm: (saved) => {
        const { found, problem } = placeIn(sent, saved, item);
        return found?.state === "changed" || problem !== undefined;
      },
    }).catch((failure: unknown) => {
      if (!item && failure instanceof RecordChangedError) {
        const saved = failure.saved as Section;
        const { found } = placeIn(sent, saved);
        // A row that a colleague removed first is gone, as asked.
        if (found?.state === "gone" && found.isRemoved) return saved;
      }
      throw failure;
    }),
    onSuccess: async (updated, { base }) => {
      await client.cancelQueries({ queryKey: key, exact: true });
      client.setQueryData<Section>(key, current => current && current.revision > updated.revision ? current : updated);
      if (section === "agreements" && [...base.items, ...updated.items].some(row => "renewalOn" in row && row.renewalOn)) {
        void client.invalidateQueries(myWorkQueuesListing(access, ["vendor_agreement_renewal"]));
      }
      if (section === "ictContracts") {
        void client.invalidateQueries({ queryKey: vendorKeys.section(access, vendor.id, "ictSubcontractors"), exact: true });
      }
      if (isIctSection(section)) void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true });
      close();
      toast.done(t(`records.${section}.saved`));
    },
    onError: (error, { item, ...sent }) => {
      if (error instanceof RecordChangedError) {
        const saved = error.saved as Section;
        client.setQueryData<Section>(key, saved);
        // A removal stays on the row the person saw, so it cannot remove the newer one unread.
        if (!item) return;
        const { index, problem } = placeIn(sent, saved, item);
        setAction({ ...sent, base: saved, index, problem });
        return;
      }
      if (error instanceof ApiError && error.status === 409) void query.refetch();
    },
  });
  const title = t(`records.${section}.title`);
  const data = query.data;
  if (query.isPending) return <Region title={title}><RegionSkeleton label={title} rows={1} /></Region>;
  const failure = <PageFailure kind={data ? "refresh" : "load"} title={t("records.failed")}
    onRetry={query.refetch} isRetrying={query.isFetching} />;
  if (!data || (query.error instanceof ApiError && [401, 403, 404].includes(query.error.status))) {
    return <Region title={title} headingId={headingId} isFocusTarget>{failure}</Region>;
  }
  const editable = vendor.status !== "ended";
  const canAdd = editable && data.items.length < maxRows(section);
  function open(base: Section, index: number, remove?: string) {
    save.reset();
    setAction({ base, index, remove, requestId: createRequestId("vendor") });
    onOpenChange(true);
  }
  const send = (item: Item, requestId: string) => {
    if (!action) return;
    setAction({ ...action, problem: undefined });
    save.mutate({ ...action, problem: undefined, item, requestId });
  };
  const add = canAdd ? <Button variant="secondary" label={t(`records.${section}.add`)}
    onClick={() => open(data, data.items.length)} /> : undefined;
  const name = (row: Item) => "role" in row ? t(`records.${row.role}`)
    : section === "ictProvider" ? vendor.legalEntity ?? vendor.name : itemKey(row);
  // The names of the register's sections say what they hold, except whose subcontractors belong there.
  const hint = section === "ictContracts" || section === "ictProvider" ? undefined : t(`records.${section}.hint`);
  const rows = data.items.map((row, index) => ({ row, index }));
  if (section === "agreements") {
    const due = (row: Item) => "renewalOn" in row && row.renewalOn ? row.renewalOn : "z";
    rows.sort((a, b) => due(a.row).localeCompare(due(b.row)));
  }
  const code = apiErrorCode(save.error);
  const error = !save.isError ? undefined
    : action?.problem ? t(`records.${action.problem}`)
      : save.error instanceof RecordChangedError ? (action?.remove ? t("shell-home:savedChanges.decideAgain") : undefined)
        : code === "dora_subcontractor_in_use" ? t(action?.remove ? "dora-register:subcontractorInUse" : "dora-register:recipientGone")
          : code === "evidence_tombstoned" ? t("records.fileDeleted")
            : (code && reasonMessages[code]) || t("writeFailed");
  return (
    <>
      {isRow ? <SettingRow label={title} description={hint} value={add} /> : <Region title={title} headingId={headingId} isFocusTarget actions={add}>
        {query.isError && failure}
        {rows.length === 0 ? (
          <EmptyState variant="first-use" hint={hint}>
            {t(`records.${section}.empty`)}
          </EmptyState>
        ) : (
          <Rows aria-label={title}>
            {rows.map(({ row, index }) => (
              <ListRow key={index} title={name(row)} {...rowFacts(row, access, vendor)}
                menu={editable ? <MoreMenu label={t("moreActions", { name: name(row) })} alignment="end" items={[
                  { label: t(`records.${section}.edit`), onClick: () => open(data, index) },
                  ...(section === "ictProvider" && onEditVendor ? [{ label: t("editVendor"), onClick: onEditVendor }] : []),
                  { label: t("remove"), variant: "destructive", onClick: () => open(data, index, name(row)) },
                ]} /> : undefined} />
            ))}
          </Rows>
        )}
      </Region>}
      {editable && action && (action.remove ? (
        <ConfirmDialog title={t("records.confirm", { name: action.remove })}
          description={t(section === "agreements" ? "records.removeAgreement" : "records.removeRow", { name: vendor.name })}
          actionLabel={t("remove")} actionVariant="destructive" cancelLabel={t("cancel")}
          isBusy={save.isPending} error={error} onClose={close} onConfirm={() => save.mutate(action)} />
      ) : isIctSection(section) ? (
        <IctDrawer section={section} access={access} vendor={vendor} base={action.base} index={action.index}
          onClose={close} busy={save.isPending} error={error} onSave={send} />
      ) : (
        <SectionDrawer section={section} access={access} vendor={vendor} base={action.base} index={action.index}
          onAccessChange={onAccessChange} onClose={close} busy={save.isPending} error={error}
          onSave={send} />
      ))}
    </>
  );
}
