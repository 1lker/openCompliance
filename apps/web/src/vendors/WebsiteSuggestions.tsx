import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ItemLines, PageFailure, Rows, RowWithAction } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { StatusMark } from "../ui/status/StatusMark";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  addVendorSignalDomain, MAX_SIGNAL_DOMAINS, vendorPublicSignalsQuery, websiteDomain, type WebsiteFinding,
} from "./publicSignals";
import { NONE_OPTION, type QuestionnaireAnswers, type QuestionnaireAnswerValue } from "./questionnaireRules";
import type { ReviewQuestion, Vendor } from "./transport";

const targets: Record<WebsiteFinding["kind"], { id: string; option?: string }> = {
  security: { id: "VRQ-GOV-03" },
  subprocessors: { id: "VRQ-SUB-02" },
  dpa: { id: "VRQ-PRI-02" },
  iso27001: { id: "VRQ-GOV-02", option: "iso_27001" },
  iso27701: { id: "VRQ-GOV-02", option: "iso_27701" },
  iso42001: { id: "VRQ-GOV-02", option: "iso_42001" },
  soc2_type1: { id: "VRQ-GOV-02", option: "soc2_type1" },
  soc2_type2: { id: "VRQ-GOV-02", option: "soc2_type2" },
  pci_dss: { id: "VRQ-GOV-02", option: "pci_dss" },
};

export function WebsiteSource({ item }: { item: WebsiteFinding }) {
  const { t } = useTranslation("vendor-vetting");
  const source = new URL(item.sourceUrl);
  const path = source.pathname;
  const label = path.length > 1 && path.length <= 24 ? source.hostname + path : source.hostname;
  return (
    <ItemLines
      lead={<TextLink href={item.url} isExternalLink>{t(`kinds.${item.kind}`)}</TextLink>}
      supporting={(
        <Text type="supporting" color="secondary">
          {t("source")} <TextLink href={item.sourceUrl} isExternalLink>{label}</TextLink>
        </Text>
      )}
    />
  );
}

// Only offer answers to questions present in this tier and conditional branch.
// A mention never replaces a negative selection or a manually entered document.
function suggestion(item: WebsiteFinding, questions: ReviewQuestion[], answers: QuestionnaireAnswers) {
  const { id, option } = targets[item.kind];
  const question = questions.find((q) => q.id === id);
  const current = answers[id];
  if (option) {
    if (question?.answerType !== "multi_choice" || !question.options?.some((o) => o.id === option)) return;
    const selected = Array.isArray(current) ? current : [];
    return { id, used: selected.includes(option), blocked: selected.includes(NONE_OPTION), value: [...selected, option] };
  }
  if (question?.answerType !== "document_or_url") return;
  return { id, used: current === item.url, blocked: Boolean(current), value: item.url };
}

export function WebsiteSuggestions({ access, vendor, questions, answers, onConfirm, disabled, onAccessChange }: {
  access: WorkspaceAccess;
  vendor: Vendor;
  questions: ReviewQuestion[];
  answers: QuestionnaireAnswers;
  onConfirm: (id: string, value: QuestionnaireAnswerValue) => void;
  disabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendor-vetting");
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const website = websiteDomain(vendor);
  const query = vendorPublicSignalsQuery(access, vendor.id);
  const signals = useQuery({ ...query, enabled: Boolean(website) });
  // The server lists a website without its www, where a company keeps its email records: both names are the website's.
  const listed = [website, website.replace(/^www\./, "")]
    .flatMap((name) => signals.data?.domains.find((item) => item.domain === name) ?? []).at(0);
  const domain = listed?.domain ?? website;
  const check = useMutation({
    mutationFn: () => addVendorSignalDomain(access, vendor.id, domain),
    onSuccess: (data) => {
      client.setQueryData(query.queryKey, data);
      void client.invalidateQueries({ queryKey: ["vendors"], predicate: (q) => q.queryKey.includes("list") });
    },
    onError: (error) => {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
    },
  });
  if (!website) return null;
  if (signals.isPending) return <RegionSkeleton label={t("title")} rows={1} />;
  if (signals.isError) {
    return <PageFailure kind="load" headingLevel={2} title={t("load")} onRetry={() => void signals.refetch()} />;
  }
  const full = !listed && signals.data.domains.length >= MAX_SIGNAL_DOMAINS;
  const read = listed?.signals;
  const items = (read?.website ?? []).flatMap((item) => {
    const answer = suggestion(item, questions, answers);
    return answer ? [{ item, ...answer }] : [];
  });
  const unavailable = check.isError || (check.isSuccess && !read?.website);
  const description = full ? t("limit", { domain })
    : items.length ? t("review")
    : read?.website ? t("none")
    : unavailable ? undefined
    : t(listed ? "start" : "list", { domain });
  return (
    <Region title={t("title")}>
      {read?.website && <DateText value={read.readAt} withTime />}
      <RowWithAction
        summary={description && <Text type="supporting" color="secondary">{description}</Text>}
        action={!full && (
          <Button
            label={t(read?.website ? "refresh" : "check")}
            variant="secondary"
            isLoading={check.isPending}
            isDisabled={disabled || signals.isFetching}
            onClick={() => check.mutate()}
          />
        )}
      />
      {unavailable && <PageFailure kind="refresh" title={apiErrorCode(check.error) === "collection_paused" ? tVendor("collectionPaused") : t("failed")} onRetry={() => check.mutate()} />}
      {items.length > 0 && (
        <Rows aria-label={t("title")}>
          {items.map(({ item, id, used, blocked, value }) => (
            <ListItem
              key={item.kind}
              label={<WebsiteSource item={item} />}
              endContent={used || blocked
                ? <StatusMark form="done" label={t(used ? "used" : "answered")} />
                : (
                  <Button
                    variant="ghost"
                    label={t("confirm")}
                    aria-label={t("confirmAnswer", { answer: t(`kinds.${item.kind}`) })}
                    isDisabled={disabled || check.isPending}
                    onClick={() => onConfirm(id, value)}
                  />
                )}
            />
          ))}
        </Rows>
      )}
    </Region>
  );
}
