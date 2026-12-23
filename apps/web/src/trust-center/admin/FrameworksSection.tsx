import { useListSearch } from "../../routes/useListSearch";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { formatDate } from "../../ui/format";
import { DividerRows, EmptyState as SearchEmpty, FilterBar, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Mark } from "../../ui/marks/Mark";
import { Region } from "../../ui/Region";
import { StatusMark } from "../../ui/status/StatusMark";
import { FrameworkStatusText } from "../TrustStatus";
import { groupTrustFrameworks } from "./frameworkGroups";
import type { TrustCenterDocument, TrustCenterFramework } from "../types";

/**
 * DESIGN.md pattern 18 (Region toggle): the active frameworks the public page can list, each with
 * the status the organisation states and the published document that proves it.
 */
export default function FrameworksSection({
  enabled,
  frameworks,
  documents,
  busy,
  onEdit,
}: {
  enabled: boolean;
  frameworks: readonly TrustCenterFramework[];
  documents: readonly TrustCenterDocument[];
  busy: boolean;
  onEdit: () => void;
}) {
  const { t } = useTranslation("trust-center");
  const proofOf = (id: string | null) => documents.find((doc) => doc.id === id && doc.status === "published");
  const titleOf = (id: string | null) => proofOf(id)?.publicTitle;
  const search = useListSearch(t("searchFrameworks"));
  const visible = groupTrustFrameworks(frameworks).filter((group) =>
    search.matches(group.name, ...group.parts, titleOf(group.certificateId)));
  return (
    <Region
      title={t("framework.title")}
      actions={enabled && frameworks.length > 0 ? (
        <Button label={t("framework.change")} variant="secondary" isDisabled={busy} onClick={onEdit} />
      ) : undefined}
    >
      <FilterBar committedSearch={search.q}>{search.input}</FilterBar>
      {frameworks.length && !visible.length ? (
        <SearchEmpty variant="no-results" />
      ) : frameworks.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("framework.empty")}
          description={t("framework.activate")}
        />
      ) : (
        <DividerRows as="ul" aria-label={t("framework.active")}>
          {visible.map((framework) => {
            // One ended proof takes "Compliant" from the whole framework, also when another part's proof still holds.
            const ended = frameworks
              .filter((part) => framework.packIds.includes(part.packId) && part.status === "compliant")
              .map((part) => proofOf(part.certificateId))
              .find((part) => part?.expired);
            const proof = ended ?? proofOf(framework.certificateId);
            const certificate = proof?.publicTitle;
            const parts = framework.parts.length > 0 ? framework.parts.join(", ") : undefined;
            return (
              <Mark key={framework.key} kind="framework" id={framework.mark} size="lg">
                <ItemLines
                  lead={<Text><bdi>{framework.name}</bdi></Text>}
                  supporting={framework.status || certificate || parts ? (
                    <InlineFacts>
                      {parts && <InlineFact>{parts}</InlineFact>}
                      {framework.status && <InlineFact><FrameworkStatusText state={framework.status} /></InlineFact>}
                      {certificate && <InlineFact><bdi>{certificate}</bdi></InlineFact>}
                      {framework.status === "compliant" && ended?.validUntil && (
                        <InlineFact>
                          <StatusMark form="attention" label={t("framework.proofExpired", { date: formatDate(ended.validUntil) })} />
                        </InlineFact>
                      )}
                      {framework.status === "compliant" && !certificate && (
                        <InlineFact><StatusMark form="attention" label={t("framework.noProof")} /></InlineFact>
                      )}
                    </InlineFacts>
                  ) : undefined}
                />
              </Mark>
            );
          })}
        </DividerRows>
      )}
    </Region>
  );
}
