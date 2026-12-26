import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { formatCount, formatPercent } from "../ui/format";
import { InlineFacts, TightStack } from "../ui/layout";
import type { LikelihoodList, Vulnerability } from "./types";

/** What the scores are and who publishes them. */
const EPSS_HREF = "https://www.first.org/epss/";

/** The smallest and the largest share shown as they are. Beyond them one decimal would read 0% or 100%. */
const SMALLEST_SHOWN = 0.001;
const LARGEST_SHOWN = 0.999;

/** One decimal, and never "0%" or "100%": the score is an estimate, not a certainty. */
function likelihoodPercent(probability: number): string {
  if (probability < SMALLEST_SHOWN) return `<${formatPercent(SMALLEST_SHOWN)}`;
  if (probability > LARGEST_SHOWN) return `>${formatPercent(LARGEST_SHOWN)}`;
  return formatPercent(probability);
}

/** The day of the EPSS scores the register is compared with, and that they may have changed when they are old. */
export function LikelihoodListText({ list }: { list: LikelihoodList }) {
  const { t } = useTranslation("security-operations");
  if (!list.scoredAt) return t("vulnerabilities.exploited.notCompared");
  return (
    <Trans ns="security-operations"
      i18nKey={list.isOld ? "vulnerabilities.likelihood.oldList" : "vulnerabilities.likelihood.list"}
      components={{ date: <DateText value={list.scoredAt} /> }}
    />
  );
}

/** On a register row of a vulnerability that names a CVE, while the register is ordered by scores the server has. */
export function LikelihoodRowFact({ vulnerability }: { vulnerability: Vulnerability }) {
  const { t } = useTranslation("security-operations");
  const scored = vulnerability.exploitLikelihood;
  return (
    <Text type="supporting" color={scored ? "primary" : "secondary"}>
      {scored
        ? t("vulnerabilities.likelihood.row", { percent: likelihoodPercent(scored.probability) })
        : t("vulnerabilities.likelihood.rowNoScore")}
    </Text>
  );
}

/**
 * On the record and its side panel, for a vulnerability that names a CVE: the highest score of its CVEs, whose it is
 * and of which day. Without a score it says so, which is not a score of zero.
 */
export function LikelihoodFact({ vulnerability, list }: { vulnerability: Vulnerability; list: LikelihoodList }) {
  const { t } = useTranslation("security-operations");
  const scored = vulnerability.exploitLikelihood;
  if (!scored && !list.scoredAt) return <Text color="secondary">{t("vulnerabilities.exploited.notCompared")}</Text>;
  return (
    <TightStack>
      {scored
        ? <Text>{t("vulnerabilities.likelihood.value", { percent: likelihoodPercent(scored.probability) })}</Text>
        : <Text>{t("vulnerabilities.likelihood.noScore")}</Text>}
      <Text type="supporting" color="secondary">
        <InlineFacts
          items={[
            // Which CVE the score belongs to is only a question when the vulnerability names several.
            scored && vulnerability.cveIds.length > 1 && scored.cveId,
            scored && scored.scoredCves < vulnerability.cveIds.length && t("vulnerabilities.likelihood.partlyScored", {
              count: scored.scoredCves,
              value: formatCount(scored.scoredCves),
              total: formatCount(vulnerability.cveIds.length),
            }),
            <Link key="source" href={EPSS_HREF} isExternalLink type="supporting" color="inherit">
              <LikelihoodListText list={list} />
            </Link>,
          ]}
        />
      </Text>
    </TightStack>
  );
}
