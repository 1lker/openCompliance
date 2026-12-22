import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { TightStack } from "../ui/layout";
import { LevelMark } from "../ui/status/LevelMark";
import { cellLevel } from "./RiskMatrix";
import { formatRatingPair } from "./riskStatus";
import { riskLevels, riskScoresOf, type Risk } from "./transport";

/** One of a risk's two ratings on its record and side panel: the level first, then the likelihood and impact behind it. */
export function RiskRatingFact({ risk, assessment }: { risk: Risk; assessment: "inherent" | "residual" }) {
  const { t } = useTranslation("policies-risks-checks");
  const scores = riskScoresOf(risk);
  const likelihood = assessment === "inherent" ? scores.likelihood : scores.residualLikelihood;
  const impact = assessment === "inherent" ? scores.impact : scores.residualImpact;
  const pair = formatRatingPair(risk, assessment);
  if (!pair) return <Text color="secondary">{t("risks.notAssessed")}</Text>;
  // Half an assessment has no level yet, so only its words show.
  if (!likelihood || !impact) return <Text>{pair}</Text>;
  const level = cellLevel(likelihood, impact);
  return (
    <TightStack>
      <LevelMark level={level} label={riskLevels[level]} />
      <Text type="supporting" color="secondary">{pair}</Text>
    </TightStack>
  );
}
