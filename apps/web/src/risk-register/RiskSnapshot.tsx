import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { personInSentence, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { scopeKinds } from "../program-scope/transport";
import { riskLevels, treatmentStrategies, type Risk } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

export default function RiskSnapshot({ risk }: { risk: Risk }) {
  return (
    <VStack gap={2}>
      <Text as="p" style={plainText}>{risk.riskStatement}</Text>
      <HStack gap={3} wrap="wrap">
        <Text type="supporting">Owner <bdi>{personInSentence(risk.owner ?? risk.ownerMemberId)}</bdi> · {risk.ownerActive ? "Active operator" : "Inactive operator"}</Text>
        <ScopeRecordTime member={risk.createdBy ?? risk.createdByMemberId} timestamp={risk.createdAt} label="Recorded by" />
        {risk.revision > 1 && <ScopeRecordTime member={risk.revisedBy ?? risk.revisedByMemberId} timestamp={risk.revisedAt} label="Reassessed by" />}
      </HStack>
      {risk.scopeEntries.length > 0 && (
        <VStack gap={1}>
          <Text weight="semibold">Scope entries</Text>
          {risk.scopeEntries.map((entry) => (
            <Text key={entry.id} type="supporting">{entry.name} · {scopeKinds[entry.kind]} · <Code>{entry.id}</Code></Text>
          ))}
        </VStack>
      )}
      {(risk.likelihood || risk.impact) && (
        <HStack gap={3} wrap="wrap">
          {risk.likelihood && <Text type="supporting">Likelihood {riskLevels[risk.likelihood]}</Text>}
          {risk.impact && <Text type="supporting">Impact {riskLevels[risk.impact]}</Text>}
        </HStack>
      )}
      {risk.treatment && (
        <VStack gap={1}>
          <Text weight="semibold">Treatment plan · {treatmentStrategies[risk.treatment.strategy]}</Text>
          <Text as="p" style={plainText}>{risk.treatment.rationale}</Text>
        </VStack>
      )}
    </VStack>
  );
}
