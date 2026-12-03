import { Text } from "@astryxdesign/core/Text";

export default function PolicyPerson({ memberId }: { memberId: string }) {
  return <Text as="span" dir="auto"><bdi>{memberId}</bdi></Text>;
}
