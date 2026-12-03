import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import "./identifiers.css";

export function InactiveMarker() {
  return (
    <Text as="span" type="supporting" color="secondary" className="member-inactive">
      <Icon icon="eyeSlash" size="xsm" /> Inactive
    </Text>
  );
}

/** A person as plain text, followed by an inactive marker when they no longer hold the role. */
export default function MemberName({ memberId, active = true }: { memberId: string; active?: boolean }) {
  return (
    <span>
      <bdi>{memberId}</bdi>
      {!active && <> · <InactiveMarker /></>}
    </span>
  );
}
