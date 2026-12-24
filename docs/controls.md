# Scope and controls

## Define the boundary

In **Settings → Program scope**, list the systems, environments and organizational entities involved. For a production service, distinguish the live environment from staging. Map the repository that deploys the service to the corresponding system when you [connect GitHub](first-connector.md).

## Record a commitment

Use **Controls** → **New control** for a team-specific commitment, or [add starter controls](first-framework.md#give-a-control-an-owner) for an active framework. Name the action, who performs it and when. “A second maintainer approves the final commit before merge” gives a reviewer a concrete question to check.

## Review changes

External duties that are not framework requirements, such as a clause in a customer contract, go in **Program → Governance** under **Obligations**, each with its source, owner and linked controls. The **AI systems** tab there lists the AI systems you build or use.

Open the control and compare its current revision, owner, scope and requirement mappings with the process in use. When the process changes, record a revision. For historical reviews, compare the evidence with the commitment in effect at the time.

A document or check linked by mistake can be taken off the control with **Unlink document** or **Unlink check** in the menu of its row. It stops counting from then on, and **Activity** keeps who linked it, who unlinked it and when. An audit that already includes it keeps its copy. The document or check itself is not deleted.
