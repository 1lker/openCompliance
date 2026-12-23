# The build context contains only the rendered pack. The application is the released image, named
# by its digest: RELEASE_DIGEST is the hex after "sha256:", so a tag cannot stand in for the image.
ARG RELEASE_IMAGE
ARG RELEASE_DIGEST
FROM ${RELEASE_IMAGE}@sha256:${RELEASE_DIGEST}
COPY demo-pack/ /opt/open-compliance-demo-pack/
ENV OPEN_COMPLIANCE_DEMO_PACK_DIRECTORY=/opt/open-compliance-demo-pack
# The release image already runs as this user. Named here too, so the demo image does not depend on its base for it.
USER 10001:10001
