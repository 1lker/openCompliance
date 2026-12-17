# The build context contains only the rendered pack. The application is the released image.
ARG RELEASE_IMAGE
FROM ${RELEASE_IMAGE}
COPY demo-pack/ /opt/open-compliance-demo-pack/
ENV OPEN_COMPLIANCE_DEMO_PACK_DIRECTORY=/opt/open-compliance-demo-pack
