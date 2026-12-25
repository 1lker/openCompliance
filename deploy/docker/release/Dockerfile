# Gives an image that main already published the name of a release. Nothing is compiled or added: the
# files are those of the main image, named by its digest, and only the release name and the labels
# change. The build context is empty.
ARG MAIN_IMAGE
ARG MAIN_DIGEST
FROM ${MAIN_IMAGE}@${MAIN_DIGEST}
ARG OPEN_COMPLIANCE_RELEASE
ENV OPEN_COMPLIANCE_RELEASE=$OPEN_COMPLIANCE_RELEASE
# The main image already runs as this user. Named here too, so the release does not depend on its base for it.
USER 10001:10001
