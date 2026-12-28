# Gives an image that main already published the name of a release. Nothing is compiled: the files are
# those of the main image, named by its digest. Only the release name, the labels and the changelog
# change, since a release names its notes after that image was built. The build context holds only the
# changelog.
ARG MAIN_IMAGE
ARG MAIN_DIGEST
FROM ${MAIN_IMAGE}@${MAIN_DIGEST}
ARG OPEN_COMPLIANCE_RELEASE
ENV OPEN_COMPLIANCE_RELEASE=$OPEN_COMPLIANCE_RELEASE
COPY CHANGELOG.md /opt/open-compliance/web/changelog.md
# The main image already runs as this user. Named here too, so the release does not depend on its base for it.
USER 10001:10001
