# The release image. GoReleaser builds the binaries and puts them in the
# build context, so this can't be built with a plain `docker build`.
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/writgate /usr/local/bin/writgate
ENTRYPOINT ["writgate"]
