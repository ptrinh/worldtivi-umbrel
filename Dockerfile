# World Tivi for a home server (Umbrel): the web app (web/, prebuilt) and its stream proxy (server/), one small image.
# Build from this folder: docker build -t worldtivi-umbrel .
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY server/ .
# The tests run on the build machine; the binary is cross-compiled, so no emulation is needed for arm64.
RUN go vet ./... && go test ./...
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/worldtivi-server . \
 && mkdir /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/worldtivi-server /worldtivi-server
COPY --from=build --chown=1000:1000 /out/data /data
COPY web/ /web/
USER 1000:1000
ENV LISTEN=:8080 SHARE_LISTEN=:8788 DATA_DIR=/data WEB_DIR=/web
EXPOSE 8080 8788
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/worldtivi-server", "health"]
ENTRYPOINT ["/worldtivi-server"]
