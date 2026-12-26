# syntax=docker/dockerfile:1
# Cross-compiles on the build machine's own architecture, so building the
# ARM64 image in CI needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/localsend-pi .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/localsend-pi /localsend-pi
# Licence texts that have to accompany the binary.
COPY LICENSE /licenses/localsend-pi/LICENSE
COPY --from=build /usr/local/go/LICENSE /licenses/go/LICENSE
COPY --from=build /src/vendor/golang.org/x/crypto/LICENSE /src/vendor/golang.org/x/crypto/PATENTS /licenses/golang.org/x/crypto/
ENTRYPOINT ["/localsend-pi"]
CMD ["receiver"]
