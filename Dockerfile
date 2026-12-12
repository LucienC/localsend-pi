# syntax=docker/dockerfile:1
# Cross-compiles on the build machine's own architecture, so building the
# ARM64 image in CI needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/localsend-pi .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/localsend-pi /localsend-pi
ENTRYPOINT ["/localsend-pi"]
CMD ["receiver"]
