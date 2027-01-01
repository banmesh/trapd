FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trapd ./cmd/trapd

FROM scratch

ARG BUILD_DATE
ARG VCS_REF
ARG VERSION

LABEL org.opencontainers.image.title="BanMesh trapd" \
      org.opencontainers.image.description="A tiny multi-protocol credential trap" \
      org.opencontainers.image.vendor="itxworks | banmesh" \
      org.opencontainers.image.authors="Michael Pap" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=build /out/trapd /trapd
EXPOSE 2121 1110 1143 6379
USER 65534
ENTRYPOINT ["/trapd"]