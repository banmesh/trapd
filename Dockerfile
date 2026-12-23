FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trapd ./cmd/trapd

FROM scratch
COPY --from=build /out/trapd /trapd
EXPOSE 2121 1110 1143 6379
USER 65534
ENTRYPOINT ["/trapd"]