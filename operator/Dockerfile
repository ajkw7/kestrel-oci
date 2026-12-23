# Build from the repository root: docker build -t kestrel-operator:0.1.0 operator
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY cmd ./cmd
COPY pkg ./pkg
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/kestrel-operator ./cmd/kestrel-operator

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=builder /out/kestrel-operator /usr/local/bin/kestrel-operator
ENTRYPOINT ["/usr/local/bin/kestrel-operator"]
CMD ["run"]
