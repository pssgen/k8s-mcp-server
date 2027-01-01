FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY internal ./internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /k8s-mcp-server .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /k8s-mcp-server /k8s-mcp-server
ENTRYPOINT ["/k8s-mcp-server"]
