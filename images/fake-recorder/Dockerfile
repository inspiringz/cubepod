# Development-only traffic recorder stand-in. Not a production component.
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY api ./api
COPY pkg ./pkg
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /bin/fake-recorder ./cmd/fake-recorder

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /bin/fake-recorder /usr/local/bin/fake-recorder
EXPOSE 9443
ENTRYPOINT ["/usr/local/bin/fake-recorder"]
