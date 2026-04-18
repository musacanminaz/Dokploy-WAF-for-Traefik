# syntax=docker/dockerfile:1.7
FROM golang:1.22-alpine AS build
WORKDIR /src

RUN apk add --no-cache git

COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .
RUN go mod tidy
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/edge ./cmd/edge \
 && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/api  ./cmd/api

FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=build /out/edge /usr/local/bin/waf-edge
COPY --from=build /out/api  /usr/local/bin/waf-api
COPY configs/config.yaml /etc/waf/config.yaml

EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/waf-edge"]
CMD ["--config", "/etc/waf/config.yaml"]
