FROM golang:alpine AS builder

WORKDIR /app
COPY main.go .

# 모듈 초기화 및 정적 빌드 수행
RUN go mod init tls-proxy || true
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -tags netgo -o tls-proxy main.go

FROM alpine:3.19
RUN apk add --no-cache ca-certificates
COPY --from=builder /app/tls-proxy /usr/local/bin/tls-proxy

EXPOSE 10000
ENTRYPOINT ["tls-proxy"]