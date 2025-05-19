FROM golang:1.23 AS builder
WORKDIR /app
COPY . .
COPY docs/ ./docs/
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux go build -o auth-service ./

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/auth-service .
COPY .env .
COPY migrations/ ./migrations/
COPY docs/ ./docs/
EXPOSE 8080
CMD ["./auth-service"]