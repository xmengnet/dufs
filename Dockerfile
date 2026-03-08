FROM golang:1.21-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o dufs .

FROM scratch
COPY --from=builder /app/dufs /bin/dufs

ENTRYPOINT ["/bin/dufs"]
