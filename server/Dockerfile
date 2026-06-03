FROM golang:1.22-alpine AS build

WORKDIR /app
ENV GOPROXY=https://proxy.golang.org,direct
ENV GOSUMDB=sum.golang.org
COPY go.mod go.sum ./
RUN set -eux; \
    for i in 1 2 3 4 5; do \
      go mod download && break; \
      echo "go mod download failed, retry $i" >&2; \
      sleep 2; \
    done

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=build /out/server /server
EXPOSE 9000
USER nonroot:nonroot
ENTRYPOINT ["/server"]

