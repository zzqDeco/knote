# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
    -o /out/knote ./cmd/knote

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/knote /knote
COPY --from=builder /src/internal/authz/model/authorization.fga /etc/knote/authorization.fga

EXPOSE 8090

ENTRYPOINT ["/knote"]
CMD ["serve", "--data-dir", "/data", "--listen", "0.0.0.0:8090"]
