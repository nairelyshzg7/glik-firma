# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/firma-qa .

FROM alpine:3.21
# tzdata: el servicio interpreta fechas sin zona en America/Caracas.
RUN apk add --no-cache tzdata ca-certificates \
 && adduser -D -u 10001 firma \
 && mkdir /data && chown firma /data && chmod 700 /data
COPY --from=build /out/firma-qa /usr/local/bin/firma-qa
USER firma
ENV FIRMA_LISTEN_ADDR=0.0.0.0:8093 FIRMA_DATA_DIR=/data
EXPOSE 8093
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD wget -qO- http://127.0.0.1:8093/health || exit 1
ENTRYPOINT ["firma-qa"]
