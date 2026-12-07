FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN go test ./... && CGO_ENABLED=0 go build -o /out/blindspot-engine .
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/blindspot-engine /blindspot-engine
ENV ENGINE_ADDR=0.0.0.0:8088
EXPOSE 8088
USER 65532
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD ["/blindspot-engine", "-healthcheck"]
ENTRYPOINT ["/blindspot-engine"]
