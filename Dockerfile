FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/tickwise ./cmd/tickwise

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tickwise /usr/local/bin/tickwise
USER nonroot:nonroot
EXPOSE 8764
ENTRYPOINT ["/usr/local/bin/tickwise"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8764", "-listen-any"]
