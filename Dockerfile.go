FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go/go.mod ./
COPY go/*.go ./
RUN go mod tidy
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /loghall .

FROM scratch
COPY --from=build /loghall /loghall
EXPOSE 5514/udp 5514/tcp 8080
ENTRYPOINT ["/loghall"]
