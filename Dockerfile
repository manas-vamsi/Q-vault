# Q-Vault in one image: the qvault program plus Python with pyHanko for the
# PDF signature checks. Runs as a non-root user; mount your folder at /work.
#   docker run --rm -v "$PWD:/work" ghcr.io/<owner>/qvault seal -tsa URL documents

FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/qvault ./cmd/qvault

FROM python:3.12-slim-bookworm
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/pyhanko \
 && /opt/pyhanko/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && useradd --system --uid 10001 --no-create-home qvault
ENV QVAULT_PYTHON=/opt/pyhanko/bin/python
COPY --from=build /out/qvault /usr/local/bin/qvault
USER 10001
WORKDIR /work
ENTRYPOINT ["qvault"]
CMD ["version"]
