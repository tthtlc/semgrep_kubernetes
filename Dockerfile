# ---------- Stage 1: build the Go pipeline ----------
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /scanner .

# ---------- Stage 2: runtime with semgrep ----------
FROM python:3.12-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pin a semgrep release for reproducibility. setuptools is held below 81
# because semgrep 1.90's OpenTelemetry dependency imports pkg_resources,
# which setuptools >= 81 no longer ships.
RUN pip install --no-cache-dir 'setuptools<81' semgrep==1.90.0

COPY --from=build /scanner /usr/local/bin/scanner
COPY vuln_pattern.md /work/vuln_pattern.md
COPY patterns_100.md /work/patterns_100.md

WORKDIR /work
VOLUME ["/src", "/out"]

ENTRYPOINT ["/usr/local/bin/scanner"]
CMD ["--patterns", "/work/vuln_pattern.md", \
     "--patterns", "/work/patterns_100.md", \
     "--dir", "/src", \
     "--out", "/out/semgrep_report.json"]
