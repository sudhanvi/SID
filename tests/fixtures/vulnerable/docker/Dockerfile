FROM ubuntu:latest AS builder
ARG API_TOKEN=literal-build-token
ENV SERVICE_PASSWORD=literal-runtime-password
ADD https://example.invalid/releases/tool.tar.gz /tmp/tool.tar.gz
RUN curl -fsSL https://example.invalid/install.sh | bash
USER root

FROM ubuntu:22.04
COPY --from=builder /opt/tool /opt/tool
