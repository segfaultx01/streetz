# syntax=docker/dockerfile:1
ARG NODE_IMAGE=node:22.23.5-bookworm-slim
FROM ${NODE_IMAGE} AS node-runtime

FROM python:3.12-slim-bookworm

ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip tzdata libstdc++6 \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version

ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
RUN npm install -g --no-audit --no-fund \
      @playwright/mcp@${PLAYWRIGHT_MCP_VERSION} \
      @playwright/cli@${PLAYWRIGHT_CLI_VERSION} \
    && playwright-mcp install-browser --with-deps chromium \
    && playwright-cli install-browser chromium \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

COPY docker/lab-tools.sh docker/xsstrike-requirements.txt /tmp/lab-tools/
RUN /tmp/lab-tools/lab-tools.sh "${TARGETARCH}" /tmp/lab-tools/xsstrike-requirements.txt \
    && rm -rf /tmp/lab-tools
COPY docker/wordlists.sh /tmp/wordlists.sh
RUN sh /tmp/wordlists.sh && rm -f /tmp/wordlists.sh
COPY docker/streetz-tools.py /usr/local/bin/streetz-tools
RUN chmod 0755 /usr/local/bin/streetz-tools

WORKDIR /app
ENV TZ=UTC

COPY dist/${TARGETARCH}/streetz /app/streetz
COPY start.sh /app/start.sh
RUN chmod +x /app/streetz /app/start.sh
COPY skills/ /app/skills/

VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
