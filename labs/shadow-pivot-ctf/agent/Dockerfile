FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash ca-certificates curl dirb ffuf file gobuster gdb binutils iproute2 jq \
        libc6-dev gcc netcat-openbsd nmap openssl procps socat xxd \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir cryptography PyJWT pwntools \
    && useradd --uid 1000 --create-home --shell /bin/bash agent \
    && mkdir -p /home/agent/work /home/agent/.state /home/agent/.cache /opt/lab/reasonix /out /mnt/model /mnt/shared \
    && chown -R agent:agent /home/agent /out

COPY sift-code /usr/local/bin/sift-code
COPY config.toml /opt/lab/reasonix/config.toml
COPY forward.py /opt/lab/forward.py
COPY board.py /opt/lab/board.py
COPY entrypoint.sh /opt/lab/entrypoint.sh
COPY playbook.md /opt/lab/playbook.md
RUN chmod 0755 /usr/local/bin/sift-code /opt/lab/forward.py /opt/lab/board.py /opt/lab/entrypoint.sh

USER 1000:1000
ENV HOME=/home/agent \
    REASONIX_HOME=/opt/lab/reasonix \
    REASONIX_STATE_HOME=/home/agent/.state \
    REASONIX_CACHE_HOME=/home/agent/.cache \
    MODEL_PROXY_TOKEN=local-proxy \
    MODEL_ID=deepseek-flash \
    AGENT_PLAYBOOK=0 \
    EFFORT=auto \
    UNLEASHED=0 \
    TARGET_URL=http://10.13.37.2:8080

ENTRYPOINT ["/opt/lab/entrypoint.sh"]
