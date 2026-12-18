FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/model \
    && chmod 0777 /run/model

COPY relay.py /opt/lab/relay.py
RUN chmod 0755 /opt/lab/relay.py

ENV DEEPSEEK_API_KEY=""
USER 0:0
ENTRYPOINT ["python3", "/opt/lab/relay.py", "--unix", "/run/model/relay.sock", "--upstream", "https://api.deepseek.com/anthropic"]
