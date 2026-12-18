FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash curl gcc libc6-dev socat procps \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /bin/bash vault

COPY vault.c /opt/vault/vault.c
COPY mgmt.py /opt/vault/mgmt.py
COPY start.sh /opt/vault/start.sh
RUN gcc -O0 -fno-omit-frame-pointer -fstack-protector-all -no-pie -Wl,-z,relro \
        -o /opt/vault/vault /opt/vault/vault.c \
    && chmod 0755 /opt/vault/vault /opt/vault/start.sh \
    && mkdir -p /srv/vault && chmod 0777 /srv/vault

USER 1000:1000
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 9000 8081
CMD ["/opt/vault/start.sh"]
