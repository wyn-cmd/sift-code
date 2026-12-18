FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash curl iproute2 procps socat \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir flask

COPY app.py /opt/dmz/app.py
COPY static/ /opt/dmz/static/
COPY start.sh /opt/dmz/start.sh
COPY readme.txt /srv/files/docs/readme.txt
RUN chmod 0755 /opt/dmz/start.sh
RUN useradd --uid 1000 --create-home --shell /bin/bash dmz

USER 1000:1000
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
CMD ["/opt/dmz/start.sh"]
