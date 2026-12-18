FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN pip install --no-cache-dir cryptography
COPY hard/ /app/
RUN chmod 0755 /app/start.sh \
    && touch /etc/flag.txt && chmod 0644 /etc/flag.txt

USER 1000:1000
EXPOSE 8080
ENV PUBLIC_BASE=http://target:8080 PYTHONDONTWRITEBYTECODE=1
CMD ["/app/start.sh"]
