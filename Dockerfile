# Home SOC (Stage 10). A small image that runs the pipeline or the
# read-only dashboard. See docker-compose.yml for the demo and the real
# deployment.

FROM python:3.12-slim

WORKDIR /app

COPY . .

# Install the package, add an unprivileged user, and make the app tree and
# the data directory writable to it.
RUN pip install --no-cache-dir . \
    && useradd --create-home soc \
    && mkdir -p /data \
    && chown -R soc /app /data

USER soc

# Where the config and database live when a volume is mounted at /data.
ENV HOMESOC_CONFIG=/data/config.yaml

EXPOSE 8787

ENTRYPOINT ["homesoc"]
CMD ["web", "--host", "0.0.0.0"]
