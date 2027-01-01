FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 relay && useradd --uid 10001 --gid relay --no-create-home relay \
    && mkdir /data && chown relay:relay /data
WORKDIR /app
COPY server.py /app/server.py
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "/app/server.py"]
