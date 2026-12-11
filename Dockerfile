FROM docker.io/library/python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY home_perimeter/ home_perimeter/

USER 10001:10001
EXPOSE 8080/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/healthz', timeout=2).close()"]
ENTRYPOINT ["python", "-m", "home_perimeter", "serve", "--bind", "0.0.0.0", "--port", "8080"]
