FROM python:3.12-slim
# Security updates for the Debian packages of the base image (OpenSSL, for example) that the
# upstream tag has not picked up yet. Grype fails the build on high or critical ones with a fix.
# The upgrade is deliberate, so Semgrep's avoid-apt-get-upgrade is suppressed on this line.
# nosemgrep: dockerfile.best-practice.avoid-apt-get-upgrade
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock pyproject.toml README.md ./
COPY src ./src
# A03: locked versions with hashes; A02: no build tools or caches left in the image
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
 && pip install --no-cache-dir --no-deps . \
 && useradd --system --uid 10001 app
USER 10001
ENV APP_ENV=prod PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["uvicorn", "secureapi.app:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers"]
