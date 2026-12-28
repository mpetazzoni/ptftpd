FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IN_CONTAINER=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Copy only what is needed to build and run the tests; this keeps the build
# context small and avoids pulling in local virtualenvs or VCS metadata.
COPY pyproject.toml README.rst COPYING /app/
COPY ptftplib /app/ptftplib
COPY bin /app/bin
COPY tests/integration /app/tests/integration
RUN pip install --no-cache-dir . pytest

CMD ["python", "-m", "pytest", "-q", "tests/integration"]
