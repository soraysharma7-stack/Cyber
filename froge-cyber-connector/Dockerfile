FROM python:3.12-slim

WORKDIR /connector
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN useradd --create-home --shell /bin/bash froge-conn

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY config.example.yaml ./config.example.yaml
RUN mkdir -p /connector/state && chown -R froge-conn:froge-conn /connector

USER froge-conn
CMD ["python", "-m", "src.main", "run", "--config", "/connector/config.yaml"]
