FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY airanis_gateway ./airanis_gateway
COPY LICENSE NOTICE ./

# Mount gateway.toml at /app/gateway.toml (and the web app, if any, at the path of [static] dir).
ENV AIRANIS_GATEWAY_HOST=0.0.0.0
EXPOSE 8780
# The version of a published image (its tag), said by /health; empty when built from source.
ARG AIRANIS_VERSION=""
ENV AIRANIS_VERSION=$AIRANIS_VERSION
CMD ["python", "-m", "airanis_gateway"]
