FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY policies ./policies
COPY aegis_llm ./aegis_llm
COPY lab ./lab

RUN pip install --no-cache-dir . && useradd -m -u 1000 aegis
USER aegis

EXPOSE 8000
CMD ["aegis-llm", "serve", "--host", "0.0.0.0", "--port", "8000"]
