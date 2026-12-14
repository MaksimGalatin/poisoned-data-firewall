# Фаервол одной командой: docker run --rm ghcr-образ не публикуется, собирается локально из репозитория.
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pdfw ./pdfw
COPY attacks ./attacks
RUN pip install --no-cache-dir . && useradd -m pdfw
USER pdfw
ENTRYPOINT ["pdfw"]
CMD ["attacks"]
