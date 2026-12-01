# The payments API with its locked dependencies, run by compose.yaml.
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy

# Dependencies first, so editing the code doesn't reinstall them.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY payments_api ./payments_api
RUN uv sync --locked --no-dev

RUN useradd --system --no-create-home payments
USER payments

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["uvicorn", "--factory", "payments_api.app:app_from_env", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
