FROM python:3.12-slim AS tools
# Some company networks inspect HTTPS with their own certificate. If the build passes one as the
# secret "ca", trust it for these downloads only. It isn't stored in the image.
COPY practice_app/docker/with-ca.sh /usr/local/bin/with-ca
RUN --mount=type=secret,id=ca with-ca pip install --no-cache-dir -q uv
WORKDIR /srv
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PATH=/srv/.venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN --mount=type=secret,id=ca with-ca uv sync -q --frozen --no-default-groups --no-install-project

# Reference proofs and tests. Never deploy this next to the tester.
FROM tools AS runner
RUN --mount=type=secret,id=ca with-ca uv sync -q --frozen --no-default-groups --group dev --no-install-project
COPY practice_app practice_app
COPY tests/__init__.py tests/test_practice_app_lab.py tests/
USER nobody
CMD ["pytest", "-m", "lab", "-p", "no:cacheprovider"]

# The app only: no proofs, no builder, no answer keys.
FROM tools AS app
COPY practice_app/__init__.py practice_app/__init__.py
COPY practice_app/app practice_app/app
COPY practice_app/keyhost practice_app/keyhost
USER nobody
CMD ["python", "-m", "practice_app.app.main"]
