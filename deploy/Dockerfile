FROM python:3.12-slim
# See practice_app/docker/with-ca.sh: some company networks inspect HTTPS during builds.
COPY practice_app/docker/with-ca.sh /usr/local/bin/with-ca
RUN --mount=type=secret,id=ca with-ca pip install --no-cache-dir -q uv
WORKDIR /srv
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/srv/src PATH=/srv/.venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN --mount=type=secret,id=ca with-ca uv sync -q --frozen --no-default-groups --no-install-project
COPY src src
RUN mkdir /data && chown nobody /data
USER nobody
ENTRYPOINT ["python", "-c", "import sys; from provenscan.cli import main; sys.exit(main())"]
