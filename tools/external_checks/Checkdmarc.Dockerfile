ARG PYTHON_IMAGE=docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f
FROM ${PYTHON_IMAGE}
ARG TARGETARCH
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY locks/requirements-${TARGETARCH}.lock /tmp/requirements.lock
COPY wheels-${TARGETARCH}/ /tmp/wheels/
RUN python -m pip install --no-index --no-cache-dir --only-binary=:all: --require-hashes --find-links=/tmp/wheels -r /tmp/requirements.lock \
    && python -m pip check \
    && rm -rf /tmp/wheels /tmp/requirements.lock
COPY dns_adapter/ /opt/sikkerheit-dns/
COPY locks/licenses-${TARGETARCH}.json /usr/share/doc/sikkerheit-external/packages.json
COPY build-inputs.json /usr/share/doc/sikkerheit-external/build-inputs.json
COPY notices/ /usr/share/doc/sikkerheit-external/
WORKDIR /tmp
USER 65532:65532
# The container also has an independent deadline if the controller is killed and cannot run its finally block.
ENTRYPOINT ["timeout", "--signal=KILL", "20s", "python", "-I", "/opt/sikkerheit-dns/runner.py"]
