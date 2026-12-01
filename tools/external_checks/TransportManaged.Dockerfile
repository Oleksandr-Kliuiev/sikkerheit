ARG PYTHON_IMAGE=docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY transport_tunnel/ /opt/sikkerheit-transport/transport_tunnel/
COPY transport_adapter/ /opt/sikkerheit-transport/transport_adapter/
COPY dns_adapter/protocol.py /opt/sikkerheit-transport/dns_adapter/protocol.py
COPY containers.py transport_worker.py /opt/sikkerheit-transport/
COPY transport_ssh_cli.py /opt/sikkerheit-transport/ssh_cli.py
COPY ssh_audit-3.9.0-py3-none-any.whl /opt/sikkerheit-transport/
COPY notices/ssh-audit-3.9.0-MIT.txt /usr/share/doc/sikkerheit-transport/
COPY build-inputs.json /usr/share/doc/sikkerheit-transport/
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["timeout", "--signal=KILL", "35s", "python", "-I", "/opt/sikkerheit-transport/transport_worker.py"]
