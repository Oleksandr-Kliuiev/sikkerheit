ARG PYTHON_IMAGE=docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY testssl/ /opt/testssl/
COPY runtime/hexdump runtime/ps runtime/kill /usr/local/bin/
COPY runtime/libproc2.so.0 /usr/local/lib/
COPY notices/ /usr/share/doc/sikkerheit-tls/
COPY transport_tunnel/ /opt/sikkerheit-tls/transport_tunnel/
COPY transport_adapter/ /opt/sikkerheit-tls/transport_adapter/
COPY dns_adapter/protocol.py /opt/sikkerheit-tls/dns_adapter/protocol.py
COPY containers.py transport_probe.py tls_probe.py /opt/sikkerheit-tls/
COPY locks/testssl-cipher-map.json /opt/sikkerheit-tls/cipher-map.json
COPY build-inputs.json /usr/share/doc/sikkerheit-tls/build-inputs.json
RUN chmod 0555 /usr/local/bin/hexdump /usr/local/bin/ps /usr/local/bin/kill \
    && mkdir -p /opt/sikkerheit-tls/ca-bundle \
    && cp /etc/ssl/certs/ca-certificates.crt /opt/sikkerheit-tls/ca-bundle/system.pem \
    && cp /usr/share/common-licenses/GPL-2 /usr/share/common-licenses/LGPL-2.1 /usr/share/doc/sikkerheit-tls/ \
    && LD_LIBRARY_PATH=/usr/local/lib /usr/local/bin/ps --version \
    && /usr/local/bin/hexdump --version \
    && /usr/bin/openssl version
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["timeout", "--signal=KILL", "95s", "python", "-I", "/opt/sikkerheit-tls/tls_probe.py"]
