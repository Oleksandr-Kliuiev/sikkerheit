FROM docker.io/library/python@sha256:aaf08c5490d52cd92bc27142a5215b1e47355a5eaf9adfad2a0fbc022d0b5490
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp XDG_CONFIG_HOME=/tmp/config XDG_CACHE_HOME=/tmp/cache
COPY --chmod=0555 nuclei /opt/nuclei
COPY nuclei_adapter/*.py /opt/sikkerheit/nuclei_adapter/
COPY nuclei_adapter/templates/ /opt/sikkerheit/nuclei_adapter/templates/
COPY nuclei_adapter/registry.json nuclei_adapter/empty-config.yaml /opt/sikkerheit/nuclei_adapter/
COPY nuclei_adapter/notices/ /usr/share/doc/sikkerheit-nuclei/
COPY transport_tunnel/ /opt/sikkerheit/transport_tunnel/
COPY containers.py /opt/sikkerheit/
COPY build-inputs.json /usr/share/doc/sikkerheit-nuclei/build-inputs.json
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["timeout", "--signal=KILL", "25s", "python", "-I", "/opt/sikkerheit/nuclei_adapter/managed_worker.py"]
