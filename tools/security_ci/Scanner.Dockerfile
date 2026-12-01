FROM mcr.microsoft.com/dotnet/sdk@sha256:8dd1a57fe6b7b8b1b357635db67e272c2f9e9d76d1dd0a32711c4c33c57d7b43
# Existing SDK family provides Git. No package manager, application source, credentials or remote install script.
COPY --chmod=0555 trivy gitleaks /opt/sikkerheit-security/
COPY notices/ /usr/share/doc/sikkerheit-security/
ENV HOME=/tmp/sikkerheit-ci DOTNET_CLI_TELEMETRY_OPTOUT=1 GIT_TERMINAL_PROMPT=0
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/opt/sikkerheit-security/trivy"]
