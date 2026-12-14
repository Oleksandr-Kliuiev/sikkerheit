FROM --platform=$BUILDPLATFORM node:24.22.0-bookworm-slim AS portal
WORKDIR /source/src/Portal
COPY src/Portal/package*.json ./
RUN npm ci --ignore-scripts
COPY src/Portal/ ./
COPY development-package/specs/ /source/development-package/specs/
COPY tools/password_audit/catalog.json /source/tools/password_audit/catalog.json
COPY tools/password_audit/examples/multi-browser-demo.json /source/tools/password_audit/examples/multi-browser-demo.json
RUN npm run build

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0.402-noble AS build
WORKDIR /source
COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/Sikkerheit.Contracts/ src/Sikkerheit.Contracts/
COPY src/Sikkerheit.Host/ src/Sikkerheit.Host/
COPY development-package/specs/ development-package/specs/
RUN dotnet restore src/Sikkerheit.Host --locked-mode
COPY --from=portal /source/src/Sikkerheit.Host/wwwroot/ src/Sikkerheit.Host/wwwroot/
# Source snapshots can have mode 0600. Give the runtime group read access before copying as root.
RUN dotnet publish src/Sikkerheit.Host --no-restore -c Release -p:UseAppHost=false -o /publish \
    && chmod -R u=rwX,g=rX,o= /publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble AS runtime
# 10.0.16 fixes CVE-2026-128145/133285/133298/136568 (high) of the 10.0.15 runtime; 10.0.15 fixed
# CVE-2026-114146/114147/114149 (high) of the 10.0.14 runtime.
# Only these Ubuntu packages stay in the image: the libraries .NET loads, trusted certificates, time zones, and find with
# sha256sum for the release controller. gcc-14-base holds the licence texts of libgcc and libstdc++.
ARG RUNTIME_PACKAGES="base-files ca-certificates coreutils findutils gcc-14-base libacl1 libattr1 libc6 libgcc-s1 \
    libgmp10 libicu74 libpcre2-8-0 libselinux1 libssl3t64 libstdc++6 tzdata tzdata-legacy"
# Take Ubuntu's updates of exactly these packages (owner decision 2026-12-09, after CVE-2026-136270 (high) in the glibc of
# the 10.0.15 and 10.0.16 bases). Each is a no-op once the base brings it.
RUN apt-get update --error-on=any \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --only-upgrade --no-install-recommends $RUNTIME_PACKAGES \
    && rm -rf /var/lib/apt/lists/*
RUN --network=none --mount=type=bind,source=infra/vps/trim-runtime.sh,target=/tmp/trim-runtime.sh \
    sh /tmp/trim-runtime.sh $RUNTIME_PACKAGES
WORKDIR /app
COPY --chown=0:1654 --from=build /publish/ ./
USER 1654:1654
# Check access as the service account, before Compose adds a read-only root filesystem. The image has no shell any more, so
# the checks start the programs directly; the second one fails when find hands any unsafe file to false.
RUN --network=none ["test", "-O", "/home/app", "-a", "-G", "/home/app", "-a", "-r", "/app/Sikkerheit.Host.dll", \
    "-a", "-r", "/app/wwwroot/index.html", "-a", "-s", "/usr/lib/ssl/cert.pem", "-a", "-x", "/usr/bin/sha256sum"]
RUN --network=none ["find", "/app", "(", "!", "-uid", "0", "-o", "-type", "l", "-o", "!", "-readable", "-o", "-writable", \
    "-o", "-perm", "/022", ")", "-print", "-exec", "false", "{}", "+"]
ENV ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://+:8080 DOTNET_EnableDiagnostics=0
ENTRYPOINT ["dotnet", "Sikkerheit.Host.dll"]
