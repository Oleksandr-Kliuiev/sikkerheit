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
RUN dotnet publish src/Sikkerheit.Host --no-restore -c Release -p:UseAppHost=false -o /publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble
# 10.0.16 fixes CVE-2026-128145/133285/133298/136568 (high) of the 10.0.15 runtime; 10.0.15 fixed
# CVE-2026-114146/114147/114149 (high) of the 10.0.14 runtime. The 10.0.14 base carried apt 2.8.3
# (CVE-2026-109518, high). The 10.0.15 and 10.0.16 bases carry glibc 2.39-0ubuntu8.12 (CVE-2026-136270, high; owner
# decision 2026-12-09). Only the named security updates of Ubuntu are taken here, each a no-op once the base brings it.
RUN apt-get update && apt-get install --yes --only-upgrade --no-install-recommends apt libapt-pkg6.0t64 \
        libc6 libc-bin bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux libicu74 libzstd1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --chown=1654:1654 --from=build /publish/ ./
USER 1654:1654
ENV ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://+:8080 DOTNET_EnableDiagnostics=0
ENTRYPOINT ["dotnet", "Sikkerheit.Host.dll"]
