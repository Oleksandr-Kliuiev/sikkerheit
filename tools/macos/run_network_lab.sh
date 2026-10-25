#!/bin/sh
# Local native qualification only; no install, sudo, network settings, OS trust or external service calls by the lab.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
[ "$(uname -s)" = Darwin ] || { echo 'Native macOS required'; exit 2; }
dotnet_bin="${DOTNET_BIN:-$HOME/.dotnet/dotnet}"
[ -x "$dotnet_bin" ] || { echo 'Set DOTNET_BIN to the installed .NET SDK'; exit 2; }
"$dotnet_bin" build tools/macos/NetworkLab --disable-build-servers -p:UseSharedCompilation=false -m:1
output="$root/.dev/macos-network/run-$(/bin/date +%Y%m%dT%H%M%S)-$(/usr/bin/uuidgen)"
if [ "$#" -eq 1 ]; then
  "$dotnet_bin" tools/macos/NetworkLab/bin/Debug/net10.0/Sikkerheit.MacNetworkLab.dll "$output" "$1"
elif [ "$#" -eq 0 ]; then
  "$dotnet_bin" tools/macos/NetworkLab/bin/Debug/net10.0/Sikkerheit.MacNetworkLab.dll "$output"
else
  echo 'Use no arguments, or one extracted native payload directory'
  exit 2
fi
echo "Safe results: $output/result.json"
