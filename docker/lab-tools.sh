#!/bin/sh
set -eu

ARCH=$1
REQUIREMENTS=$2
XSSTRIKE_COMMIT=ab27955d367432f944d8f29897e09c15356e76f7

case "$ARCH" in
  amd64) PD_ARCH=amd64; DALFOX_ARCH=x86_64 ;;
  arm64) PD_ARCH=arm64; DALFOX_ARCH=aarch64 ;;
  *) echo "lab-tools: unsupported architecture '$ARCH'" >&2; exit 1 ;;
esac

export DEBIAN_FRONTEND=noninteractive PIP_DISABLE_PIP_VERSION_CHECK=1

apt-get update
apt-get install -y --no-install-recommends \
    whatweb wafw00f gobuster dirb dnsrecon libpcap0.8
rm -rf /var/lib/apt/lists/*

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
: > "$WORK/manifest"

install_release() {
  repo=$1
  tag=$2
  asset=$3
  sha=$4
  binary=$5
  curl -sSfL --retry 3 -o "$WORK/$asset" "https://github.com/$repo/releases/download/$tag/$asset"
  printf '%s  %s\n' "$sha" "$WORK/$asset" | sha256sum --check --strict --status
  mkdir -p "$WORK/unpack"
  case "$asset" in
    *.zip) unzip -q -o "$WORK/$asset" -d "$WORK/unpack" ;;
    *.tar.gz) tar -xzf "$WORK/$asset" -C "$WORK/unpack" ;;
  esac
  install -m 0755 "$(find "$WORK/unpack" -type f -name "$binary" | head -n 1)" "/usr/local/bin/$binary"
  printf '{"tool":"%s","version":"%s","source":"https://github.com/%s"},\n' "$binary" "$tag" "$repo" >> "$WORK/manifest"
  rm -rf "$WORK/unpack" "$WORK/$asset"
}

while IFS='|' read -r repo tag asset_amd64 sha_amd64 asset_arm64 sha_arm64 binary; do
  [ -n "$repo" ] || continue
  if [ "$PD_ARCH" = amd64 ]; then
    install_release "$repo" "$tag" "$asset_amd64" "$sha_amd64" "$binary"
  else
    install_release "$repo" "$tag" "$asset_arm64" "$sha_arm64" "$binary"
  fi
done <<'RELEASES'
projectdiscovery/nuclei|v3.11.1|nuclei_3.11.1_linux_amd64.zip|ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6|nuclei_3.11.1_linux_arm64.zip|8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07|nuclei
projectdiscovery/httpx|v1.13.0|httpx_1.13.0_linux_amd64.zip|8abb0789135f08b6f22033a3dd0506e5ac921634c938cc6f1f72416ebe76e4ec|httpx_1.13.0_linux_arm64.zip|57884c6a5d04d82eff35ee31a14996536f79ce9b7acccaa39a3d110ce8ab8b7d|httpx
projectdiscovery/subfinder|v2.17.0|subfinder_2.17.0_linux_amd64.zip|a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37|subfinder_2.17.0_linux_arm64.zip|24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190|subfinder
projectdiscovery/katana|v1.9.0|katana_1.9.0_linux_amd64.zip|143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f|katana_1.9.0_linux_arm64.zip|363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db|katana
projectdiscovery/naabu|v2.8.0|naabu_2.8.0_linux_amd64.zip|6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7|naabu_2.8.0_linux_arm64.zip|855d3d383183ff9d8549f889cfb4c0530882942973d1dfa7a19d34c0345901dc|naabu
ffuf/ffuf|v2.3.0|ffuf_2.3.0_linux_amd64.tar.gz|b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb|ffuf_2.3.0_linux_arm64.tar.gz|e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8|ffuf
hahwul/dalfox|v3.3.0|dalfox-v3.3.0-linux-x86_64.tar.gz|7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c|dalfox-v3.3.0-linux-aarch64.tar.gz|2af849a6fbeb28326d6e52d0f3e3684e5afd0b789302d84717aa64fe50d752e5|dalfox
RELEASES

SQLMAP_TAG=1.10.11
SQLMAP_COMMIT=6faa9bb929347189a62c046d7d02349140e9933d
git clone -q --depth 1 --branch "$SQLMAP_TAG" https://github.com/sqlmapproject/sqlmap.git "$WORK/sqlmap"
[ "$(git -C "$WORK/sqlmap" rev-parse HEAD)" = "$SQLMAP_COMMIT" ]
rm -rf "$WORK/sqlmap/.git"
install -d /opt/sqlmap
cp -a "$WORK/sqlmap/." /opt/sqlmap/
printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap
chmod 0755 /usr/local/bin/sqlmap

git clone -q https://github.com/s0md3v/XSStrike.git "$WORK/XSStrike"
[ "$(git -C "$WORK/XSStrike" rev-parse HEAD)" = "$XSSTRIKE_COMMIT" ]
rm -rf "$WORK/XSStrike/.git"
install -d /opt/xsstrike
cp -a "$WORK/XSStrike/." /opt/xsstrike/
pip install --no-cache-dir --require-hashes -r "$REQUIREMENTS"
printf '#!/bin/sh\nexec python3 /opt/xsstrike/xsstrike.py "$@"\n' > /usr/local/bin/xsstrike
chmod 0755 /usr/local/bin/xsstrike

nuclei -update-templates -no-interactsh -silent

install -d /opt/streetz
{
  echo "["
  printf '{"tool":"sqlmap","version":"%s","source":"https://github.com/sqlmapproject/sqlmap"},\n' "$SQLMAP_TAG"
  printf '{"tool":"xsstrike","version":"3.1.5 (%s)","source":"https://github.com/s0md3v/XSStrike"},\n' "$XSSTRIKE_COMMIT"
  cat "$WORK/manifest"
  dpkg-query -W -f='{"tool":"${Package}","version":"${Version}","source":"debian"},\n' nmap whatweb wafw00f gobuster dirb dnsrecon
  printf '{"tool":"python3","version":"%s","source":"base image"}\n' "$(python3 --version 2>&1 | awk '{print $2}')"
  echo "]"
} > /opt/streetz/lab-tools.json
