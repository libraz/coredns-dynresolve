#!/bin/bash
set -euo pipefail

VERSION="${COREDNS_DYNRESOLVE_VERSION:-0.0.0}"

echo "Building DEB for coredns-dynresolve v${VERSION}..."

# Extract source
cd /tmp
tar xzf /sources/coredns-dynresolve-"${VERSION}".tar.gz
cd coredns-dynresolve-"${VERSION}"

# Generate changelog
CODENAME=$(lsb_release -cs 2>/dev/null || echo "unknown")
cat > debian/changelog <<EOF
coredns-dynresolve (${VERSION}-1~${CODENAME}) ${CODENAME}; urgency=medium

  * Release v${VERSION}

 -- libraz <libraz@users.noreply.github.com>  $(date -R)
EOF

# Build package
dpkg-buildpackage -us -uc -b

# Copy output
mkdir -p /workspace/dist/deb
cp /tmp/coredns-dynresolve_*.deb /workspace/dist/deb/ 2>/dev/null || true

echo "DEB build complete. Packages:"
ls -la /workspace/dist/deb/
