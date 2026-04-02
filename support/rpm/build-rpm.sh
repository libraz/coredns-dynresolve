#!/bin/bash
set -euo pipefail

VERSION="${COREDNS_DYNRESOLVE_VERSION:-0.0.0}"

echo "Building RPM for coredns-dynresolve v${VERSION}..."

# Copy source tarball
cp /rpmsources/coredns-dynresolve-"${VERSION}".tar.gz /root/rpmbuild/SOURCES/

# Copy spec file
cp /rpmsources/coredns-dynresolve.spec /root/rpmbuild/SPECS/

# Build RPM
rpmbuild -ba \
    --define "coredns_dynresolve_version ${VERSION}" \
    /root/rpmbuild/SPECS/coredns-dynresolve.spec

# Copy output
mkdir -p /workspace/dist/rpm
cp /root/rpmbuild/RPMS/*/*.rpm /workspace/dist/rpm/ 2>/dev/null || true
cp /root/rpmbuild/SRPMS/*.rpm /workspace/dist/rpm/ 2>/dev/null || true

echo "RPM build complete. Packages:"
ls -la /workspace/dist/rpm/
