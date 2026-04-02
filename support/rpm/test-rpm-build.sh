#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

EL_VERSION="9"

while [[ $# -gt 0 ]]; do
    case $1 in
        --el-version)
            EL_VERSION="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

VERSION="${COREDNS_DYNRESOLVE_VERSION:-$(git -C "${PROJECT_DIR}" describe --tags --always --dirty 2>/dev/null | sed 's/^v//;s/-/./g' || echo "0.0.0")}"

echo "Building RPM for EL${EL_VERSION}, version ${VERSION}..."

# Create source tarball
TARBALL_DIR=$(mktemp -d)
mkdir -p "${TARBALL_DIR}/coredns-dynresolve-${VERSION}"
git -C "${PROJECT_DIR}" archive HEAD | tar -x -C "${TARBALL_DIR}/coredns-dynresolve-${VERSION}"
tar -czf "${TARBALL_DIR}/coredns-dynresolve-${VERSION}.tar.gz" \
    -C "${TARBALL_DIR}" "coredns-dynresolve-${VERSION}"

# Copy spec file alongside tarball for rpmbuild
cp "${SCRIPT_DIR}/coredns-dynresolve.spec" "${TARBALL_DIR}/"

# Build Docker image
docker buildx build \
    --build-arg EL_VERSION="${EL_VERSION}" \
    -t "coredns-dynresolve-rpmbuild:el${EL_VERSION}" \
    -f "${SCRIPT_DIR}/Dockerfile.rpmbuild" \
    "${PROJECT_DIR}"

# Run build
mkdir -p "${PROJECT_DIR}/dist/rpm"
docker run --rm \
    -e "COREDNS_DYNRESOLVE_VERSION=${VERSION}" \
    -v "${TARBALL_DIR}:/rpmsources:ro" \
    -v "${PROJECT_DIR}/dist:/workspace/dist" \
    "coredns-dynresolve-rpmbuild:el${EL_VERSION}"

# Cleanup
rm -rf "${TARBALL_DIR}"

echo "RPM packages available in dist/rpm/"
