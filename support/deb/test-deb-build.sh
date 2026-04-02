#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

UBUNTU_VERSION="22.04"

while [[ $# -gt 0 ]]; do
    case $1 in
        --ubuntu-version)
            UBUNTU_VERSION="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

VERSION="${COREDNS_DYNRESOLVE_VERSION:-$(git -C "${PROJECT_DIR}" describe --tags --always --dirty 2>/dev/null | sed 's/^v//;s/-/./g' || echo "0.0.0")}"

echo "Building DEB for Ubuntu ${UBUNTU_VERSION}, version ${VERSION}..."

# Create source tarball
TARBALL_DIR=$(mktemp -d)
mkdir -p "${TARBALL_DIR}/coredns-dynresolve-${VERSION}"
git -C "${PROJECT_DIR}" archive HEAD | tar -x -C "${TARBALL_DIR}/coredns-dynresolve-${VERSION}"
# Copy debian directory into source
cp -r "${SCRIPT_DIR}/debian" "${TARBALL_DIR}/coredns-dynresolve-${VERSION}/"
tar -czf "${TARBALL_DIR}/coredns-dynresolve-${VERSION}.tar.gz" \
    -C "${TARBALL_DIR}" "coredns-dynresolve-${VERSION}"

# Build Docker image
docker buildx build \
    --build-arg UBUNTU_VERSION="${UBUNTU_VERSION}" \
    -t "coredns-dynresolve-debbuild:ubuntu${UBUNTU_VERSION}" \
    -f "${SCRIPT_DIR}/Dockerfile.debbuild" \
    "${PROJECT_DIR}"

# Run build
mkdir -p "${PROJECT_DIR}/dist/deb"
docker run --rm \
    -e "COREDNS_DYNRESOLVE_VERSION=${VERSION}" \
    -v "${TARBALL_DIR}:/sources:ro" \
    -v "${PROJECT_DIR}/dist:/workspace/dist" \
    "coredns-dynresolve-debbuild:ubuntu${UBUNTU_VERSION}"

# Cleanup
rm -rf "${TARBALL_DIR}"

echo "DEB packages available in dist/deb/"
