#!/bin/bash
set -euo pipefail

DISTRO=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --distro)
            DISTRO="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

if [ -z "${DISTRO}" ]; then
    echo "Usage: $0 --distro <el9|el10|jammy|noble>"
    exit 1
fi

echo "Testing package installation on ${DISTRO}..."

case "${DISTRO}" in
    el9|el10)
        EL_VERSION="${DISTRO#el}"
        PKG=$(ls dist/rpm/coredns-dynresolve-*.el"${EL_VERSION}".*.rpm 2>/dev/null | head -1)
        if [ -z "${PKG}" ]; then
            echo "No RPM found for EL${EL_VERSION}"
            exit 1
        fi
        docker run --rm \
            -v "$(pwd)/dist/rpm:/packages:ro" \
            "almalinux:${EL_VERSION}" \
            bash -c "
                dnf install -y /packages/$(basename "${PKG}") && \
                coredns -plugins | grep dynresolve && \
                echo 'Package installation test PASSED'
            "
        ;;
    jammy|noble)
        case "${DISTRO}" in
            jammy) UBUNTU_VERSION="22.04" ;;
            noble) UBUNTU_VERSION="24.04" ;;
        esac
        PKG=$(ls dist/deb/coredns-dynresolve_*~"${DISTRO}"_*.deb 2>/dev/null | head -1)
        if [ -z "${PKG}" ]; then
            echo "No DEB found for ${DISTRO}"
            exit 1
        fi
        docker run --rm \
            -v "$(pwd)/dist/deb:/packages:ro" \
            "ubuntu:${UBUNTU_VERSION}" \
            bash -c "
                apt-get update && \
                apt-get install -y /packages/$(basename "${PKG}") && \
                coredns -plugins | grep dynresolve && \
                echo 'Package installation test PASSED'
            "
        ;;
    *)
        echo "Unknown distro: ${DISTRO}"
        exit 1
        ;;
esac
