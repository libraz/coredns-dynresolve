Name:           coredns-dynresolve
Version:        %{coredns_dynresolve_version}
Release:        1%{?dist}
Summary:        CoreDNS with dynresolve plugin for dynamic DNS resolution

License:        Apache-2.0
URL:            https://github.com/libraz/coredns-dynresolve
Source0:        coredns-dynresolve-%{version}.tar.gz

BuildRequires:  make

# Go static binary has no debuginfo
%define debug_package %{nil}

%description
CoreDNS DNS server with the dynresolve plugin, which provides dynamic DNS
resolution driven by a REST API. An external controller pushes service state
via authenticated HTTP endpoints. Designed for on-premise environments
without etcd/consul.

%prep
%setup -q -n coredns-dynresolve-%{version}

%build
export PATH="/usr/local/go/bin:$PATH"
make build COREDNS_VERSION=v1.12.1

%install
rm -rf %{buildroot}

# Binary
install -D -m 0755 coredns %{buildroot}/usr/bin/coredns

# Systemd service
install -D -m 0644 support/systemd/coredns-dynresolve.service \
    %{buildroot}%{_unitdir}/coredns.service

# Configuration directory
install -d -m 0755 %{buildroot}/etc/coredns
install -d -m 0755 %{buildroot}/var/lib/coredns

# Default Corefile
cat > %{buildroot}/etc/coredns/Corefile <<'EOF'
service.local {
    dynresolve {
        api listen 127.0.0.1:8080
        api token {env.DYNRESOLVE_TOKEN}
        api allow 127.0.0.0/8
        api rate-limit 10
        ttl 5
        cache 100ms
    }
    errors
}

. {
    forward . /etc/resolv.conf
    log
    errors
}
EOF

%pre
getent group coredns >/dev/null || groupadd -r coredns
getent passwd coredns >/dev/null || \
    useradd -r -g coredns -d /var/lib/coredns -s /sbin/nologin \
    -c "CoreDNS DNS server" coredns
exit 0

%post
%systemd_post coredns.service

%preun
%systemd_preun coredns.service

%postun
%systemd_postun_with_restart coredns.service

%files
%license LICENSE
/usr/bin/coredns
%{_unitdir}/coredns.service
%dir /etc/coredns
%config(noreplace) /etc/coredns/Corefile
%dir %attr(0755,coredns,coredns) /var/lib/coredns

%changelog
