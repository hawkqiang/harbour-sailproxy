%global debug_package %{nil}
%global _build_id_links none
# Preserve the exact official core ELF. No post-processing or system hooks.
%global __os_install_post %{nil}

Name:           harbour-sailproxy
Version:        0.6.0
Release:        8
Summary:        Native Sailfish client for Mihomo with ConnMan VPN integration
License:        GPL-3.0-or-later AND MIT
ExclusiveArch:  aarch64
Source0:        %{name}-%{version}.tar.gz
Source1:        libyaml-0.2.5.tar.gz
Source2:        mihomo-linux-arm64-v1.19.34.gz
Source3:        mihomo-source-v1.19.34.tar.gz
Source4:        geoip.metadb
Source5:        geosite.dat
Source6:        meta-rules-dat-LICENSE
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  pkgconfig(Qt5Core)
BuildRequires:  pkgconfig(Qt5Network)
BuildRequires:  pkgconfig(Qt5DBus)
BuildRequires:  pkgconfig(Qt5Quick)
BuildRequires:  pkgconfig(sailfishapp)
Requires:       sailfishsilica-qt5
Requires:       sailfish-components-pickers-qt5
Requires:       connman
Requires:       /usr/bin/pkcheck
Requires:       /usr/bin/busctl
Requires:       curl
Requires:       gzip
Requires(pre):  /usr/sbin/groupadd, /usr/sbin/useradd

%description
Sailproxy is a native Sailfish Silica client bundled with the official Linux
ARM64 Mihomo core and integrated with the system ConnMan VPN stack.
The core executes without root privileges or file capabilities behind per-UID
policy routing, and no VPN connection is started automatically at boot.

%prep
%setup -q
mkdir -p third_party
printf '%s  %s\n' fa240dbf262be053f3898006d502d514936c818e422afdcf33921c63bed9bf2e '%{SOURCE1}' | sha256sum -c -
printf '%s  %s\n' daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f '%{SOURCE2}' | sha256sum -c -
printf '%s  %s\n' e3284a44f1052f1c454c90d418faa244516c2470bf232b455ea18fc4f5fa6028 '%{SOURCE3}' | sha256sum -c -
printf '%s  %s\n' 5285c75515d034b561dd42561ae8256fe0ed0f2b3f3575eb1f34e17143022df0 '%{SOURCE4}' | sha256sum -c -
printf '%s  %s\n' 914d35ee8b753bf9d752219b158fa0e5938826a109cbf7f17c52d5e7a716d1a4 '%{SOURCE5}' | sha256sum -c -
tar -xzf '%{SOURCE1}' -C third_party
cp third_party/libyaml-0.2.5/License Libyaml-LICENSE
cp '%{SOURCE6}' meta-rules-dat-LICENSE

%build
if [ ! -f harbour-sailproxy.pro ] && [ -d harbour-sailproxy-%{version} ]; then cd harbour-sailproxy-%{version}; fi
qmake harbour-sailproxy.pro
make %{?_smp_mflags}
gcc -shared -fPIC -O2 -Wall -Wextra vpn/connman-sailproxy-provider.c -o sailproxy.so
gcc -O2 -Wall -Wextra vpn/sp-handover.c -o sp-handover
gcc -O2 -Wall -Wextra vpn/sp-stage-read.c -o sp-stage-read
gcc -O2 -Wall -Wextra vpn/sp-vpn-ctl.c -o sp-vpn-ctl
qmake vpn/broker.pro -o Makefile.vpn-broker
make -f Makefile.vpn-broker %{?_smp_mflags}
qmake vpn/client.pro -o Makefile.vpn-client
make -f Makefile.vpn-client %{?_smp_mflags}

%install
if [ ! -f harbour-sailproxy.pro ] && [ -d harbour-sailproxy-%{version} ]; then cd harbour-sailproxy-%{version}; fi
install -Dm0755 harbour-sailproxy %{buildroot}%{_bindir}/%{name}
install -Dm0644 harbour-sailproxy.desktop %{buildroot}%{_datadir}/applications/%{name}.desktop
install -Dm0644 harbour-sailproxy.service %{buildroot}%{_prefix}/lib/systemd/user/%{name}.service
install -Dm0755 sailproxy.so %{buildroot}%{_libdir}/connman/plugins-vpn/sailproxy.so
install -Dm0644 qml/harbour-sailproxy.qml %{buildroot}%{_datadir}/%{name}/qml/%{name}.qml
for size in 86 108 128 172; do
  install -Dm0644 icons/$size.png %{buildroot}%{_datadir}/icons/hicolor/${size}x${size}/apps/%{name}.png
done
install -Dm0644 '%{SOURCE4}' %{buildroot}%{_datadir}/%{name}/geodata/geoip.metadb
install -Dm0644 '%{SOURCE5}' %{buildroot}%{_datadir}/%{name}/geodata/geosite.dat
mkdir -p %{buildroot}%{_libexecdir}/%{name}
gzip -dc '%{SOURCE2}' > %{buildroot}%{_libexecdir}/%{name}/mihomo
chmod 0755 %{buildroot}%{_libexecdir}/%{name}/mihomo
install -Dm0755 sp-handover %{buildroot}%{_libexecdir}/%{name}/sp-handover
install -Dm0755 sp-stage-read %{buildroot}%{_libexecdir}/%{name}/sp-stage-read
install -Dm0755 sp-vpn-ctl %{buildroot}%{_libexecdir}/%{name}/sp-vpn-ctl
install -Dm0755 vpn/sp-vpn-task %{buildroot}%{_libexecdir}/%{name}/sp-vpn-task
install -Dm0755 vpn/sp-rpf-guard %{buildroot}%{_libexecdir}/%{name}/sp-rpf-guard
install -Dm0755 sp-vpn-broker %{buildroot}%{_libexecdir}/%{name}/sp-vpn-broker
install -Dm0755 sp-vpn-client %{buildroot}%{_libexecdir}/%{name}/sp-vpn-client
install -Dm0644 vpn/org.sailproxy.VpnControl.conf %{buildroot}%{_datadir}/dbus-1/system.d/org.sailproxy.VpnControl.conf
install -Dm0644 vpn/org.sailproxy.VpnControl.service %{buildroot}%{_datadir}/dbus-1/system-services/org.sailproxy.VpnControl.service
install -Dm0644 vpn/org.sailproxy.vpn.policy %{buildroot}%{_datadir}/polkit-1/actions/org.sailproxy.vpn.policy
install -Dm0644 vpn/sailproxy-vpn-broker.service %{buildroot}%{_prefix}/lib/systemd/system/sailproxy-vpn-broker.service
install -Dm0644 vpn/SailProxyVpn.permission %{buildroot}%{_sysconfdir}/sailjail/permissions/SailProxyVpn.permission

%check
if [ ! -f harbour-sailproxy.pro ] && [ -d harbour-sailproxy-%{version} ]; then cd harbour-sailproxy-%{version}; fi
SAILPROXY_SELFTEST_SLOW=1 ./harbour-sailproxy --self-test %{buildroot}%{_libexecdir}/%{name}/mihomo
SAILPROXY_SELFTEST_SLOW=1 ./harbour-sailproxy --dns-test %{buildroot}%{_libexecdir}/%{name}/mihomo

%pre
getent group sailproxy-core >/dev/null || /usr/sbin/groupadd -r sailproxy-core
getent passwd sailproxy-core >/dev/null || /usr/sbin/useradd -r -g sailproxy-core -d /nonexistent -s /sbin/nologin -c "SailProxy unprivileged core" sailproxy-core

# Plugin lifecycle during upgrades/removal must be validated without restarting
# ConnMan VPN underneath unrelated active VPNs.

%files
%license COPYING Mihomo-LICENSE Libyaml-LICENSE meta-rules-dat-LICENSE
%doc README.md SOURCE-NOTICE.md
%{_bindir}/%{name}
%{_datadir}/applications/%{name}.desktop
%{_prefix}/lib/systemd/user/%{name}.service
%{_libdir}/connman/plugins-vpn/sailproxy.so
%{_datadir}/icons/hicolor/*/apps/%{name}.png
%{_datadir}/%{name}/
%dir %{_libexecdir}/%{name}
%{_libexecdir}/%{name}/mihomo
%{_libexecdir}/%{name}/sp-handover
%{_libexecdir}/%{name}/sp-stage-read
# Keep the draft controller unprivileged until its GUI authorization path is validated.
%{_libexecdir}/%{name}/sp-vpn-ctl
%{_libexecdir}/%{name}/sp-vpn-task
%{_libexecdir}/%{name}/sp-rpf-guard
%{_libexecdir}/%{name}/sp-vpn-broker
%{_libexecdir}/%{name}/sp-vpn-client
%{_datadir}/dbus-1/system.d/org.sailproxy.VpnControl.conf
%{_datadir}/dbus-1/system-services/org.sailproxy.VpnControl.service
%{_datadir}/polkit-1/actions/org.sailproxy.vpn.policy
%{_prefix}/lib/systemd/system/sailproxy-vpn-broker.service
%{_sysconfdir}/sailjail/permissions/SailProxyVpn.permission
