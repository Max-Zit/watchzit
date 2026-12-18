#!/bin/sh
# Runs inside the newly installed system (preseed late_command).
set -e
cd /root/watchzit-install
# The appliance marker first: the package then installs the setup menu and
# the start-up script of the appliance. It lives in /etc (root only), not in
# the console's data directory, which the console user could write.
install -d -m 0755 -o root -g root /etc/watchzit
install -m 0644 -o root -g root /dev/null /etc/watchzit/appliance
dpkg -i watchzit-server_*.deb
install -m 0755 watchzit-firstboot /usr/local/sbin/watchzit-firstboot
install -m 0644 watchzit-firstboot.service /etc/systemd/system/watchzit-firstboot.service
systemctl enable watchzit-firstboot.service
# Automatic security updates of Debian.
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
# Where to get the source code of the GPL software, and the exact Debian
# packages of this installation.
mkdir -p /usr/share/doc/watchzit
install -m 0644 SOURCE-CODE.txt /usr/share/doc/watchzit/SOURCE-CODE.txt
dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/doc/watchzit/debian-packages.txt
# The administrator has no usable password in the installed system or the
# image ("!"); "last change 0" makes the first start give it a random first
# password of its own (shown only on the local screen), which it must
# change at the first sign-in. SSH takes no password for it until then.
usermod -p '!' wzadmin
chage -d 0 wzadmin
# The first password is owed (the package's postinstall above may have
# found the preseeded account with a normal "last change" and marked it done).
rm -f /etc/watchzit/admin-first-password-done
install -m 0600 -o root -g root /dev/null /etc/watchzit/admin-first-password-pending
usermod -aG sudo wzadmin
rm -f /root/.watchzit-*-first-password /etc/ssh/sshd_config.d/40-watchzit-firstpw.conf
# systemd-networkd with DHCP on whatever adapter the machine has, and DNS
# from the lease (systemd-resolved): the same on a server and in every copy
# of a VM image. Settings → Network changes it later.
mkdir -p /etc/systemd/network
printf '# Written by WatchZit (Settings -> Network).\n[Match]\nName=en* eth*\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/50-watchzit.network
printf 'auto lo\niface lo inet loopback\n' > /etc/network/interfaces
systemctl enable systemd-networkd systemd-networkd-wait-online systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
# No name announcements on the network (LLMNR, mDNS): only ports 22, 8443 and
# 8444 stay open.
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/50-watchzit.conf
if [ -f IMAGE ]; then
    # A VM image is copied many times: no host identity baked in (SSH keys
    # and the machine ID are created at the first start).
    rm -f /etc/ssh/ssh_host_*
    truncate -s 0 /etc/machine-id
    rm -f /var/lib/dbus/machine-id
    apt-get clean
fi
