<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/watchzit-logo-on-dark.svg">
    <img src="brand/watchzit-logo-on-light.svg" alt="WatchZit" height="64">
  </picture>
</p>

# WatchZit

[![Latest release](https://img.shields.io/github/v/release/Max-Zit/watchzit?label=release)](https://github.com/Max-Zit/watchzit/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/Max-Zit/watchzit/total)](https://github.com/Max-Zit/watchzit/releases)
[![CI](https://github.com/Max-Zit/watchzit/actions/workflows/ci.yml/badge.svg)](https://github.com/Max-Zit/watchzit/actions/workflows/ci.yml)
[![Security scan](https://github.com/Max-Zit/watchzit/actions/workflows/security.yml/badge.svg)](https://github.com/Max-Zit/watchzit/actions/workflows/security.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18234/badge)](https://www.bestpractices.dev/projects/18234)

**Free, open-source, self-hosted network and infrastructure monitoring** — a network map like The Dude, metrics and alerts like Zabbix, dashboards like Grafana, in one web console that is easy to install.

WatchZit watches routers, switches, firewalls, servers, printers, UPSs and services over ping, SNMP, HTTP and a small agent, draws them on live network maps, keeps their measurements for years, and tells you when something breaks — by email, chat or webhook. It runs on one Linux server, as a ready-made appliance for VMware, Proxmox and Hyper-V, in Docker or as a TrueNAS SCALE app.

WatchZit is made by [MaxZit](https://maxzit.com), like [BackupZit](https://github.com/Max-Zit/backupzit) and [RMMZit](https://github.com/Max-Zit/rmmzit).

> **Status:** WatchZit is under active development and new versions come out often. Release candidates are offered on the *testing* update channel first. Please [report](https://github.com/Max-Zit/watchzit/issues) anything that does not work for you.

## Contents

- [Features](#features)
- [Installation](#installation)
  - [Downloads](#downloads)
  - [1. Ready-made VM image](#1-ready-made-vm-image)
  - [2. Appliance ISO](#2-appliance-iso)
  - [3. Install script](#3-install-script-existing-linux-server)
  - [4. Packages by hand](#4-packages-by-hand)
  - [5. Docker](#5-docker)
  - [6. TrueNAS SCALE](#6-truenas-scale)
- [First sign-in](#first-sign-in)
- [The appliance: setup menu and settings](#the-appliance-setup-menu-and-settings)
- [Agents](#agents)
- [Updates](#updates)
- [Requirements and ports](#requirements-and-ports)
- [Documentation, support, license](#documentation-support-license)

## Features

- **Network maps:** devices on maps with live state and traffic on the cables, real pictures of some 3,500 device models (ports and drive bays drawn where they are), racks, hypervisors with their virtual machines, HA groups, VLANs and VXLAN, submaps, the path between two devices, kiosk displays for a monitoring TV; maps can draw their devices and links by themselves from LLDP/CDP neighbours and the MAC addresses switch ports learnt.
- **Discovery:** ping sweeps, SNMP, LLDP/CDP and ARP neighbours; suggested links between devices; **topology from a network capture** — upload a pcap or pcapng file (Wireshark, tcpdump) and WatchZit shows the switch and port it was taken on, the hosts with addresses and names (ARP, DHCP, mDNS, NetBIOS), spanning tree roots and the gateway, ready to add and put on a map that draws only what the capture shows: the capture point linked to its switch with port and VLAN, the other LLDP/CDP neighbours, the root bridge, and the hosts grouped by VLAN (the file is read as it arrives and not kept).
- **Switching and wireless:** spanning tree root bridge, topology changes and the role of every port (STP, RSTP, Cisco PVST+ per VLAN); on maps the root bridge wears a crown, cable panels show the role and state of each port, blocked links are dashed and the Path tool follows spanning tree, showing the way traffic really takes with the standby path greyed; port security of Cisco, ArubaOS-Switch, Aruba AOS-CX, FortiSwitch (through FortiGate) and MikroTik with alerts on violations and ports shut down; access points of Cisco AireOS / Catalyst 9800, MikroTik CAPsMAN and UniFi controllers, added under their controller on maps.
- **Clock and NTP:** the clock offset of devices (SNMP, CISCO-NTP-MIB), of NTP servers and of agent machines against the console, with alerts above 5 s and 60 s.
- **Checks:** ping, TCP, HTTP(S) with text and certificate expiry, web scenarios (sign in and go through a web application step by step), DNS, SNMP v1/v2c/v3 (interfaces, CPU, memory, disks, temperatures, UPS, printers), MikroTik RouterOS, PostgreSQL, MySQL/MariaDB, JSON APIs (FortiGate and other REST APIs). The VRRP role of a device (master or backup) is read over SNMP and the RouterOS API and shown on its HA group.
- **Configuration backups:** MikroTik RouterOS, Cisco IOS, FortiGate, pfSense, OPNsense or any command over SSH, every night and on demand; each changed version is kept and compared with the one before, so you see what changed (lines that change on every read, like time stamps, are ignored).
- **Watched processes:** for each process name, how many run and their CPU and memory, with alerts when one stops.
- **Hypervisors:** VMware ESXi and vCenter, Proxmox VE, Hyper-V and Docker — hosts, virtual machines and containers, datastores; hypervisor boxes on maps fill with their machines by themselves.
- **Machines without an agent:** Linux over SSH (password or key, host key checked) and Windows over WinRM (WMI, NTLMv2 with encrypted messages over HTTP, or HTTPS) — CPU, memory, swap or page file, the fullest disk and the uptime, watched by the same triggers as the agent.
- **Network path:** traceroute like MTR to any device, every five minutes: each router on the way with its loss and latency, kept for 30 days, each hop over the last day, and when the route changed; from a remote collector it shows the path from the branch office.
- **Agent** for Windows and Linux: CPU, memory, disks, interfaces, services, watched processes, Hyper-V machines, Docker containers, errors from the Windows event logs and the systemd journal — one outbound connection, enrolled with a one-time code, updates itself from the console. MSI for Windows; deb and rpm packages for Linux on amd64 and arm64.
- **Remote collectors:** an agent at a branch office or behind NAT runs the checks of its site, discovers its network and keeps measuring when the internet connection to the console is down; a second collector can take over.
- **Templates and bulk changes:** sets of checks per kind of device, applied to a device, a group or all devices of a kind; change group, SNMP profile, dependency or template of many devices at once.
- **Graphs and dashboards:** years of history (raw, 5-minute and hourly), zoom, graphs you arrange, resize and colour like dashboard panels, and **data sources** — PostgreSQL, MySQL, SQL Server, Prometheus, InfluxDB and JSON — next to WatchZit's own measurements.
- **Syslog and SNMP traps:** received from devices, searchable under Logs together with the event log and journal errors the agents send, with triggers that open problems from them.
- **Traffic flows:** NetFlow v5/v9, IPFIX and sFlow — top talkers, destinations, services and conversations per exporter, with a traffic graph.
- **Sign-in:** local accounts with two-factor sign-in (several authenticator apps, security keys and passkeys per account, recovery codes), Active Directory / LDAP, and single sign-on with OpenID Connect (Entra ID, Google, Okta, Keycloak) or SAML 2.0 (ADFS); roles follow directory groups.
- **Console backup:** daily, encrypted if you like, copied to an SFTP folder; restore from the setup menu or the command line.
- **Alerts:** thresholds, forecasts (a disk that will be full within days, before it is), values unusual for the hour of the week (learned from the last 28 days), dependencies (a router down hides the alarms behind it), maintenance windows, email, Slack, Microsoft Teams, Discord, Telegram, ntfy, PagerDuty, SMS and webhooks; availability reports.
- **Open a device** from the map: its web interface, SSH/PuTTY, RDP, WinBox, VNC, Telnet or your own tools, started on your PC from signed links by the small **MaxZit Launcher** (Windows). The launcher also opens RDP, SSH, WinSCP, WinBox, VNC and Telnet for the [PassZit](https://github.com/Max-Zit/passzit) browser extension, with passwords from the vault.
- **For a central console:** a REST API with an inventory of devices (maker, model, serial number, firmware), configuration changes and port forwards with the secrets masked, and, only when an administrator allows it, a few fixed network actions on MikroTik and Cisco IOS (back up, switch a port, restart, update RouterOS) with a backup first and a safety net on the device. FullZit connects with one click: an administrator allows it, and the two servers exchange the tokens by themselves.
- **Devices your way:** custom fields on devices, and links from a device to the same machine in RMMZit, BackupZit or any other web tool.
- **Secure by default:** HTTPS, two-factor sign-in, roles, allowed networks, brute-force blocking, audit log, encrypted secrets, signed updates, 14 console languages, REST API; a diagnostics zip for support, with passwords and tokens removed.

## Installation

Choose one of six ways. The first one is the fastest.

| Way | Best for | Needs |
|---|---|---|
| **1. Ready-made VM image** (OVA, qcow2, VHDX) | import, start, sign in, in a few minutes | VMware, Proxmox/KVM or Hyper-V; no internet access |
| **2. Appliance ISO** | a new VM or a physical server, unattended | internet access during installation |
| **3. Install script** | an existing Debian, Ubuntu, AlmaLinux or Rocky Linux server | root and internet access |
| **4. Packages by hand** | your own PostgreSQL, configuration management, offline servers | the server package from the release |
| **5. Docker** | Docker hosts and NAS systems | Docker Compose; see what works in a container |
| **6. TrueNAS SCALE** (app catalog) | a TrueNAS SCALE NAS you already run | TrueNAS SCALE with Apps |

**Requirements:** a VM or server with 2 vCPU, 2 GB RAM and a 16 GB or larger disk; the appliance uses a bigger disk by itself. Browsers reach the console on **TCP 8443**, agents on **TCP 8444**.

### Downloads

These links always point to the newest release:

| File | What |
|---|---|
| [watchzit-appliance.ova](https://github.com/Max-Zit/watchzit/releases/latest/download/watchzit-appliance.ova) | VM image for VMware ESXi, Workstation, VirtualBox |
| [watchzit-appliance.qcow2](https://github.com/Max-Zit/watchzit/releases/latest/download/watchzit-appliance.qcow2) | VM image for Proxmox VE and KVM |
| [watchzit-appliance-vhdx.zip](https://github.com/Max-Zit/watchzit/releases/latest/download/watchzit-appliance-vhdx.zip) | VM image for Hyper-V (generation 1) |
| [watchzit-appliance.iso](https://github.com/Max-Zit/watchzit/releases/latest/download/watchzit-appliance.iso) | appliance installer ISO |
| [install.sh](https://github.com/Max-Zit/watchzit/releases/latest/download/install.sh) | install script for an existing Linux server |
| [SHA256SUMS-appliance](https://github.com/Max-Zit/watchzit/releases/latest/download/SHA256SUMS-appliance) | checksums of the images and the ISO |

The server packages (deb, rpm) and the agent installers (MSI, Linux) are on the [release page](https://github.com/Max-Zit/watchzit/releases/latest); every release is signed with the WatchZit release key.

### 1. Ready-made VM image

1. Import the image:
   - **VMware ESXi:** in the Host Client choose *Create / Register VM → Deploy a virtual machine from an OVF or OVA file* and select `watchzit-appliance.ova`. On vCenter use *Deploy OVF Template*.
   - **Proxmox VE:** create a VM without a disk (2 vCPU, 2 GB RAM, VirtIO network). Copy `watchzit-appliance.qcow2` to the node, then run:
     ```
     qm importdisk <vmid> watchzit-appliance.qcow2 local-lvm
     ```
     Attach the imported disk as SCSI, make it the boot disk and enable the QEMU guest agent.
   - **Hyper-V:** unzip `watchzit-appliance-vhdx.zip`. Create a *generation 1* VM with 2 GB RAM and choose the VHDX as its disk.
   - **VirtualBox / VMware Workstation:** *File → Import Appliance* and choose the OVA.
2. Start the VM. Its screen shows **the address of the web console and the setup token**.
3. Open `https://<address>:8443` and continue with [First sign-in](#first-sign-in).

The appliance gets its address by DHCP; set a fixed one in the [setup menu](#the-appliance-setup-menu-and-settings) or later in the console. To give it more space, enlarge the VM disk: the appliance grows its file system at the next start.

### 2. Appliance ISO

1. Create a VM or use a server with 2 vCPU, 2 GB RAM and a 16 GB or larger disk.
2. Boot it from `watchzit-appliance.iso`. After 5 seconds the installation starts by itself:
   - it **erases the first disk**;
   - it installs Debian, PostgreSQL and WatchZit;
   - it takes about 10–20 minutes and needs internet access.
3. After the restart the screen shows the console's address and the setup token, as with the VM image.

### 3. Install script (existing Linux server)

On Debian 12+, Ubuntu 22.04+, AlmaLinux or Rocky Linux 9+ (x86-64), as root:

```
curl -fsSL https://github.com/Max-Zit/watchzit/releases/latest/download/install.sh | sudo sh
```

The script:
- installs PostgreSQL;
- downloads the newest release and checks its signature and checksum;
- installs WatchZit and creates the database with a random password;
- turns on automatic security updates of the operating system;
- opens ports 8443 and 8444 in firewalld or ufw;
- prints the console's address and the setup token.

Options go after `sh -s --`:

| Option | Effect |
|---|---|
| `--version 1.0.0` | install this release instead of the newest |
| `--db postgres://user:pw@host:5432/db` | use an existing PostgreSQL database |
| `--no-auto-updates` | leave the automatic security updates as they are |
| `--source URL` | a mirror or a local folder with the release files |

Running the script again updates WatchZit and keeps the configuration and the data. To read the script first: `curl -fsSLO …/install.sh; less install.sh; sudo sh install.sh`.

### 4. Packages by hand

**Debian / Ubuntu**

```
apt install postgresql
apt install ./watchzit-server_*.deb
```

**AlmaLinux / Rocky Linux**

```
dnf install postgresql-server && postgresql-setup --initdb && systemctl enable --now postgresql
dnf install ./watchzit-server-*.rpm
```

Then create a database and a user for WatchZit, put its address into `/etc/watchzit/server.env` and start the service:

```
sudo -u postgres psql -c "CREATE USER watchzit PASSWORD '<password>'" -c "CREATE DATABASE watchzit OWNER watchzit"
# /etc/watchzit/server.env:  WATCHZIT_DB=postgres://watchzit:<password>@localhost/watchzit
systemctl enable --now watchzit-server
```

On AlmaLinux and Rocky Linux PostgreSQL must accept passwords on 127.0.0.1: change `ident` to `scram-sha-256` in `/var/lib/pgsql/data/pg_hba.conf` and restart PostgreSQL.

### 5. Docker

Every release from 1.7.0 on has an official container image, `ghcr.io/max-zit/watchzit`: tags per version, `latest` for official releases and `testing` for release candidates. It is built in CI from the same signed server package as the appliance, holds only the server (no shell) and runs as an unprivileged user (any user works, for example 568 on TrueNAS, when the data volume belongs to it).

Put [docker-compose.yml](packaging/docker/docker-compose.yml) and [.env.example](packaging/docker/.env.example) into a folder, copy `.env.example` to `.env`, set `DB_PASSWORD`, then:

```
docker compose up -d
docker compose exec watchzit watchzit-server -setup-token
```

Compose starts PostgreSQL 17 and the server with two volumes (the database; the data folder with certificates, the secret key, downloads, logs and console backups). **Updating:** `docker compose pull && docker compose up -d`. The console shows new versions but does not install them in a container. Before a new version changes the database, the server writes a console backup to `backups/` in the data volume.

What works in a container:

| | Usual Docker network (published ports) | Host network (`network_mode: host`) |
|---|---|---|
| Console, agents, ping, SNMP, discovery, web and service checks, maps, capture uploads | yes | yes |
| Network path (traceroute) | yes (needs `NET_RAW`, which Docker gives by default; the Docker gateway shows as the first hop) | yes |
| Syslog, SNMP traps, NetFlow/IPFIX, sFlow | yes, after publishing their UDP ports (lines in the compose file) and switching them on in the console | yes |
| Source address of syslog, traps and flows | the device's own on a usual Docker setup; the Docker gateway's on some (for example without iptables) — then use the host network | the device's own |
| IPv6 devices | only when Docker has an IPv6 network | yes |
| Appliance settings in the console (network, time zone, SSH, OS updates, installing updates) | no — the host and `docker compose pull` take care of them | no |

**Receivers from start options (1.8.0):** instead of switching syslog, traps and flows on in the console, give their addresses to the server: `-syslog-listen :514`, `-trap-listen :162`, `-netflow-listen :2055`, `-sflow-listen :6343` (or `WATCHZIT_SYSLOG_LISTEN`, `WATCHZIT_TRAP_LISTEN`, `WATCHZIT_NETFLOW_LISTEN`, `WATCHZIT_SFLOW_LISTEN`). When any of them is set, they alone decide which receivers run and where (one without an address is off), so the published ports and the receivers cannot drift apart; the console shows those fields as set by the server. In docker-compose.yml: `command: ["-syslog-listen", ":514", "-trap-listen", ":162"]` next to the published ports.


Ping needs no extra rights (Docker allows unprivileged ICMP sockets). The server program carries `NET_RAW` (for the network path) and `NET_BIND_SERVICE` (syslog on 514 and traps on 162 with the host network; on a Docker network low ports need nothing) as permitted file capabilities and raises them itself when the container has them; with `cap_drop: [ALL]` everything else still works. Nothing runs privileged. Tested with Docker 26 (Debian 13), also as user 568 with `no-new-privileges`. The image's base is Google's distroless `static-debian13`, pinned by digest; see [SOURCE-CODE.txt](packaging/docker/SOURCE-CODE.txt).


### 6. TrueNAS SCALE

WatchZit is in the TrueNAS community app catalog: *Apps → Discover Apps*, search for **WatchZit** and install it. Set a database password; the app brings its own PostgreSQL 18 and keeps the console's data and the database in the app's storage. The WatchZit container runs as user and group **568** (*User and Group Configuration*). Ports, all changeable under *Network Configuration* of the app:

| Port | Default | What |
|---|---|---|
| Console Port (TCP) | **30649** | the web console: `https://<TrueNAS address>:30649` |
| Agent Port (TCP) | **30650** | agents and remote collectors connect here |
| Syslog, SNMP Trap, NetFlow / IPFIX and sFlow Port (UDP) | 514, 162, 2055, 6343 — not published | publishing one turns that receiver on, on the same port: the app passes WatchZit's start options `-syslog-listen`, `-trap-listen`, `-netflow-listen` and `-sflow-listen` (1.8.0), and the console shows the receivers as set by the server |

For the first sign-in, open the console and enter the **setup token**; it is in the file `setup-token.txt` in the app's *Data Storage* (readable as root in the TrueNAS shell). Then create the first administrator as under [First sign-in](#first-sign-in). The app gives the container the `NET_RAW` capability for the network path check. Updates come through TrueNAS (*Apps → Update*); the console shows new versions, and the `docker compose` commands it mentions apply only to Docker.


## First sign-in

1. Open `https://<server>:8443`. The browser warns once about the console's own certificate; accept it (later you can install a trusted one, see below).
2. Enter the **setup token** (on the appliance's screen, printed by the install script, in `/var/lib/watchzit/setup-token.txt`, with Docker `docker compose exec watchzit watchzit-server -setup-token`, on TrueNAS in the app's data storage) and create the first administrator.
3. Scan the QR code with an authenticator app — two-factor sign-in is required — and keep the recovery codes.
4. Add devices, or let WatchZit discover a network, and draw your first map.

## The appliance: setup menu and settings

On the VM's own screen sign in as **`wzadmin`** with the first password shown there (every appliance makes its own random one at its first start; it must be changed at once, and until then SSH takes no password for `wzadmin`). A setup menu opens:

| Menu | What |
|---|---|
| Network | DHCP or a fixed address, gateway and DNS; settings that cut the appliance off are undone by themselves |
| Server name | the host name |
| Time zone | e.g. `Europe/Belgrade` (graphs, reports and notifications use it) |
| Console address and setup token | where to open the console |
| Allow the console from all private networks again | when a too narrow allow-list locked you out |
| SSH | on or off, and its port |
| Password of a console user | a new password for e.g. `admin`, and all sign-in blocks lifted |
| Restart / shut down | WatchZit or the whole appliance |

Most of it is also in the web console, for administrators:

- **Settings → Updates and server:** new WatchZit versions (now, or automatically at a chosen hour), installing a release **uploaded as files** on servers without internet access, **operating system updates** (waiting and security updates, install them all, automatic security updates on or off, restart the server), the time zone, the **network of the appliance** (DHCP or fixed address, gateway, DNS, server name) and **SSH** (on or off, port).
- **Settings → Certificate:** the console's own certificate, a certificate you **upload** (PEM, also for an IP address), or one from **Let's Encrypt**, renewed by itself — checked over port 80 or with a DNS record through Cloudflare when the console is not reachable from the internet. Port 80 can also send browsers to HTTPS. Agents keep their own pinned certificate on port 8444.
- **Settings → Network and access:** the console and agent ports and the networks allowed to reach them.

The appliance is Debian with WatchZit, PostgreSQL, automatic security updates, the guest tools of VMware, Proxmox/KVM and Hyper-V, hardened SSH (no root sign-in, no forwarding, strong ciphers), hardened kernel settings, and no answers to ICMP timestamp requests; each release image is checked with Trivy, Lynis, testssl.sh and Nuclei (see [SECURITY.md](SECURITY.md)). The source code of its Debian packages is listed in `/usr/share/doc/watchzit/SOURCE-CODE.txt`.

## Agents

The agent is optional: it reports what the network cannot see — CPU, memory, disks, interfaces and services of Windows and Linux computers. Under **Agents** create an enrollment code, then:

- **Windows:** `msiexec /i watchzit-agent-x64.msi ENROLLCODE="WZ1-…" /qn`
- **Linux:** the Agents page shows a command that downloads the agent from your server, checks it and installs it as the `watchzit-agent` service.

The code holds the server's address and the fingerprint of its agent certificate, so an agent talks only to your server.

## Updates

WatchZit checks for new releases itself and shows them under **Settings → Updates and server**. Administrators also see a notice at the top of every console page while a newer version is available (× hides it for 5 days). The console asks the update source every six hours (after a restart only once six hours have passed) and sends nothing but the download request. Only releases signed with the WatchZit release key are installed. Before installing, the server backs up its database and program; if the new version does not start, it goes back to the old one by itself. In a container, update with `docker compose pull && docker compose up -d` (see [Docker](#5-docker)); on TrueNAS SCALE through *Apps → Update*.

## Requirements and ports

| Part | Supported |
|---|---|
| Server | Debian 12+, Ubuntu 22.04+, AlmaLinux / Rocky Linux 9+ (x86-64), PostgreSQL 13+; or the appliance; or the container image (Docker, x86-64); or the TrueNAS SCALE app |
| Hypervisors for the appliance | VMware ESXi 6.7+ and Workstation, Proxmox VE / KVM, Hyper-V (generation 1), VirtualBox |
| Agent | Windows 10/11 and Windows Server (x86-64); Linux x86-64 and arm64 with systemd |
| Browsers | current Chrome, Edge, Firefox, Safari |

| Port | Direction | What |
|---|---|---|
| TCP 8443 | browsers → server | web console (can be changed; 443 with a trusted certificate) |
| TCP 8444 | agents → server | agent endpoint |
| TCP 80 | browsers, Let's Encrypt → server | optional: redirect to HTTPS and the Let's Encrypt check |
| ICMP, UDP 161, TCP … | server → devices | the checks you set up (ping, SNMP, HTTP, databases …) |
| UDP 514, UDP 162 | devices → server | optional: syslog messages and SNMP traps |
| UDP 2055, UDP 6343 | routers, switches → server | optional: NetFlow v5/v9 and IPFIX (2055), sFlow (6343) |
| TCP 22 | admins → appliance | optional SSH |

## Documentation, support, license

- The **user guide** is built into the console (*User guide* in the menu) with a search; the console and the guide are in 14 languages.
- Questions and ideas: [Discussions](https://github.com/Max-Zit/watchzit/discussions). Bugs: [Issues](https://github.com/Max-Zit/watchzit/issues). Security reports: see [SECURITY.md](SECURITY.md).
- [MaxZit](https://maxzit.com) offers optional [commercial support](https://watchzit.com/support/).

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE). Third-party components and their licenses: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

WatchZit is original code by MaxZit; it uses only libraries under permissive licenses (MIT, BSD, ISC, Apache-2.0, MPL-2.0), listed with their notices in THIRD_PARTY_LICENSES.md, which also ships in every package and installer and is shown in the console (*Licenses*, at the bottom of the menu). The device pictures are drawn by WatchZit's own generator (`tools/devicons`); product names, logos and model names belong to their owners and only name the devices they stand for — WatchZit is not affiliated with or endorsed by those manufacturers.
