---
phase: "recon→exploit"
name: pt-network-services
description: Port-by-port network service enumeration and exploitation lookup: services, default ports, quick commands and post-foothold checks.
---

# pt-network-services — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-services.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Network Services Index (by port)

Paths relative to `references/hacktricks/network-services-pentesting/`.
Web (80/443) is not here — use `ht-web.md`.

Every page follows the same shape: **Basic Information → Enumeration → Attacks → Shodan dork → HackTricks
Automatic Commands**. After an nmap sweep, open the page for each open port before hand-rolling checks.

## Quick lookup

| Port(s) | Service | Page |
|---------|---------|------|
| 7 | Echo | `7-tcp-udp-pentesting-echo.md` |
| 21 | FTP | `pentesting-ftp/README.md` (+ `ftp-bounce-attack.md`, `ftp-bounce-download-2oftp-file.md`) |
| 22 | SSH/SFTP | `pentesting-ssh.md` — brute force, key checks, SSH-MitM, config misconfig, 2024 pre-auth RCEs, auth state-machine bypass |
| 23 | Telnet | `pentesting-telnet.md` |
| 25,465,587 | SMTP | `pentesting-smtp/README.md` (user enum, DSN, spoofing, SEG bypass) · `smtp-commands.md` · `smtp-smuggling.md` |
| 43 | WHOIS | `43-pentesting-whois.md` |
| 49 | TACACS+ | `49-pentesting-tacacs+.md` — key interception, legacy manipulation |
| 53 | DNS | `pentesting-dns.md` — AXFR, enum, post-exploitation |
| 69/udp | TFTP | `69-udp-tftp.md` |
| 79 | Finger | `pentesting-finger.md` — command exec, finger bounce |
| 88 | Kerberos | `pentesting-kerberos-88/README.md` · `harvesting-tickets-from-linux.md` · `harvesting-tickets-from-windows.md` |
| 110,995 | POP3 | `pentesting-pop.md` |
| 111 | Portmapper/rpcbind | `pentesting-rpcbind.md` — NFS/NIS pivot, filtered-port bypass |
| 113 | Ident | `113-pentesting-ident.md` |
| 123/udp | NTP | `pentesting-ntp.md` |
| 135,593 | MSRPC | `135-pentesting-msrpc.md` — interface enumeration + fuzzing |
| 137,138,139 | NetBIOS | `137-138-139-pentesting-netbios.md` |
| 139,445 | SMB | `pentesting-smb/README.md` — share/registry enum, exec methods, relay, SMB-trap, NTLM theft · `rpcclient-enumeration.md` · `ksmbd-attack-surface-and-fuzzing-syzkaller.md` |
| 143,993 | IMAP | `pentesting-imap.md` |
| 161,162/udp | SNMP | `pentesting-snmp/README.md` (community brute force, enum, value writes) · `snmp-rce.md` · `cisco-snmp.md` |
| 194,6667 | IRC | `pentesting-irc.md` |
| 264 | Check Point FW-1 | `pentesting-264-check-point-firewall-1.md` |
| 389,636,3268,3269 | LDAP | `pentesting-ldap.md` — anonymous bind, cleartext sniffing, write ops, Kerberos auth |
| 500/udp | IPsec/IKE | `ipsec-ike-vpn-pentesting.md` — transform enum, group-ID/PSK cracking, XAuth, IKEv2 bugs |
| 502 | Modbus | `pentesting-modbus.md` — function codes, scapy crafting |
| 512,513,514 | rexec/rlogin/rsh | `512-pentesting-rexec.md` · `pentesting-rlogin.md` · `pentesting-rsh.md` |
| 515 | LPD | `515-pentesting-line-printer-daemon-lpd.md` |
| 548 | AFP | `584-pentesting-afp.md` |
| 554,8554 | RTSP | `554-8554-pentesting-rtsp.md` |
| 623/udp | IPMI/BMC | `623-udp-ipmi.md` — hash dump, host access via BMC, BMC backdoors |
| 631 | IPP | `pentesting-631-internet-printing-protocol-ipp.md` |
| 700 | EPP (registrar) | `700-pentesting-epp.md` — domain/TLD hijack attack path |
| 873 | rsync | `873-pentesting-rsync.md` |
| 1026 | rusersd | `1026-pentesting-rusersd.md` |
| 1080 | SOCKS | `1080-pentesting-socks.md` |
| 1098,1099,1050 | Java RMI | `1099-pentesting-java-rmi.md` — enum, method brute force, known interfaces |
| 1414 | IBM MQ | `1414-pentesting-ibmmq.md` |
| 1433 | MSSQL | `pentesting-mssql-microsoft-sql-server/README.md` — enum, privesc, linked servers, persistence, local privesc · `types-of-mssql-users.md` |
| 1521,1522-1529 | Oracle TNS | `1521-1522-1529-pentesting-oracle-listener.md` |
| 1723 | PPTP | `1723-pentesting-pptp.md` |
| 1883 | MQTT | `1883-pentesting-mqtt-mosquitto.md` — topic ACL abuse, Sparkplug B, MQTT-over-WS |
| 2049 | NFS | `nfs-service-pentesting.md` — exports, no_root_squash privesc |
| 2301 | HP Insight Manager | `pentesting-compaq-hp-insight-manager.md` |
| 2375,2376 | Docker API | `2375-pentesting-docker.md` |
| 3128 | Squid | `3128-pentesting-squid.md` |
| 3260 | iSCSI | `3260-pentesting-iscsi.md` |
| 3299 | SAProuter | `3299-pentesting-saprouter.md` |
| 3306 | MySQL | `pentesting-mysql.md` — FILE priv read/write, privesc, arbitrary client read |
| 3389 | RDP | `pentesting-rdp.md` |
| 3632 | distcc | `3632-pentesting-distcc.md` |
| 3690 | SVN | `3690-pentesting-subversion-svn-server.md` |
| 3702/udp | WS-Discovery | `3702-udp-pentesting-ws-discovery.md` |
| 4222 | NATS/JetStream | `4222-pentesting-nats.md` |
| 4369 | Erlang epmd | `4369-pentesting-erlang-port-mapper-daemon-epmd.md` — cookie RCE |
| 4786 | Cisco Smart Install | `4786-cisco-smart-install.md` |
| 4840 | OPC UA | `4840-pentesting-opc-ua.md` |
| 5000 | Docker registry | `5000-pentesting-docker-registry.md` |
| 5353/udp | mDNS/DNS-SD | `5353-udp-multicast-dns-mdns.md` — enumeration, spoofing/MitM |
| 5432,5433 | PostgreSQL | `pentesting-postgresql.md` — privilege enum, file read/write, RCE paths |
| 5439 | Redshift | `5439-pentesting-redshift.md` |
| 5555 | Android ADB | `5555-android-debug-bridge.md` |
| 5601 | Kibana | `5601-pentesting-kibana.md` |
| 5671,5672 | AMQP/RabbitMQ | `5671-5672-pentesting-amqp.md` · mgmt UI `15672-pentesting-rabbitmq-management.md` |
| 5800,5900 | VNC | `pentesting-vnc.md` |
| 5984,6984 | CouchDB | `5984-pentesting-couchdb.md` — CVE-2017-12635 privesc, RCE |
| 5985,5986 | WinRM / OMI | `5985-5986-pentesting-winrm.md` · `5985-5986-pentesting-omi.md` |
| 6000 | X11 | `6000-pentesting-x11.md` — keylogging, screenshots, input injection, shell |
| 6379 | Redis | `6379-pentesting-redis.md` — RCE paths, SSRF-to-Redis |
| 8009 | AJP | `8009-pentesting-apache-jserv-protocol-ajp.md` — Ghostcat, attribute abuse, HTTP→AJP desync |
| 8086 | InfluxDB | `8086-pentesting-influxdb.md` |
| 8089 | Splunkd | `8089-splunkd.md` — RCE |
| 8333 | Bitcoin | `8333-18333-38333-18444-pentesting-bitcoin.md` |
| 9000 | FastCGI | `9000-pentesting-fastcgi.md` — RCE |
| 9001 | HSQLDB | `9001-pentesting-hsqldb.md` |
| 9042,9160 | Cassandra | `cassandra.md` |
| 9100 | PJL printers | `9100-pjl.md` |
| 9200 | Elasticsearch | `9200-pentesting-elasticsearch.md` |
| 10000 | NDMP | `10000-network-data-management-protocol-ndmp.md` |
| 11211 | memcached | `11211-memcache/README.md` · `11211-memcache/memcache-commands.md` |
| 12346/udp | Cisco SD-WAN control plane | `12346-udp-pentesting-cisco-sd-wan-control-plane.md` |
| 15672 | RabbitMQ management | `15672-pentesting-rabbitmq-management.md` |
| 24007-24009,49152 | GlusterFS | `24007-24008-24009-49152-pentesting-glusterfs.md` |
| 27017,27018 | MongoDB | `27017-27018-mongodb.md` — ObjectId prediction, MongoBleed |
| 32100/udp | PPPP P2P cameras | `32100-udp-pentesting-pppp-cs2-p2p-cameras.md` |
| 44134 | Tiller/Helm | `44134-pentesting-tiller-helm.md` |
| 44818 | EtherNet/IP | `44818-ethernetip.md` |
| 47808/udp | BACnet | `47808-udp-bacnet.md` |
| 50030-50090 | Hadoop | `50030-50060-50070-50075-50090-pentesting-hadoop.md` — WebHDFS abuse, YARN unauth RCE |

## Non-port-indexed

| Page | Contents |
|------|----------|
| `pentesting-sap.md` | SAP discovery, web interface, config parameters, attack tooling |
| `pentesting-voip/README.md` | SIP enumeration, VoIP attacks, SIPDigestLeak |
| `pentesting-voip/basic-voip-protocols/README.md`, `sip-session-initiation-protocol.md` | Protocol reference for crafting |
| `pentesting-jdwp-java-debug-wire-protocol.md` | JDWP → RCE |
| `pentesting-remote-gdbserver.md` | gdbserver → RCE |
| `pentesting-iso-8583-payment-sockets.md` | Payment socket reconstruction and testing |

## After you land a backend

- MSSQL from a web SQLi → also read `ht-windows-ad.md` (`abusing-ad-mssql.md`) for domain pivot.
- Redis/Memcached/Mongo reachable via SSRF → the SSRF page in `ht-web.md` plus the service page here.
- Any shell → `ht-linux-containers.md` or `ht-windows-ad.md` for privesc; `ht-recon-network.md` for tunneling.

