# Study Material for Interview

> **Active Directory, Windows Server, DNS, DHCP and replication: concise interview revision notes.**

## Table of Contents

1. [Active Directory Domain Services (AD DS)](#1-active-directory-domain-services-ad-ds)
2. [Active Directory (AD)](#2-active-directory-ad)
3. [Group Policy (GPO)](#3-group-policy-gpo)
4. [AD Replication](#4-ad-replication)
5. [Global Catalog (GC) Server](#5-global-catalog-gc-server)
6. [Secure Channel](#6-secure-channel)
7. [Service Accounts](#7-service-accounts)
8. [DNS](#8-dns-domain-name-system)
9. [DHCP](#9-dhcp-dynamic-host-configuration-protocol)
10. [Netlogon Service](#10-netlogon-service)
11. [Domain Controller (DC)](#11-domain-controller-dc)
12. [FSMO Roles](#12-fsmo-roles)
13. [Metadata Cleanup](#13-metadata-cleanup)
14. [DC Promotion](#14-dc-promotion)
15. [DC Demotion](#15-dc-demotion)
16. [NSLOOKUP](#16-nslookup-name-server-lookup)
17. [AD Sites and Services](#17-ad-sites-and-services)
18. [Types, Models and Topologies of AD Replication](#18-types-models-and-topologies-of-ad-replication)
19. [ISTG](#19-istg-inter-site-topology-generator)
20. [AD Replication Ports](#20-ad-replication-ports)
21. [NTFRS](#21-ntfrs-nt-file-replication-service)
22. [DFSR](#22-dfsr-distributed-file-system-replication)

---

## 1. Active Directory Domain Services (AD DS)

**Definition:** A Microsoft service that centrally manages AD objects, such as users, computers and groups, and helps users securely log in and access company resources.

### Backend Mechanism / Process
- **DNS:** Helps computers locate a Domain Controller (DC).
- **Authentication (Kerberos/NTLM):** DCs verify credentials during domain authentication.
- **LDAP:** Queries and manages AD objects.
- **Authorization:** Group memberships and permissions determine resource access.
- **Group Policy (GPO):** Applies security and configuration settings.
- **AD Replication:** Synchronizes changes between DCs.

**In short:** AD DS combines DNS, authentication, LDAP, Group Policy and replication to manage identities and access.

---

## 2. Active Directory (AD)

**Definition:** A Microsoft directory service that centrally stores, organizes and manages objects such as users, computers, groups and printers.

### Backend Mechanism / Process
- **NTDS.dit:** Database storing directory objects and attributes.
- **Domain Controller (DC):** Hosts and manages the directory database.
- **LDAP:** Searches, retrieves and modifies directory objects.
- **DNS:** Locates DCs and AD services.
- **AD Replication:** Synchronizes directory changes between DCs.

**In short:** AD organizes directory objects using NTDS.dit, DCs, LDAP, DNS and replication.

---

## 3. Group Policy (GPO)

**Definition:** A Windows feature that centrally manages security settings, configurations and restrictions for domain users and computers.

### Backend Mechanism / Process
- **GPMC:** Creates, configures and manages GPOs.
- **SYSVOL:** Stores policy files and settings on DCs.
- **Active Directory:** Stores GPO metadata and links to sites, domains and OUs.
- **Group Policy Client:** Retrieves and processes applicable policies.
- **LSDOU:** Local → Site → Domain → OU processing order (subject to inheritance, enforcement and filtering).
- **Refresh:** Typically every 90 minutes plus up to 30 minutes of random offset for domain member clients.
- **GPUpdate:** Manually triggers policy refresh.

**In short:** GPOs centrally deliver Windows configuration through AD and SYSVOL during startup, sign-in and periodic refresh.

---

## 4. AD Replication

**Definition:** Automatically synchronizes Active Directory data and changes between DCs to maintain consistency.

### Backend Mechanism / Process
- **Multi-Master Replication:** Any writable DC can accept most directory changes.
- **KCC:** Automatically creates and maintains replication connections.
- **RPC:** Primary transport for AD database replication.
- **USN Change Tracking:** Identifies changes needing replication.
- **Intrasite Replication:** Synchronizes DCs within a site, usually quickly via change notification.
- **Intersite Replication:** Synchronizes DCs across sites according to site-link configuration.
- **Repadmin:** Monitors, troubleshoots and triggers replication.

### Useful Commands
- `repadmin /replsummary` – Replication health summary.
- `repadmin /showrepl` – Replication status per DC.
- `repadmin /syncall /AdeP` – Initiates replication across applicable DCs.

**In short:** AD replication uses RPC, KCC and change tracking to keep DC directory data synchronized.

---

## 5. Global Catalog (GC) Server

**Definition:** A DC that stores a full copy of objects from its own domain and a partial copy of objects from other domains in the forest, supporting searches and logins.

### Backend Mechanism / Process
- **Partial Attribute Set (PAS):** Selected attributes from all forest domains.
- **GC LDAP Ports:** TCP 3268 (GC LDAP) and 3269 (GC LDAP over TLS/SSL).
- **DNS:** SRV records help locate GC servers.
- **Universal Group Membership:** Helps determine universal group membership during logon.
- **AD Replication:** Updates GC information from other domains.
- **GC Configuration:** Enabled through Active Directory Sites and Services.

### Useful Commands
- `nltest /dsgetdc:domain.com /GC` – Locates a GC server.
- `Get-ADForest | Select-Object -ExpandProperty GlobalCatalogs` – Lists GC servers.

**In short:** A GC provides forest-wide searchable directory information and supports authentication.

---

## 6. Secure Channel

**Definition:** A trusted, authenticated connection between a domain-joined computer and a DC used for secure domain communication.

### Backend Mechanism / Process
- **Computer Account:** Each joined computer has an AD account, typically ending in `$`.
- **Machine Account Password:** Shared secret maintained by the computer and domain.
- **Netlogon:** Establishes and maintains the secure channel.
- **Password Rotation:** Computer account passwords change every 30 days by default.
- **Authentication:** Verifies the computer's domain identity.
- **Trust Failure:** Password mismatches can cause secure-channel errors.

### Useful Commands
- `Test-ComputerSecureChannel` – Tests trust (on domain member computers).
- `Test-ComputerSecureChannel -Repair -Credential (Get-Credential)` – Attempts repair.
- `nltest /sc_verify:domain.com` – Verifies the secure channel.
- `nltest /sc_query:domain.com` – Shows secure-channel status.

**In short:** Netlogon and machine-account credentials maintain trust between a computer and its domain.

---

## 7. Service Accounts

**Definition:** Dedicated identities for running applications, Windows services and automated tasks without interactive user sign-in.

### Backend Mechanism / Process
- **Creation:** Accounts may be local or in AD.
- **Authentication:** Services authenticate using their configured identity.
- **Authorization:** Access follows granted permissions.
- **Service Configuration:** Services and scheduled tasks run under the account.
- **Password Management:** Traditional account passwords need management; managed accounts automate it.
- **gMSA:** AD manages and rotates passwords for supported services.

### Useful Commands
- `Get-ADServiceAccount -Filter *` – Lists managed service accounts.
- `Get-Service` – Lists Windows services.
- `Test-ADServiceAccount -Identity svc_app$` – Tests managed account usability on a host.

**In short:** Service accounts provide dedicated identities and least-privilege access for background workloads.

---

## 8. DNS (Domain Name System)

**Definition:** Translates domain names into IP addresses so computers can locate and communicate with resources.

### Backend Mechanism / Process
- **DNS Query:** Client requests a DNS record.
- **Resolver:** Checks cache and queries DNS servers.
- **Forward Lookup:** Name → IP address.
- **Reverse Lookup:** IP address → name (PTR record).
- **Records:** A, AAAA, CNAME, MX, PTR and SRV.
- **Zones:** Organize DNS records.
- **AD Integration:** SRV records help clients locate DCs.
- **Ports:** UDP/TCP 53.

### Useful Commands
- `nslookup domain.com` – Resolves a domain name.
- `ipconfig /displaydns` – Displays DNS cache.
- `ipconfig /flushdns` – Clears DNS cache.
- `ipconfig /registerdns` – Initiates DNS registration.
- `nslookup -type=SRV _ldap._tcp.dc._msdcs.domain.com` – Finds DC locator records.

**In short:** DNS enables name resolution and helps Active Directory clients discover DCs and services.

---

## 9. DHCP (Dynamic Host Configuration Protocol)

**Definition:** Automatically assigns IP addresses and network settings such as subnet masks, gateways and DNS servers.

### Backend Mechanism / Process
- **Discover:** Client seeks DHCP servers.
- **Offer:** Server offers an IP configuration.
- **Request:** Client requests an offered lease.
- **ACK:** Server confirms the lease.
- **Scope:** Defines allocatable address ranges.
- **Reservation:** Associates a specific address with a client identifier/MAC address.
- **Lease:** Time-limited IP assignment, renewable by the client.
- **Options:** 006 DNS servers, 003 router, 015 DNS domain name.
- **Ports:** UDP 67 (server) and UDP 68 (client).

### Useful Commands
- `ipconfig /all` – Shows IP and DHCP settings.
- `ipconfig /release` – Releases DHCP address.
- `ipconfig /renew` – Requests/renews a lease.
- `Get-DhcpServerv4Scope` – Lists IPv4 scopes.
- `Get-DhcpServerv4Lease -ScopeId 192.168.1.0` – Lists leases in a scope.

**In short:** DHCP uses DORA (Discover, Offer, Request, Acknowledge) to automate network configuration.

---

## 10. Netlogon Service

**Definition:** A Windows service that supports DC discovery, secure channels and domain authentication.

### Backend Mechanism / Process
- **DC Locator:** Uses DNS SRV records and DC discovery mechanisms.
- **Secure Channel:** Maintains computer-to-domain trust.
- **Machine Account Password:** Authenticates the computer.
- **User Authentication:** Supports NTLM pass-through authentication.
- **Password Management:** Helps rotate machine-account passwords (30-day default).
- **DNS Registration:** On DCs, registers service locator records.
- **Netlogon Protocol:** Uses MS-NRPC.

### Useful Commands
- `sc query netlogon` – Checks service status (Command Prompt).
- `nltest /dsgetdc:domain.com` – Finds a DC.
- `nltest /sc_verify:domain.com` – Verifies trust.
- `nltest /sc_query:domain.com` – Shows trust status.
- `net stop netlogon` – Stops service (use caution).
- `net start netlogon` – Starts service.

**In short:** Netlogon supports DC discovery, secure channels and domain authentication.

---

## 11. Domain Controller (DC)

**Definition:** A Windows Server running AD DS to manage domain objects, authenticate identities and support domain resource access.

### Backend Mechanism / Process
- **AD DS:** Manages directory objects.
- **NTDS.dit:** Stores AD data.
- **DNS:** Locates DCs through SRV records.
- **Kerberos/NTLM:** Supports authentication.
- **LDAP:** Queries and modifies directory objects.
- **Group Policy:** Provides centralized policy infrastructure.
- **Netlogon:** Maintains secure channels.
- **AD Replication:** Synchronizes directory data.
- **SYSVOL:** Hosts GPO files and logon scripts.

### Useful Commands
- `nltest /dsgetdc:domain.com` – Finds a DC.
- `dcdiag /v` – DC diagnostics.
- `repadmin /replsummary` – Replication health.
- `netdom query dc` – Lists DCs.
- `Get-ADDomainController -Filter *` – Lists DCs in PowerShell.

**In short:** A DC provides central directory, authentication and policy services, with replication for consistency.

---

## 12. FSMO Roles

**Definition:** Five single-master Active Directory roles assigned to DCs to coordinate operations that must have one designated role holder.

### Backend Mechanism / Process
- **Schema Master:** Controls AD schema updates.
- **Domain Naming Master:** Controls addition/removal of forest domains.
- **RID Master:** Allocates RID pools for unique security identifiers.
- **PDC Emulator:** Coordinates password updates, time hierarchy and certain account/policy operations.
- **Infrastructure Master:** Updates references to objects in other domains; minimal work in a single-domain forest.

### Role Distribution
- **Forest-wide (2):** Schema Master, Domain Naming Master.
- **Per-domain (3):** RID Master, PDC Emulator, Infrastructure Master.

### Useful Commands
- `netdom query fsmo` – Shows role holders.
- `Get-ADForest | Select-Object SchemaMaster, DomainNamingMaster` – Forest roles.
- `Get-ADDomain | Select-Object RIDMaster, PDCEmulator, InfrastructureMaster` – Domain roles.
- `Move-ADDirectoryServerOperationMasterRole` – PowerShell cmdlet to transfer or seize roles (requires parameters).

**In short:** FSMO roles coordinate five critical operations and prevent conflicting changes.

---

## 13. Metadata Cleanup

**Definition:** Removes obsolete DC metadata after a DC is permanently lost or removed without normal demotion.

### Backend Mechanism / Process
- **Failed DC:** Confirm it will not return to service.
- **AD Metadata:** Remove stale DC directory objects.
- **NTDS Settings:** Remove obsolete replication configuration.
- **DNS Cleanup:** Remove stale DC DNS records.
- **FSMO Roles:** Seize any stranded roles to a healthy DC if needed.
- **AD Replication:** Propagates cleanup to remaining DCs.

### Useful Commands
- `ntdsutil` – Manual metadata cleanup.
- `repadmin /replsummary` – Replication health.
- `netdom query fsmo` – FSMO role holders.
- `dcdiag /v` – DC health checks.

**In short:** Metadata cleanup removes references to permanently retired DCs and prevents stale replication configuration. **Do not bring a cleaned-up DC back online as a DC.**

---

## 14. DC Promotion

**Definition:** Converts Windows Server into a DC by installing and configuring AD DS.

### Backend Mechanism / Process
- **AD DS Installation:** Installs server role.
- **Domain Configuration:** Creates a new forest/domain or adds a DC to an existing domain.
- **NTDS.dit:** Initializes directory database.
- **DNS Configuration:** Configures domain DNS services/integration as needed.
- **SYSVOL:** Prepares GPO and logon script share.
- **AD Replication:** Initial synchronization when adding a DC.
- **Restart:** Completes promotion.

### Useful Commands
- `Install-WindowsFeature AD-Domain-Services -IncludeManagementTools` – Installs AD DS role.
- `Install-ADDSDomainController` – Promotes an additional DC (requires appropriate parameters).
- `dcdiag /v` – Checks DC health.

**In short:** DC promotion configures a Windows Server to provide domain directory and authentication services.

---

## 15. DC Demotion

**Definition:** Removes DC functionality and returns a server to member-server or standalone-server status, depending on the scenario.

### Backend Mechanism / Process
- **Role Verification:** Check dependencies and FSMO placement.
- **FSMO Transfer:** Transfer roles if the DC holds any.
- **AD DS Removal:** Removes DC functionality.
- **AD Metadata:** Normal demotion removes DC-specific metadata.
- **DNS Cleanup:** Verify obsolete records are removed.
- **Replication Cleanup:** Removes DC replication connections.
- **Restart:** Completes demotion.

### Useful Commands
- `Uninstall-ADDSDomainController` – Starts demotion (requires appropriate parameters).
- `netdom query fsmo` – Checks FSMO roles.
- `repadmin /replsummary` – Checks replication.
- `dcdiag /v` – Checks remaining DCs.

**In short:** Proper demotion safely removes a DC while preserving domain health.

---

## 16. NSLOOKUP (Name Server Lookup)

**Definition:** Command-line utility for querying DNS servers and verifying DNS records.

### Backend Mechanism / Process
- **DNS Query:** Requests records from DNS servers.
- **Forward Lookup:** Resolves names to IPs.
- **Reverse Lookup:** Resolves IPs to PTR names.
- **Records:** A, AAAA, MX, CNAME, NS, SRV and more.
- **DNS Server:** Uses default or specified server.
- **Troubleshooting:** Checks missing or incorrect DNS records.
- **Ports:** UDP 53, TCP 53 when needed.

### Useful Commands
- `nslookup domain.com` – Looks up IP address.
- `nslookup 192.168.1.10` – Reverse lookup.
- `nslookup -type=MX domain.com` – Mail exchangers.
- `nslookup -type=NS domain.com` – Name servers.
- `nslookup -type=SRV _ldap._tcp.dc._msdcs.domain.com` – DC records.
- `nslookup domain.com 8.8.8.8` – Queries specified DNS server.

**In short:** NSLOOKUP checks DNS resolution and helps troubleshoot AD service discovery.

---

## 17. AD Sites and Services

**Definition:** Management console for AD sites, subnets, DC placement and replication across network locations.

### Backend Mechanism / Process
- **AD Sites:** Represent network locations with good internal connectivity.
- **Subnets:** Map IP ranges to sites for DC selection.
- **Site Links:** Define intersite paths, costs, schedules and intervals.
- **KCC:** Creates replication connection objects.
- **Intrasite Replication:** Replicates within a site.
- **Intersite Replication:** Replicates across sites.
- **NTDS Settings:** Contains DC replication connection objects.
- **Global Catalog:** GC role can be enabled/disabled for a DC.

### Useful Commands
- `dssite.msc` – Opens AD Sites and Services.
- `repadmin /replsummary` – Replication summary.
- `repadmin /showrepl` – DC replication status.
- `nltest /dsgetsite` – Shows client site.
- `Get-ADReplicationSite -Filter *` – Lists sites.

**In short:** Sites and Services aligns DC discovery and replication with network topology.

---

## 18. Types, Models and Topologies of AD Replication

**Definition:** Replication types describe where changes flow; models describe where writes occur; topologies describe connection patterns.

### Types of AD Replication
- **Intra-Site:** Between DCs within one site, generally change-notification driven.
- **Inter-Site:** Between DCs in different sites, governed by site links and schedules.

### AD Replication Model
- **Multi-Master:** Most AD updates can occur on any writable DC.
- **FSMO (Single-Master Operations):** Specific operations require designated role holders.

### Replication Topology Patterns
- **Ring:** Ring-like DC connections with alternative paths; KCC commonly builds a fault-tolerant intrasite topology.
- **Hub-and-Spoke:** Central hub site connects branch sites.
- **Full Mesh:** Every node has direct connections to every other node; not required by AD.

### Backend Mechanism / Process
- **KCC:** Builds replication connections.
- **ISTG:** Coordinates intersite topology within a site.
- **Site Links:** Define intersite paths, costs and schedules.
- **RPC:** Carries AD replication traffic.
- **USN:** Tracks changes.
- **Change Notification:** Initiates prompt replication, mainly within sites.

### Useful Commands
- `repadmin /replsummary` – Health summary.
- `repadmin /showrepl` – Partners and status.
- `repadmin /showconn` – Connection objects.
- `repadmin /kcc` – Recalculates topology.
- `repadmin /syncall /AdeP` – Initiates synchronization.

**Important:** Ring, hub-and-spoke and full mesh are **topology patterns**, not separate AD replication types. KCC normally builds the connection topology automatically.

**In short:** AD uses intrasite/intersite replication with a multi-master model and KCC-managed connections.

---

## 19. ISTG (Inter-Site Topology Generator)

**Definition:** A KCC function on a designated DC in each site that generates intersite replication topology.

### Backend Mechanism / Process
- **ISTG Selection:** One DC per site is designated ISTG.
- **Topology Generation:** Creates intersite connection objects.
- **Site Links:** Considers link costs, schedules and intervals.
- **Bridgehead Servers:** Selects DCs to exchange data between sites.
- **KCC:** ISTG operates as part of KCC.
- **Topology Updates:** Recalculates when topology changes.

### Useful Commands
- `repadmin /istg` – Displays ISTG information.
- `repadmin /showrepl` – Shows partners and status.
- `repadmin /showconn` – Shows connections.
- `repadmin /kcc` – Triggers topology recalculation.

**In short:** ISTG selects intersite replication paths and bridgehead connections to synchronize AD sites efficiently.

---

## 20. AD Replication Ports

**Definition:** Network ports used for AD database replication and supporting DC services.

### Backend Mechanism / Process
- **TCP 135 (RPC Endpoint Mapper):** Locates RPC service endpoints.
- **TCP 49152–65535 (Dynamic RPC):** Default dynamic RPC range on modern Windows Server; actual ports may be configured differently.
- **TCP/UDP 389 (LDAP):** Directory access.
- **TCP/UDP 88 (Kerberos):** Authentication.
- **TCP/UDP 53 (DNS):** Name and DC resolution.
- **TCP 445 (SMB):** SYSVOL file access and related operations.
- **TCP 5722 (DFSR):** Commonly used for DFSR on supported/configured systems; DFSR may use dynamic RPC instead, depending on OS and configuration.
- **TCP 3268/3269 (GC):** Global Catalog queries.

### Useful Commands
- `Test-NetConnection DC01 -Port 135` – Tests RPC mapper.
- `Test-NetConnection DC01 -Port 389` – Tests LDAP.
- `Test-NetConnection DC01 -Port 445` – Tests SMB.
- `repadmin /replsummary` – Checks AD replication.
- `repadmin /showrepl` – Shows replication errors.

### Important Notes
- **AD database replication:** Primarily TCP 135 plus RPC endpoint ports.
- **SYSVOL replication:** DFSR is separate from NTDS database replication.
- **Other ports:** DNS, LDAP, Kerberos, SMB and GC support AD services, but are not all direct NTDS replication ports.

**In short:** AD database replication relies primarily on RPC; DFSR handles SYSVOL file replication.

---

## 21. NTFRS (NT File Replication Service)

**Definition:** Legacy Windows service formerly used to replicate SYSVOL Group Policy files and logon scripts between DCs.

### Backend Mechanism / Process
- **SYSVOL Replication:** Synchronizes policy files and scripts.
- **Multi-Master:** Supports changes on multiple DCs.
- **USN Journal:** Detects NTFS file changes.
- **RPC:** Transfers replicated files.
- **Staging Folder:** Prepares files for replication.
- **DFSR:** Modern replacement for NTFRS.

### Useful Commands
- `ntfrsutl ds` – Shows FRS configuration (legacy systems).
- `sc query ntfrs` – Checks FRS service (legacy systems).
- `dfsrmig /getglobalstate` – Checks SYSVOL migration state.

**In short:** NTFRS was the legacy SYSVOL replication engine and has been superseded by DFSR.

---

## 22. DFSR (Distributed File System Replication)

**Definition:** Windows service that efficiently replicates SYSVOL files, Group Policy content and logon scripts between DCs.

### Backend Mechanism / Process
- **SYSVOL Replication:** Synchronizes GPO files and scripts.
- **Multi-Master:** Supports changes on multiple replication members.
- **RDC:** Remote Differential Compression can transfer changed portions of files to reduce bandwidth.
- **USN Journal:** Detects changed files.
- **RPC:** Carries replication traffic.
- **Staging Folder:** Prepares data for transfer.
- **AD Integration:** Stores replication configuration in AD.

### Useful Commands
- `dfsrdiag replicationstate` – Displays active replication operations.
- `dfsrdiag backlog` – Checks pending files (requires sending/receiving member and group parameters).
- `sc query dfsr` – Checks DFSR service.
- `dfsrmig /getglobalstate` – Checks SYSVOL migration state.

**In short:** DFSR replaces NTFRS and replicates SYSVOL efficiently using change tracking, staging and RPC.

---

> **Interview tip:** Commands are reference examples. Replace `domain.com`, `DC01`, scope IDs and service account names with values from your environment. Run administrative or state-changing commands only with appropriate permissions and change control.
