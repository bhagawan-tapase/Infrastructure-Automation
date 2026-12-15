
# 📘 Study Material for Interview

**Active Directory & Windows Server Administration | Quick Revision Notes**

A practical collection of concise interview study notes covering **Active Directory Domain Services (AD DS)**, domain administration, authentication, networking, and replication.

Each topic follows an easy-to-revise structure:
- **Definition:** What the technology does.
- **Backend Mechanism / Process:** How it works behind the scenes.
- **Useful Commands:** Relevant Windows CMD and PowerShell commands, where applicable.
- **In Short:** A quick interview-ready summary.

## 📚 Topics Covered

### Active Directory Fundamentals
1. Active Directory Domain Services (AD DS)
2. Active Directory (AD)
3. Group Policy (GPO)
4. AD Replication
5. Global Catalog (GC) Server
6. Secure Channel
7. Service Accounts

### Networking & Authentication
8. DNS (Domain Name System)
9. DHCP (Dynamic Host Configuration Protocol)
10. Netlogon Service
11. Domain Controller (DC)

### Domain Controller Administration
12. FSMO Roles
13. Metadata Cleanup
14. DC Promotion
15. DC Demotion
16. NSLOOKUP
17. AD Sites and Services

### Replication & Troubleshooting
18. Types, Models and Topologies of AD Replication
19. ISTG (Inter-Site Topology Generator)
20. Active Directory Replication Ports
21. NTFRS (NT File Replication Service)
22. DFSR (Distributed File System Replication)

## 📖 Read the Study Notes

➡️ **[Open Complete Interview Study Material](./Study%20Material%20for%20Interview.md)**

## 🛠️ Useful Windows Administration Commands

| Command | Purpose |
|---|---|
| `dcdiag /v` | Diagnose Domain Controller health |
| `repadmin /replsummary` | Check AD replication health |
| `repadmin /showrepl` | View replication partners and status |
| `netdom query fsmo` | Identify FSMO role holders |
| `nltest /dsgetdc:domain.com` | Locate a Domain Controller |
| `nltest /sc_verify:domain.com` | Verify the secure channel |
| `gpupdate /force` | Refresh Group Policy |
| `nslookup domain.com` | Query DNS resolution |
| `ipconfig /all` | View network configuration |
| `dfsrmig /getglobalstate` | Check SYSVOL migration state |

> **Note:** Replace example domain names with your environment's values. Some commands require elevated privileges and should be used carefully in production.

## 🎯 Who This Is For

- IT Support Engineers
- Windows Server Administrators
- Active Directory Administrators
- Cloud & Infrastructure Engineers
- Candidates preparing for infrastructure and system administration interviews

## ✅ How to Use

1. Start with the definitions to understand each concept.
2. Review the backend mechanisms to prepare for technical follow-up questions.
3. Practice read-only diagnostic commands in a lab or authorized environment.
4. Use each **In Short** summary for last-minute revision.

---

**Purpose:** Simple, structured, practical notes for Active Directory and Windows Server interview preparation.
