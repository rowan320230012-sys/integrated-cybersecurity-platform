# Scenario: an online payments company (fictional)

The team's scenario is an invented online payments company. It does not exist, and all people, accounts, amounts and records are synthetic (SRS A-01).

## What the company does
Customers pay merchants through a web portal and a mobile app. A payments API moves the money. An AI support chatbot answers customer questions. Staff use a Windows domain, Linux servers and a database. A firewall protects the network and a log server (SIEM) collects logs.

## Why this fits all three subjects
| Subject | What the scenario gives it |
|---|---|
| Red (CNC 418) | A web shop and portal, a payments API, a mobile backend and a chatbot to test in an isolated lab (for example OWASP Juice Shop plus small vulnerable services) |
| Blue (CNC 411) | Logs from a firewall, a Windows domain controller and Linux hosts |
| GRC (CNC 419) | PCI-DSS (cards), GDPR and Egypt PDPL (personal data), ISO 27001 (security), ISO 42001 (the chatbot) |

## Assets
The 12 assets and 8 accounts in `fixtures/` are the company's systems. Tier 1 means mission critical: payments API, web portal, domain controller, firewall and log server.

## Standalone first
Each subject is built, tested and defended on its own, using sample files. The shared formats are used from the start. Connecting through the shared API is added after each part works alone (SRS A-04).
