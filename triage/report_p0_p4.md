# Rapport P0-P4 : Mock enrichi vs Trivy réel

## 1. Synthèse

| Priorité | Mock | Trivy |
|---|---|---|
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

## 2. Classement Mock (vuln_export.json)

| CVE | Paquet | Contexte | Sévérité | Exploitabilité | Score | Priorité | SLA |
|---|---|---|---|---|---|---|---|
| CVE-2024-24762 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | CRITICAL | CISA_KEV_EXPLOITED | 3 x 3 x 3 = 27 | P0 | < 24h |
| CVE-2024-47874 | starlette 0.35.1 | INTERNET_FACING_CRITICAL | HIGH | CISA_KEV_EXPLOITED | 3 x 2 x 3 = 18 | P0 | < 24h |
| CVE-2024-37891 | urllib3 1.26.16 | INTERNAL_SENSITIVE | CRITICAL | PUBLIC_POC | 2 x 3 x 2 = 12 | P1 | 7 jours |
| CVE-2024-34064 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | HIGH | PUBLIC_POC | 3 x 2 x 2 = 12 | P1 | 7 jours |
| CVE-2023-45803 | urllib3 1.26.16 | INTERNAL_SENSITIVE | HIGH | PUBLIC_POC | 2 x 2 x 2 = 8 | P2 | 30 jours |
| CVE-2024-35195 | requests 2.31.0 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2024-22195 | jinja2 3.1.2 | INTERNAL_BATCH | HIGH | PUBLIC_POC | 1 x 2 x 2 = 4 | P3 | 90 jours |
| CVE-2024-53981 | python-multipart 0.0.6 | INTERNAL_SENSITIVE | MEDIUM | PUBLIC_POC | 2 x 1 x 2 = 4 | P3 | 90 jours |
| CVE-2023-43804 | urllib3 1.26.16 | INTERNAL_BATCH | HIGH | NO_KNOWN_EXPLOIT | 1 x 2 x 1 = 2 | P3 | 90 jours |
| CVE-2024-47081 | requests 2.31.0 | INTERNAL_BATCH | LOW | NO_KNOWN_EXPLOIT | 1 x 1 x 1 = 1 | P4 | Clôturé |
| CVE-2024-3094 | xz-utils 5.6.0 | INTERNET_FACING_CRITICAL | CRITICAL | UNREACHABLE | 3 x 3 x 0 = 0 | P4 | Clôturé |
| CVE-2023-35116 | jackson-databind 2.14.0 | INTERNAL_SENSITIVE | CRITICAL | UNREACHABLE | 2 x 3 x 0 = 0 | P4 | Clôturé |

## 3. Classement Trivy réel (trivy_initial_report.json)

| CVE | Paquet | Contexte | Sévérité | Exploitabilité | Score | Priorité | SLA |
|---|---|---|---|---|---|---|---|
| CVE-2023-43804 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-97687 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2024-24762 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-24486 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2025-66418 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2025-66471 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-21441 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-97689 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-44431 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2024-53981 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-42561 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2026-53539 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | HIGH | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 jours |
| CVE-2024-56201 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2025-27516 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-37891 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-22195 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2025-50181 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2026-25645 | requests 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2026-53537 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | LOW | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2023-45803 | urllib3 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-34064 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-56326 | jinja2 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2025-71176 | pytest 8.0.0 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2026-40347 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2026-53538 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | LOW | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2026-53540 | python-multipart 0.0.6 | INTERNET_FACING_CRITICAL | LOW | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-35195 | requests 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |
| CVE-2024-47081 | requests 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 jours |

## 4. Métadonnées absentes d'un scanner brut

| Métadonnée | Mock | Trivy |
|---|---|---|
| Contexte d'actif | oui | non |
| CISA KEV | oui | non |
| Reachability | oui | non |
