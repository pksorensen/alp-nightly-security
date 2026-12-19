# alp-nightly-security

En Agentics-samlebåndslinje der scanner et projekts repo hver nat kl. 02:17
(Europe/Copenhagen). Stationen `Scan` er et **kodetrin** (`trigger.run`), ikke en agent,
så en ren nat koster ingen LLM-tokens.

| Værktøj | Finder | Note |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 | secrets i arbejdstræet | kører med `--redact`; værdier udskrives aldrig |
| [osv-scanner](https://github.com/google/osv-scanner) 2.8.0 | kendte sårbarheder i lockfiler | grupperet pr. advisory, højeste CVSS |

Begge hentes fra deres GitHub-releases og tjekkes mod releasens checksumfil.

## Udfald

| Kort ender i | Når |
|---|---|
| **Ren** | ingen secrets og ingen sårbarhed med CVSS ≥ `MIN_CVSS` (default 7) |
| **Fund** | mindst én secret eller én høj/kritisk sårbarhed — eller scanningen fejlede |

Sidste linje på kortet er altid `UDFALD: rent`, `UDFALD: fund — …` eller
`UDFALD: fejl — …`. Platformen kender kun success/failure, derfor deler fund og fejl
kolonne; linjen skelner dem.

## Hvorfor stationen kloner linjen selv

Stationen står i **projektets** repo. Værktøjet ligger i dette repo og hentes forfra
hver kørsel (`git clone --depth 1`), så en rettelse her slår igennem uden re-import.

## Plan

Dette er første skive af den natlige linje i agentics.dk-fabrikken. Næste skiver:
en triage-station (Claude vurderer kun nye fund), dedupe mod tidligere fund, privat
rapportering for offentlige repos, og upload af SBOM til platformens CVE-indeks.
