# Python Security Automation

A portfolio of defensive analyst utilities designed to make repeatable security tasks easier to validate and document.

## Planned utilities

| Utility | Purpose |
| --- | --- |
| Indicator normalization | Clean and deduplicate IOC lists |
| Log parsing | Convert structured telemetry into analyst-friendly records |
| Email header parsing | Extract routing and authentication fields |
| Intelligence enrichment | Query authorized intelligence sources and cache results |

## Starter example: indicator deduplication

```python
def normalize_domains(lines):
    return sorted({
        line.strip().lower().rstrip('.')
        for line in lines
        if line.strip() and not line.lstrip().startswith('#')
    })

assert normalize_domains(['Example.COM.', 'example.com']) == ['example.com']
```

This illustrative snippet normalizes domain strings; it does not validate domain syntax or assess maliciousness.

## Engineering standards

- Use synthetic fixtures and deterministic tests.
- Keep API keys outside source control.
- Respect service rate limits and authorized data access.
- Document inputs, outputs, failure modes and limitations.

Individual tested scripts will be added as the project develops.

## Reproducible offline demo

[View the implementation and self-tests](demo.py). Requires Python 3.10+; no third-party packages, external services or API keys.

```bash
python demo.py
python demo.py --self-test
```

**Observed result:** The demo deduplicates domain variants, produces normalized IP and SHA-256 entries, and rejects an invalid input without using any network service.

**Validation:** 4 automated self-tests passed locally using Python 3.12 with synthetic fixtures. The demo also ran successfully.

**Scope:** AI-assisted educational implementation. Review before operational use; the broader portfolio roadmap remains in progress.
