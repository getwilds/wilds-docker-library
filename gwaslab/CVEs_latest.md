# Vulnerability Report for getwilds/gwaslab:latest

Report generated on 2026-12-08 05:51:02 PST

## Platform Coverage

This vulnerability scan covers the **linux/amd64** platform. While this image also supports linux/arm64, the security analysis focuses on the AMD64 variant as it represents the majority of deployment targets. Vulnerabilities between architectures are typically similar for most bioinformatics applications.

## 📊 Vulnerability Summary

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 3 |
| 🟡 Medium | 6 |
| 🟢 Low | 62 |
| ⚪ Unknown | 1 |

## 🐳 Base Image

**Image:** `python:3.12-slim`

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 3 |
| 🟡 Medium | 6 |
| 🟢 Low | 39 |

<details>
<summary>📋 Raw Docker Scout Output</summary>

```text
Target     │  getwilds/gwaslab:latest-amd64  │    0C     3H     6M    62L     1?  
   digest   │  27116a12f303                           │                                    
 Base image │  python:3.12-slim                       │    0C     3H     6M    39L     1?  

Policy status  FAILED  (3/7 policies met)
Health score  D  (50%)

 Status │                     Policy                     │           Results           
────────┼────────────────────────────────────────────────┼─────────────────────────────
 !      │ Image runs as the root user                    │                             
 !      │ Copyleft licensed packages found               │    443 packages             
 !      │ Fixable critical or high vulnerabilities found │    0C     3H     0M     0L  
 ✓      │ No high-profile vulnerabilities                │    0C     0H     0M     0L  
 ✓      │ No outdated base images                        │                             
 ✓      │ No unapproved base images                      │    0 deviations             
 !      │ Required supply chain attestations missing     │    2 deviations             

What's next:
    View policy violations → docker scout policy getwilds/gwaslab:latest-amd64
    View vulnerabilities → docker scout cves getwilds/gwaslab:latest-amd64
    Compare with the latest in the registry → docker scout compare --to-latest getwilds/gwaslab:latest-amd64
```
</details>
