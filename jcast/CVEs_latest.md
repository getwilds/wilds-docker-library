# Vulnerability Report for getwilds/jcast:latest

Report generated on 2026-12-04 15:53:31 PST

## Platform Coverage

This vulnerability scan covers the **linux/amd64** platform. While this image also supports linux/arm64, the security analysis focuses on the AMD64 variant as it represents the majority of deployment targets. Vulnerabilities between architectures are typically similar for most bioinformatics applications.

## 📊 Vulnerability Summary

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 5 |
| 🟡 Medium | 7 |
| 🟢 Low | 40 |
| ⚪ Unknown | 1 |

## 🐳 Base Image

**Image:** `python:3.11-slim`

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 5 |
| 🟡 Medium | 7 |
| 🟢 Low | 40 |

## 🔄 Recommendations

**Updated base image:** `python:3.12-slim`

<details>
<summary>📋 Raw Docker Scout Output</summary>

```text
Target             │  getwilds/jcast:latest-amd64  │    0C     5H     7M    40L     1?  
   digest           │  546aba332bdc                         │                                    
 Base image         │  python:3.11-slim                     │    0C     5H     7M    40L     1?  
 Updated base image │  python:3.12-slim                     │    0C     3H     6M    39L     1?  
                    │                                       │           -2     -1     -1         

Policy status  FAILED  (3/7 policies met)
Health score  D  (50%)

 Status │                     Policy                     │           Results           
────────┼────────────────────────────────────────────────┼─────────────────────────────
 !      │ Image runs as the root user                    │                             
 !      │ Copyleft licensed packages found               │    367 packages             
 !      │ Fixable critical or high vulnerabilities found │    0C     5H     0M     0L  
 ✓      │ No high-profile vulnerabilities                │    0C     0H     0M     0L  
 ✓      │ No outdated base images                        │                             
 ✓      │ No unapproved base images                      │    0 deviations             
 !      │ Required supply chain attestations missing     │    2 deviations             

What's next:
    View policy violations → docker scout policy getwilds/jcast:latest-amd64
    View vulnerabilities → docker scout cves getwilds/jcast:latest-amd64
    View base image update recommendations → docker scout recommendations getwilds/jcast:latest-amd64
    Compare with the latest in the registry → docker scout compare --to-latest getwilds/jcast:latest-amd64
```
</details>
