# Vulnerability Report for getwilds/plink:2.0.0-b.1.6

Report generated on 2026-12-10 06:42:47 PST

## Platform Coverage

This vulnerability scan covers the **linux/amd64** platform. While this image also supports linux/arm64, the security analysis focuses on the AMD64 variant as it represents the majority of deployment targets. Vulnerabilities between architectures are typically similar for most bioinformatics applications.

## 📊 Vulnerability Summary

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 1 |
| 🟡 Medium | 34 |
| 🟢 Low | 5 |
| ⚪ Unknown | 0 |

## 🐳 Base Image

**Image:** `ubuntu:24.04`

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 1 |
| 🟡 Medium | 37 |
| 🟢 Low | 3 |

## 🔄 Recommendations

**Updated base image:** `ubuntu:26.10`

<details>
<summary>📋 Raw Docker Scout Output</summary>

```text
Target             │  getwilds/plink:2.0.0-b.1.6  │    0C     1H    34M     5L         
   digest           │  7b39610c3af0                        │                                    
 Base image         │  ubuntu:24.04                        │    0C     1H    37M     3L         
 Updated base image │  ubuntu:26.10                        │    0C     0H     1M     0L     1?  
                    │                                      │           -1    -36     -3     +1  

Policy status  FAILED  (3/7 policies met)
Health score  D  (50%)

 Status │                     Policy                     │           Results           
────────┼────────────────────────────────────────────────┼─────────────────────────────
 !      │ Image runs as the root user                    │                             
 !      │ Copyleft licensed packages found               │    385 packages             
 !      │ Fixable critical or high vulnerabilities found │    0C     1H     0M     0L  
 ✓      │ No high-profile vulnerabilities                │    0C     0H     0M     0L  
 ✓      │ No outdated base images                        │                             
 ✓      │ No unapproved base images                      │    0 deviations             
 !      │ Required supply chain attestations missing     │    1 deviation              

What's next:
    View policy violations → docker scout policy getwilds/plink:2.0.0-b.1.6
    View vulnerabilities → docker scout cves getwilds/plink:2.0.0-b.1.6
    View base image update recommendations → docker scout recommendations getwilds/plink:2.0.0-b.1.6
    Compare with the latest in the registry → docker scout compare --to-latest getwilds/plink:2.0.0-b.1.6
```
</details>
