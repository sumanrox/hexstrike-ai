# The 7-Question Gate Guide

This guide outlines the critical first step in validation. This single feature kills 60-70% of findings automatically.

**Rule:** ONE wrong answer = KILL the finding.

## The Questions
1. **Can I demonstrate this RIGHT NOW?**
   - If you can't reproduce it, it's probably a false positive or race condition.
2. **Is impact accepted by program?**
   - Some programs don't care about certain vulns (e.g., branding issues, privacy).
3. **Is asset in scope?**
   - Must be in the scope list. Subdomains must be explicitly listed or *.domain format.
4. **Needs privileged access an attacker can't get?**
   - If you need admin creds or special network access, it's not actionable.
5. **Known/documented behavior?**
   - Some behavior is by-design. Known security misconfigs get lower payouts.
6. **Proof of impact beyond "technically possible"?**
   - Must show real data exfil, account takeover, etc. Not just 'could theoretically'.
7. **On never-submit list?**
   - Some vulns are never reportable (self-XSS), unless part of a valid chain.
