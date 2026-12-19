---
name: GPU compatibility report
about: Share a read-only host inventory or results from an open-iov-rs guest
title: "[GPU] "
---

**GPU and open-iov-rs revision**

Include the card model and the open-iov-rs tag or commit, if tested.

**Read-only host preflight**

Paste the output of `bash scripts/probe-gpu.sh`. The report omits PCI
addresses. A preflight-only report can stop here.

**Guest results, if tested**

Include the guest OS, NVIDIA driver version, selected vGPU profile, and the
first test that failed or the checks that passed. Say whether guest teardown
completed. Include short, relevant log excerpts with local identifiers
removed.
