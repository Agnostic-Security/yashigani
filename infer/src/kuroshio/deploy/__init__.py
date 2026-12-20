# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Deploy-manifest helpers shared by every runtime (compose, helm, launchd).

The single source of per-role environment policy lives here so the Mac
LaunchDaemon plists, the docker/podman compose files and the helm chart cannot
drift apart on the values that are security invariants rather than tuning.
"""
