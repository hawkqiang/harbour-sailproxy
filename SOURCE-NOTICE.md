# Source and licenses

The client and its root-side TUN helper (`tund.cpp`) are provided under GPL-3.0-or-later (see COPYING).

The package also ships the official [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) geo databases (`geoip.metadb`, `geosite.dat`) so that profiles using `GEOIP`/`GEOSITE` rules load without network access. Those files are distributed under GPL-3.0; see `meta-rules-dat-LICENSE`. Their SHA-256 digests are pinned in the packaging spec. The source RPM contains the exact client source, package spec, build instructions and the libyaml source used in this build. The package does not incorporate any Clash Mi or OpenRepos panel code.

The separate executable Mihomo is the official, unmodified Linux ARM64 binary of [MetaCubeX/mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34), distributed under the terms in Mihomo-LICENSE. The exact upstream tag source (including upstream build configuration and Go module manifests) is supplied in the companion source RPM and at [the upstream tag](https://github.com/MetaCubeX/mihomo/tree/v1.19.34). The packaging spec records SHA-256 digests for both the official binary archive and its corresponding tag source archive. Distribute the companion source alongside this binary RPM.

The client includes [libyaml 0.2.5](https://github.com/yaml/libyaml/tree/0.2.5) under its MIT-style license, included as Libyaml-LICENSE.
