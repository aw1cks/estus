# Changelog

## [0.6.0](https://github.com/aw1cks/estus/compare/v0.5.0...v0.6.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* **preview:** a custom native_payload definition copied from an older catalog (a [tools.<name>] table with `execution`) needs the `preview = { lowering = ... }` key to keep its qualified preview under require_preview. Overlays of shipped tools are unaffected.
* **quarantine:** change_target_quarantine_clear always asks the user now. A client without form elicitation is refused unless the server runs with --confirm-mode=external, and clearing a host that is not a configured target through the tool returns policy_denied; use `estus quarantine clear` instead.
* **policy:** in workstation mode with host groups, an open destination whose `ssh -G` hostname is unavailable when a call is evaluated is denied for that call instead of being matched by its alias alone.

### Features

* **audit:** optionally record call arguments in the durable sinks ([08d9a34](https://github.com/aw1cks/estus/commit/08d9a348f04caef44212bdd9acf8e9ed720e4edd))
* **bindings:** declared dry-run previews for native_argv change tools ([87137ae](https://github.com/aw1cks/estus/commit/87137ae997561cb1ff50c39875dfe85a20be58ea))
* **bindings:** groups key narrows workstation tools without targets ([2141150](https://github.com/aw1cks/estus/commit/214115017bbe93c124d78c203b8a08977ceb8dcd))
* **bindings:** optional flag, when and map argv slots for native_argv ([f61575f](https://github.com/aw1cks/estus/commit/f61575fba6f83933bf3c32f1bfa9302e161c40c6))
* **catalog:** 16 KiB pages with next_offset for package, unit and network lists ([8ebcf65](https://github.com/aw1cks/estus/commit/8ebcf65f1417debc478cb0cf24fb786266fcb688))
* **catalog:** NIC change tools set and verify through ethtool netlink ([8e12981](https://github.com/aw1cks/estus/commit/8e129812f6fc3bb9f4ba7d9f9fbd6292ff0fef69))
* **catalog:** NIC observe tools read through ethtool netlink and ioctl ([fe5ed2f](https://github.com/aw1cks/estus/commit/fe5ed2fa608c6ee72087b6c791235c5fa50edb9d))
* **catalog:** publish the network-observe tools in workstation mode ([b3a27a6](https://github.com/aw1cks/estus/commit/b3a27a60e212a5051f4ec60c9d36f9323cc3a159))
* **catalog:** qualify kernel-module, transceiver and storage observe tools for real hosts ([877b7bd](https://github.com/aw1cks/estus/commit/877b7bdc94617638b1b7768607314ae4414cb5e7))
* **confirmation:** trust an external approval step for one named client ([ea0b65a](https://github.com/aw1cks/estus/commit/ea0b65a3780a1874cf2a672928970ca87176fcad))
* **payload:** ethtool support probe and RSS ioctl in estus_ethtool ([c4a986d](https://github.com/aw1cks/estus/commit/c4a986d9f90698f6042468d8493fdea21102b9ff))
* **payload:** ship shared libraries with collectors; add ethtool netlink library ([d731894](https://github.com/aw1cks/estus/commit/d7318949938fa87027cb0eae6812e05ad6461afe))
* **policy:** native_argv tools without targets and open_destinations in workstation mode ([53ef359](https://github.com/aw1cks/estus/commit/53ef359ca69d51798465cfd5d172993474c76d8e))
* **quarantine:** always confirm a quarantine clear with the user ([851e84d](https://github.com/aw1cks/estus/commit/851e84d3100426a965d6d5a737183cff2da06fe6))
* **ssh:** report why an SSH connection failed ([c617151](https://github.com/aw1cks/estus/commit/c617151800f857901d4b19cabd5df0b21d241357))


### Bug Fixes

* **audit:** keep durable sinks writing when stderr is not read ([1e25d03](https://github.com/aw1cks/estus/commit/1e25d03bc4d961be3507ff9d39465e7ed387cac1))
* **audit:** report stderr losses as soon as stderr drains ([21dee20](https://github.com/aw1cks/estus/commit/21dee201c59391624c3f09cbbf63657a09c5ef31))
* **catalog:** EEE idempotency and FEC settling ([90af78f](https://github.com/aw1cks/estus/commit/90af78f636268b33a85c7d98a5fecb22474af1da))
* **catalog:** honour max_timeout_secs and quarantine when a started change fails ([bcdab2c](https://github.com/aw1cks/estus/commit/bcdab2c522778d63d4cee76b7b827c2f4d24c13d))
* **catalog:** kernel module tools match real modinfo, /proc/modules and sysfs ([5c234ec](https://github.com/aw1cks/estus/commit/5c234ec8e9e5685ee59c7668afc13dd7e9eecc2c))
* **catalog:** name every tool a preset leaves without site policy ([cfa6bd5](https://github.com/aw1cks/estus/commit/cfa6bd5357d5385bcaddb3a8cd83a2fc500baa50))
* **catalog:** never fail a change because its receipt is too large ([3dc841b](https://github.com/aw1cks/estus/commit/3dc841bfcfd48be22d558f9bc616b796e1d99518))
* **catalog:** NIC FEC, EEE, channel and transceiver tools on real hardware ([4d3ce56](https://github.com/aw1cks/estus/commit/4d3ce56d6c9ac6d6faa01e9502149611567121b9))
* **catalog:** NIC tool behaviour found on real drivers ([cf95d05](https://github.com/aw1cks/estus/commit/cf95d05941de5ac48281f3c3dac5b125ba953c80))
* **catalog:** storage RAID and NVMe health tools on real arrays and drives ([17e6bf2](https://github.com/aw1cks/estus/commit/17e6bf26f19877e42fe84bca7453d2fa041fc25f))
* **exec:** say how to reconcile after a command timeout or cancel ([0cb1043](https://github.com/aw1cks/estus/commit/0cb10436e5b57065a0c66dbb7a8c806664e8225b))
* **policy:** deny open destinations whose ssh -G result is missing ([3b9e87c](https://github.com/aw1cks/estus/commit/3b9e87c0671c4a35acf63aaa607257ddfb2a6247))
* **progress:** answer Busy instead of ending the session on pipelined requests ([ed1e5c7](https://github.com/aw1cks/estus/commit/ed1e5c78d6e4da5f5dce6de93d2833e070acb605))
* **quarantine:** restore every persisted record and stop counting quarantines toward capacity ([24832c0](https://github.com/aw1cks/estus/commit/24832c0aefa3fdb505076fd55fcc0fd156ca6ef0))


### Code Refactoring

* **preview:** declare preview pairings in tool definitions ([c2e2f61](https://github.com/aw1cks/estus/commit/c2e2f611122410b63102c340750fa687b79780aa))

## [0.5.0](https://github.com/aw1cks/estus/compare/v0.4.0...v0.5.0) (2026-12-08)


### Features

* **audit:** add call IDs, durable sinks, target correlation and SSH master records ([5f0f547](https://github.com/aw1cks/estus/commit/5f0f54749ea3a2b3fd8dcf9a4f61ab76176bedac))
* **bindings:** let catalog tools without required inputs omit inputs ([e31ef1d](https://github.com/aw1cks/estus/commit/e31ef1d8f4fd48d0eef00ab8d094023fad8d4484))
* **catalog:** filter observe_storage_mounts by path or fstype ([08cecc9](https://github.com/aw1cks/estus/commit/08cecc9691c3a905de73f89691ad9b94fa609642))
* **catalog:** publish read-only network, socket and unit tools in workstation mode ([d669c9c](https://github.com/aw1cks/estus/commit/d669c9c5b83fdd79127e3a388cd6d1922d7d9252))
* **clients:** add an OMP extension that confirms Estus calls natively ([44114b1](https://github.com/aw1cks/estus/commit/44114b1485ba3ce7ee5f253278253ee5b43884eb))
* **clients:** print Estus command output as plain text in OMP ([ec8947a](https://github.com/aw1cks/estus/commit/ec8947a4d04bead35a3f4000a4d31c6406a60043))
* **config:** apply catalog overlays in workstation mode ([b85f0e7](https://github.com/aw1cks/estus/commit/b85f0e750e0cca1b044380e9e8318636c8bc12eb))
* **discovery:** point agents at OpenSSH destinations in open mode ([060ec30](https://github.com/aw1cks/estus/commit/060ec3099951f7b2f5447eeadb092868491264f9))
* **doctor:** accept SSH destinations in workstation mode ([5d424ec](https://github.com/aw1cks/estus/commit/5d424ec0099c66f3445a94b2adba6721092d14b3))
* **nix:** package the OMP extension and wire it into Home Manager ([90f0321](https://github.com/aw1cks/estus/commit/90f03213af8efc7ccf8d59b85608ef951dc6b1bd))
* **policy:** add character classes and exclude_hosts to host groups ([1d9a2dc](https://github.com/aw1cks/estus/commit/1d9a2dc61c1058150ad02f9ef0d0d5c8b7100a94))
* **policy:** add ip_literal_profile for unmatched IP literals ([b79c24d](https://github.com/aw1cks/estus/commit/b79c24d89efe88ce7c2de958737e70569964d9af))
* **policy:** confirm active probes and report the profile that asks ([8d6a575](https://github.com/aw1cks/estus/commit/8d6a575961b2078b31d833e1573c1d0816d89a9e))
* **policy:** confirm calls above a profile tier through elicitation ([b9d3bef](https://github.com/aw1cks/estus/commit/b9d3bef6bba12f210ff089d508fb56eede38e621))
* **server:** add --confirm-mode=external for client-side confirmation ([9d15b97](https://github.com/aw1cks/estus/commit/9d15b9751c639af06a2e59c47f89a7000adf48db))
* **server:** show the call as Markdown in confirmation prompts ([22d6b6a](https://github.com/aw1cks/estus/commit/22d6b6a4388a5999e6c4dae9afd913e56ca9e5fd))


### Bug Fixes

* **audit:** add config_warning code, handle bare audit.file path, and tidy test ([efbb408](https://github.com/aw1cks/estus/commit/efbb4080abce8e64b31ac38d4435e32cd1243b9a))
* **audit:** isolate per-sink loss counts, refuse symlinks, and validate IDs ([10da728](https://github.com/aw1cks/estus/commit/10da72847abb4dae00ce672a05d3778dd6404183))
* **catalog:** fix mount octal unescaping, readable-first cap, and scoped sockets ([77c0a70](https://github.com/aw1cks/estus/commit/77c0a705178f36bebb2e7f96c38b875d2e344817))
* **catalog:** keep observe_storage_mounts readable on busy Kubernetes nodes ([c447cdc](https://github.com/aw1cks/estus/commit/c447cdc9cdf4822a6b0fe2b3beb4b025846d3f09))
* **clients:** block policy denials in OMP guard, track drop-ins, and escape output ([5acba82](https://github.com/aw1cks/estus/commit/5acba822cc0f0ca2bf0ab77069150e51ec368d34))
* **clients:** close remaining OMP guard bypasses, escape meta, and add elicit timeout ([eadd73f](https://github.com/aw1cks/estus/commit/eadd73fd39e0af4825ba8e63eb659f5e3932b046))
* **clients:** fail closed on resolution_failed, guard sibling tiers, and fingerprint SSH config ([7cb48db](https://github.com/aw1cks/estus/commit/7cb48dbd9f0d84b2b071253d441ef79f72647452))
* **cli:** show both preview and confirmation in can-i and check audit paths ([663d9a9](https://github.com/aw1cks/estus/commit/663d9a9e816e139b01821b8ac7ace923845416ec))
* **command:** account for ESTUS_CALL_ID in encoded_len and expand fuzz targets ([131adde](https://github.com/aw1cks/estus/commit/131adde3b6731dc8dc77d97fe905838fc4ab5252))
* **nix:** put estus on PATH from the Home Manager module ([f0748ad](https://github.com/aw1cks/estus/commit/f0748ad3f2a34e4ac36bab21fbf3c071817a9adc))
* **payload:** read sources to EOF and report bound errors as such ([9f0d0ba](https://github.com/aw1cks/estus/commit/9f0d0ba2fbfbb41764736d501a78560abed1572c))
* **policy:** bound ssh -G resolution and pre-warm cache asynchronously ([b9aa127](https://github.com/aw1cks/estus/commit/b9aa127c4f5c022ebdde88079f1c3e31202925b7))
* **policy:** fail closed on unresolved ssh -G, add TTL, and align audit metadata ([0e2f7f2](https://github.com/aw1cks/estus/commit/0e2f7f221b932ee5434c30642f2afa0d0853d842))
* **policy:** include workstation catalog tools in selection resolution ([2f739d9](https://github.com/aw1cks/estus/commit/2f739d95fcc8cc56ed3c0d1bc9cde98acd7fa9e8))
* **policy:** re-warm hostname cache post-confirmation and bound guard cache TTL ([e6fc468](https://github.com/aw1cks/estus/commit/e6fc4684152565ce911641d6c0e5fcb06b69928b))
* **policy:** remove sync ssh -G fallback, cache failures, and kill process group ([5c4f293](https://github.com/aw1cks/estus/commit/5c4f29386ed575c6433c50ddd68e28ad3ad62222))
* **policy:** resolve the target policy resource from the matched profiles ([d985d31](https://github.com/aw1cks/estus/commit/d985d31d59632ae7dc3d4a572a6374b26e3ac6a8))
* **server:** fail closed on confirmation pre-checks and expand control escaping ([6cab84e](https://github.com/aw1cks/estus/commit/6cab84ed5073e5460728651ec7114bf220daf4e1))
* **server:** validate, sanitize, and pre-authorize before confirmation ([ee2f9cd](https://github.com/aw1cks/estus/commit/ee2f9cd5cae4300f2cfb2967612faeed31ca4a0c))

## [0.4.0](https://github.com/aw1cks/estus/compare/v0.3.0...v0.4.0) (2026-12-06)


### Features

* **cli:** add `estus config check` and validate every Home Manager config ([4fcaeb4](https://github.com/aw1cks/estus/commit/4fcaeb46d0d31c89076bd6814a6fcfb447adc325))
* **nix:** default to Apple's ssh on macOS in the Home Manager module ([1f9933a](https://github.com/aw1cks/estus/commit/1f9933a85c55ba5338c5c824a778ad3da2969f02))
* **nix:** expose the agent skills as programs.estus.skills ([4caf530](https://github.com/aw1cks/estus/commit/4caf530bce65bc67823e311976bc060b7b847a7b))
* **nix:** reject relative drop-in directories the module can't validate ([c20239a](https://github.com/aw1cks/estus/commit/c20239af881aec461be9940d220fe92aaac2d69c))
* **nix:** show the rejected estus.toml in the validation build log ([a0dbde2](https://github.com/aw1cks/estus/commit/a0dbde2c8f24ffa1fcc32c68f2266f657cdaf636))


### Bug Fixes

* **nix:** deduplicate homeModules.default on repeated import ([0b7d44d](https://github.com/aw1cks/estus/commit/0b7d44dca228c7079b64801be70a4b4ff8dd182b))

## [0.3.0](https://github.com/aw1cks/estus/compare/v0.2.1...v0.3.0) (2026-11-30)


### Features

* **release:** build, test and publish an x64 Windows zip and wheel ([bc743bd](https://github.com/aw1cks/estus/commit/bc743bde5f01a9b1db37a99f5ab21601ebee04ce))
* **wheel:** run estus.exe as a child that dies with its launcher on Windows ([0f521ed](https://github.com/aw1cks/estus/commit/0f521ed4fc16741893a95928e4c88fb68b79be23))


### Bug Fixes

* **catalog:** point workstation payload tools at their real collector path ([c79b6e0](https://github.com/aw1cks/estus/commit/c79b6e0def3aa8743a36e3542ede572590f13718))

## [0.2.1](https://github.com/aw1cks/estus/compare/v0.2.0...v0.2.1) (2026-11-30)


### Bug Fixes

* **policy:** bind fixed named automation authorities to the global sudo capability ([d2827e6](https://github.com/aw1cks/estus/commit/d2827e64bc433036c3097e416dcd93f6e2676898))
* **quarantine:** serialize clears with in-flight executions and each other ([cf5dbab](https://github.com/aw1cks/estus/commit/cf5dbab645100f46eba9ed2c20aef2e0e709c6bb))

## [0.2.0](https://github.com/aw1cks/estus/compare/v0.1.1...v0.2.0) (2026-11-28)


### Features

* add native Windows support via ssh.exe ([c263777](https://github.com/aw1cks/estus/commit/c2637779a0003b946d78649b13b2f16255f6c0c9))
* **nix:** add a Home Manager module ([79e53d5](https://github.com/aw1cks/estus/commit/79e53d53ef4d7e741de0b618431a1808fe7ad472))
* **nix:** add an overlay that builds Estus with the consumer's nixpkgs ([4233124](https://github.com/aw1cks/estus/commit/42331241d1413d41f64e0d86a3087b5fa82c10f4))
* **nix:** publish the agent skills as a package ([1ad70d1](https://github.com/aw1cks/estus/commit/1ad70d17f402fec4ad438e73d13a2a81a833853a))


### Bug Fixes

* **cli:** register Windows console handlers once, fallibly ([db204ec](https://github.com/aw1cks/estus/commit/db204ec19451d1606b3f389cc6096ce13bcd7491))
* **config:** check remote paths as POSIX and payload sources as local paths ([5fda89a](https://github.com/aw1cks/estus/commit/5fda89aedca62b932d5ea2de3c458e900d8837e4))
* **config:** validate the agent named pipe on Windows ([0b19247](https://github.com/aw1cks/estus/commit/0b19247186d3cac4d320a18b2f357d56d8718343))
* **doctor:** prove the SSH login on Windows ([bff4f31](https://github.com/aw1cks/estus/commit/bff4f31f9f5553893926ca1b4f635b6fb87c6ba6))
* **quarantine:** share record parsing and flush the Windows state directory ([b99e3e2](https://github.com/aw1cks/estus/commit/b99e3e218ea4820ae8ed9ad6740ae7d0e8a9bff5))
* **release:** give reproducible SBOMs a serial number so they can be attested ([291a39e](https://github.com/aw1cks/estus/commit/291a39e62ee4adb6564585940ddcc99bbe349328))
* **ssh:** keep Windows connection failures from quarantining targets ([e2d5256](https://github.com/aw1cks/estus/commit/e2d5256b46b1f851a5de48ad650f4f425e143678))
* **ssh:** pin session options on Windows ssh.exe invocations ([491ad40](https://github.com/aw1cks/estus/commit/491ad403d3058b68b9a9e4c6d8065b88ae229f36))
* **windows:** refuse reparse points on the opened handle ([a7fc44d](https://github.com/aw1cks/estus/commit/a7fc44dd700ba421bb25e9583fd9af5974ad9fc1))

## [0.1.1](https://github.com/aw1cks/estus/compare/v0.1.0...v0.1.1) (2026-11-25)


### Bug Fixes

* **doctor:** report the effective SSH policy when the connection times out ([233519f](https://github.com/aw1cks/estus/commit/233519fa687faefd9061ab29070728b9e6359fdd))


### Maintenance

* **deps:** update url to 2.5.9 and the advisory database ([b943f91](https://github.com/aw1cks/estus/commit/b943f91acbe584612e6b5e46c52058355bc5ea5c))
* **release:** attest release assets and publish per-target SBOMs ([6d6cdfe](https://github.com/aw1cks/estus/commit/6d6cdfe9cc45936e13c5cb5d6f0617baadddd226))

## 0.1.0 (2026-11-25)


### Features

* build release binaries and wheels for Linux and macOS ([195b60d](https://github.com/aw1cks/estus/commit/195b60d29234d1e5707c521c6ad09d2e1b146169))


### Bug Fixes

* **ssh:** leave room for OpenSSH's temporary control socket name ([4858643](https://github.com/aw1cks/estus/commit/485864372dbc57d2fb3cc91f8b654c678268ee55))
