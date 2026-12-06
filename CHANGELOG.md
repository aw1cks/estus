# Changelog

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
