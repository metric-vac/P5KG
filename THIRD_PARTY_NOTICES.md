# Third-party notices

P5KG is licensed under GPL-3.0-or-later (see LICENSE). It is a Rust port of parts of the
projects below; their notices are reproduced as their licenses require.

## PS5 PKG Tool (pearlxcore), GPL-3.0

https://github.com/pearlxcore/PS5PKGTool. Source of the GUI behaviour, the exFAT writer
(PS5PKGTool.Ffpfsc) and the conversion flow. GPL-3.0, same license as P5KG.

## ProsperoPkgTool engine (pearlxcore), MIT

Package reader/builder engine, Kraken encoder, RSA public moduli and `right.sprx`
(`src/build/keys/`).

```
MIT License

Copyright (c) 2026 pearlxcore

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

```

## UFS2Tool (SvenGDK), BSD-2-Clause

UFS2 (FFPKG) image layout, embedded in PS5 PKG Tool as PS5PKGTool.Ufs2.

```
BSD 2-Clause License

Copyright (c) 2026, SvenGDK
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## LibOrbisPkg (maxton) and ooz (Powzix), GPL-3.0

PFS/PKG structures and the Kraken decoder that the original engine derives from.

## PS5Upload (phantomptr), GPL-3.0-or-later

https://github.com/phantomptr/ps5upload. The launch requirements of a debug package
(`src/build/launch.rs`) follow its hardware-tested FPKG builder (`engine/crates/ps5upload-fpkg`):
the debug license entries and DRM type, the launch-safe `param.json` rewrites, the PlayGo
scenario, the stale-file rules, the `ampr_emu.index` format and the fake-SELF content id. Same
license family as P5KG.

Its `ps5upload-fpkg` and `ps5upload-pkg` crates (version 13.0.15) are vendored unmodified in
`vendor/` (only their manifests are made standalone; tests and examples are left out), and FPKG
conversion builds through them. The full GPL-3.0 text is in `vendor/LICENSE-ps5upload`.
