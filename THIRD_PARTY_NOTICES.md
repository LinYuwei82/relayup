# 第三方组件与许可通知

relayup 本身采用 **MIT**（SPDX **MIT**；2026-12-06 起由 **AGPL-3.0-only** 变更，沿革见 [`docs/release-notes/README.md`](docs/release-notes/README.md)）；本文件不改变项目许可证，也不改变各第三方组件自身的许可条款。发布二进制和完整对应源码包时均附带本通知。完整 vendored 源码、各文件原始许可头及构建输入包含在源码包中；固定版本与本地修改同时记录在 [`third_party/VENDORED.json`](third_party/VENDORED.json)。

## 组件清单

### TweetNaCl 20140427

- **来源**：https://tweetnacl.cr.yp.to/20140427/tweetnacl.c 与 https://tweetnacl.cr.yp.to/20140427/tweetnacl.h
- **许可证**：作者公共领域贡献声明（完整文本见下）。
- **本地修改**：只在 `tweetnacl.c` / `tweetnacl.h` 前添加版本、作者、public-domain 声明、来源和用途注释；已逐字节确认其余内容等于上游文件，算法代码未修改。

```text
TweetNaCl (version 20140427)
https://tweetnacl.cr.yp.to/

Authors: Daniel J. Bernstein, Bernard van Gastel, Wesley Janssen,
         Tanja Lange, Joost Renes, Peter Schwabe, Sjaak Smetsers.

This work is released in the public domain. To the extent possible under
law, the authors have dedicated all copyright and related and neighboring
rights to this software to the public domain worldwide. This software is
distributed without any warranty.
```

### libarchive 3.7.7

- **来源**：https://github.com/libarchive/libarchive/releases/download/v3.7.7/libarchive-3.7.7.tar.gz
- **上游归档 SHA-256**：`4cc540a3e9a1eebdefa1045d2e4184831100667e6d7d5b315bb1cbc951f8ddff`
- **许可证**：以 BSD 2-Clause 为主；上游 `COPYING` 列出的个别文件还适用其他条款，且源文件内的声明优先。完整 `COPYING` 见下。
- **本地修改**：仅修改 `third_party/libarchive/CMakeLists.txt`，增加 `RELAYUP_MINIMAL_READER` 源文件 allowlist，以只构建 ZIP、tar、gzip reader；上游 C/C++ 源文件未修改。源码包保留完整上游分发内容及各文件许可头。

```text
The libarchive distribution as a whole is Copyright by Tim Kientzle
and is subject to the copyright notice reproduced at the bottom of
this file.

Each individual file in this distribution should have a clear
copyright/licensing statement at the beginning of the file.  If any do
not, please let me know and I will rectify it.  The following is
intended to summarize the copyright status of the individual files;
the actual statements in the files are controlling.

* Except as listed below, all C sources (including .c and .h files)
  and documentation files are subject to the copyright notice reproduced
  at the bottom of this file.

* The following source files are also subject in whole or in part to
  a 3-clause UC Regents copyright; please read the individual source
  files for details:
   libarchive/archive_read_support_filter_compress.c
   libarchive/archive_write_add_filter_compress.c
   libarchive/mtree.5

* The following source files are in the public domain:
   libarchive/archive_getdate.c

* The following source files are triple-licensed with the ability to choose
  from CC0 1.0 Universal, OpenSSL or Apache 2.0 licenses:
   libarchive/archive_blake2.h
   libarchive/archive_blake2_impl.h
   libarchive/archive_blake2s_ref.c
   libarchive/archive_blake2sp_ref.c

* The build files---including Makefiles, configure scripts,
  and auxiliary scripts used as part of the compile process---have
  widely varying licensing terms.  Please check individual files before
  distributing them to see if those restrictions apply to you.

I intend for all new source code to use the license below and hope over
time to replace code with other licenses with new implementations that
do use the license below.  The varying licensing of the build scripts
seems to be an unavoidable mess.


Copyright (c) 2003-2018 <author(s)>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer
   in this position and unchanged.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### zlib 1.3.1

- **来源**：https://zlib.net/fossils/zlib-1.3.1.tar.gz
- **上游归档 SHA-256**：`9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23`
- **许可证**：zlib License（完整声明见下）。
- **本地修改**：无；relayup 仅从根 `CMakeLists.txt` 选择并静态构建所需上游源文件。

```text
Copyright notice:

 (C) 1995-2022 Jean-loup Gailly and Mark Adler

  This software is provided 'as-is', without any express or implied
  warranty.  In no event will the authors be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.

  Jean-loup Gailly        Mark Adler
  jloup@gzip.org          madler@alumni.caltech.edu
```

## 对应源码

每个 release 都提供与 tag/commit 对应的 `relayup-<version>-source.tar.gz` 和 `SHA256SUMS-source.txt`。其中包含 C++ 源码、CMake 与平台脚本、全部 vendored 依赖、`LICENSE`、本通知及第三方完整许可文本。二进制包中的 `SOURCE.txt` 给出同一源码包的文件名、commit 和 SHA-256。MIT 不要求随二进制分发完整对应源码；本项目仍把源码包作为发布实践逐版提供，获取方式见 [`README.md`](README.md)。
