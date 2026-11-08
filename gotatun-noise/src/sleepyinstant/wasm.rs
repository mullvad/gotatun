// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//   Copyright (c) Mullvad VPN AB. All rights reserved.
//
// SPDX-License-Identifier: MPL-2.0

// `std::time::Instant::now` panics on `wasm32-unknown-unknown`. `web-time` reads
// `performance.now()` on `wasm` targets whose `target_os` is `unknown`, and re-exports the
// standard library's `Instant` on the other `wasm` targets, such as WASI.
pub(crate) use web_time::Instant;
