// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! nginx dynamic module. It loads and does nothing: no directives and no handlers.

use core::ptr;

use nginx_sys::{NGX_HTTP_MODULE, ngx_http_module_t, ngx_module_t};
// Linked in, so that the module is built against the engine from the start.
use waf_engine as _;

/// nginx calls none of these, but an HTTP module needs the table.
static CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: None,
    postconfiguration: None,
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: None,
    merge_loc_conf: None,
};

// SAFETY: the name is the one nginx expects for this module, and no other symbol in the
// process has it. The value is mutable because nginx writes its index into it while it
// loads the configuration; Rust code never reads or writes it.
#[unsafe(no_mangle)]
pub static mut ngx_http_waf_module: ngx_module_t = ngx_module_t {
    // nginx only reads the table through this pointer.
    ctx: ptr::addr_of!(CTX).cast_mut().cast(),
    type_: NGX_HTTP_MODULE as _,
    ..ngx_module_t::default()
};

// The tables nginx looks up with dlsym() after load_module.
// SAFETY: the macro holds the only unsafe block of this crate. It takes the address of the
// static mut above and reads nothing through it.
ngx::ngx_modules!(ngx_http_waf_module);
