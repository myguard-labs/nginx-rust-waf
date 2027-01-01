// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! nginx dynamic module. It reads its directives and loads the rules they name when nginx
//! reads its configuration. `handler` runs them on requests.
//!
//! nginx calls the functions here from one thread, in the master process, with a `cf` that
//! is live for the call. What they make belongs to the pool of the configuration cycle, and
//! goes with it: after a reload, and when the configuration has an error further on.

mod body;
mod conf;
mod disk;
mod event;
mod fail;
mod handler;
mod limit;
mod rate;
mod request;
mod request_line;
mod text;

use core::ffi::{c_char, c_void};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use nginx_sys::{
    NGX_ALIGNMENT, NGX_CONF_FLAG, NGX_CONF_TAKE1, NGX_ERROR, NGX_HTTP_LOC_CONF,
    NGX_HTTP_LOC_CONF_OFFSET, NGX_HTTP_MAIN_CONF, NGX_HTTP_MODULE, NGX_HTTP_SRV_CONF,
    NGX_LOG_EMERG, NGX_LOG_WARN, NGX_OK, ngx_array_push, ngx_command_t, ngx_conf_full_name,
    ngx_conf_t, ngx_http_add_variable, ngx_http_get_variable_index, ngx_http_handler_pt,
    ngx_http_module_t, ngx_int_t, ngx_module_t, ngx_pool_cleanup_add, ngx_pool_t, ngx_str_t,
    ngx_uint_t,
};
use ngx::core::{NGX_CONF_ERROR, NGX_CONF_OK};
use ngx::http::{
    HttpModule, HttpModuleLocationConf, HttpModuleMainConf, HttpPhase, NgxHttpCoreModule,
};
use ngx::{ngx_conf_log_error, ngx_log_error, ngx_string};

use conf::{Location, RuleFiles, Switch};
use text::shown;

/// Says which configuration types belong to this module.
struct Module;

/// The configuration of the `http` block.
#[derive(Default)]
struct MainConf {
    files: RuleFiles,
    /// Index of nginx's variable `$request_id`: rules see the value that an access log has.
    request_id: ngx_uint_t,
    request_alert: ngx_uint_t,
}

impl HttpModule for Module {
    fn module() -> &'static ngx_module_t {
        // SAFETY: nginx writes to the table while it loads the module, before it calls any
        // function here, and not after that.
        unsafe { &*ptr::addr_of!(ngx_http_waf_module) }
    }
}

// SAFETY: `create_main_conf` below makes exactly this type.
unsafe impl HttpModuleMainConf for Module {
    type MainConf = MainConf;
}

// SAFETY: `create_loc_conf` below makes exactly this type.
unsafe impl HttpModuleLocationConf for Module {
    type LocationConf = Location;
}

/// `waf` and `waf_rules_file` are allowed in the same places.
const PLACES: ngx_uint_t = NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF;

// SAFETY: mutable only because the type has raw pointers and nginx wants a `*mut`. nginx
// only reads it, and Rust code does not use it.
static mut COMMANDS: [ngx_command_t; 3] = [
    ngx_command_t {
        name: ngx_string!("waf"),
        type_: PLACES | NGX_CONF_FLAG,
        set: Some(set_waf),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("waf_rules_file"),
        type_: PLACES | NGX_CONF_TAKE1,
        set: Some(set_rules_file),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t::empty(),
];

static CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(preconfiguration),
    postconfiguration: Some(postconfiguration),
    create_main_conf: Some(create_main_conf),
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(create_loc_conf),
    merge_loc_conf: Some(merge_loc_conf),
};

// SAFETY: the name is the one nginx expects for this module, and no other symbol in the
// process has it. The value is mutable because nginx writes its index into it while it
// loads the configuration; Rust code only reads it, after that.
#[unsafe(no_mangle)]
pub static mut ngx_http_waf_module: ngx_module_t = ngx_module_t {
    // nginx only reads the tables through these pointers.
    ctx: ptr::addr_of!(CTX).cast_mut().cast(),
    commands: ptr::addr_of_mut!(COMMANDS).cast(),
    type_: NGX_HTTP_MODULE as _,
    exit_process: Some(limit::exit_process),
    ..ngx_module_t::default()
};

// The tables nginx looks up with dlsym() after load_module.
// SAFETY: the macro takes the address of the static mut above and reads nothing through it.
ngx::ngx_modules!(ngx_http_waf_module);

/// Runs the body of a callback. A panic must not unwind into nginx, which is C: it becomes
/// `None`. Its message is on stderr.
fn contained<T>(body: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(body)).ok()
}

/// Runs a callback that sets or merges configuration. A panic is an error in the
/// configuration, never a crash of nginx.
///
/// # Safety
///
/// `cf` is live.
unsafe fn configure(cf: *mut ngx_conf_t, body: impl FnOnce() -> *mut c_char) -> *mut c_char {
    contained(body).unwrap_or_else(|| {
        // SAFETY: `cf` is live, says the caller.
        unsafe {
            conf_log(
                cf,
                NGX_LOG_EMERG,
                "internal error, see the message on stderr",
            )
        };
        NGX_CONF_ERROR
    })
}

/// Logs a line with the place in nginx's configuration that is being read. `text` has no
/// control characters.
///
/// # Safety
///
/// `cf` is live.
unsafe fn conf_log(cf: *mut ngx_conf_t, level: ngx_uint_t, text: &str) {
    ngx_conf_log_error!(level, cf, "waf: {text}");
}

/// Moves a value into a pool, which drops it when it is destroyed. Null when nginx has no
/// memory left.
///
/// # Safety
///
/// `pool` is live, and is the pool of a configuration cycle that loaded this module, or of a
/// request in such a cycle.
unsafe fn in_pool<T>(pool: *mut ngx_pool_t, value: T) -> *mut c_void {
    const { assert!(size_of::<T>() > 0 && align_of::<T>() <= NGX_ALIGNMENT) };
    // SAFETY: the pool is live. nginx returns null, or a record with `data` pointing at
    // memory of the asked size, aligned to NGX_ALIGNMENT, that lives as long as the pool.
    unsafe {
        let cleanup = ngx_pool_cleanup_add(pool, size_of::<T>());
        let Some(cleanup) = cleanup.as_mut() else {
            return ptr::null_mut();
        };
        cleanup.data.cast::<T>().write(value);
        cleanup.handler = Some(drop_in_pool::<T>);
        cleanup.data
    }
}

/// # Safety
///
/// Only for [`in_pool`], which gives it a `T`.
unsafe extern "C" fn drop_in_pool<T>(data: *mut c_void) {
    // SAFETY: `in_pool` wrote a `T` there. nginx calls each cleanup once, before it frees the
    // memory of the pool. It also unloads the module in a cleanup of the same pool, but that
    // one was added earlier, by `load_module`, and cleanups run last in, first out.
    contained(|| unsafe { data.cast::<T>().drop_in_place() });
}

unsafe extern "C" fn create_main_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: nginx passes a live `cf` with the pool of the new cycle.
    contained(|| unsafe { in_pool((*cf).pool, MainConf::default()) }).unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn create_loc_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: nginx passes a live `cf` with the pool of the new cycle.
    contained(|| unsafe { in_pool((*cf).pool, Location::default()) }).unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn preconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    let mut name = ngx_string!("waf_request_alert");
    // SAFETY: nginx gives preconfiguration a live cf and owns the returned variable.
    unsafe {
        let Some(variable) = ngx_http_add_variable(cf, &mut name, 0).as_mut() else {
            return NGX_ERROR as _;
        };
        variable.get_handler = Some(request::waf_alert_empty);
    }
    NGX_OK as _
}

/// Registers the request handler, after the directives of all levels were merged.
unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    let body = || {
        let mut id = ngx_string!("request_id");
        let mut alert = ngx_string!("waf_request_alert");
        // SAFETY: nginx passes a live `cf`, and copies the name.
        let (id, alert) = unsafe {
            (
                ngx_http_get_variable_index(cf, &mut id),
                ngx_http_get_variable_index(cf, &mut alert),
            )
        };
        // SAFETY: nginx passes a live `cf`, which nothing else has a reference to here.
        let cf = unsafe { &mut *cf };
        // Negative is NGX_ERROR.
        let main = Module::main_conf_mut(cf)?;
        main.request_id = ngx_uint_t::try_from(id).ok()?;
        main.request_alert = ngx_uint_t::try_from(alert).ok()?;
        let core = NgxHttpCoreModule::main_conf_mut(cf)?;
        let handlers = &mut core.phases[HttpPhase::Preaccess as usize].handlers;
        // SAFETY: nginx made this array for elements of this type. It returns null, or a new
        // one at the end.
        unsafe {
            let place = ngx_array_push(handlers).cast::<ngx_http_handler_pt>();
            (!place.is_null()).then(|| place.write(Some(handler::preaccess)))
        }
    };
    let done = contained(body).flatten().is_some();
    if done { NGX_OK as _ } else { NGX_ERROR as _ }
}

unsafe extern "C" fn merge_loc_conf(
    cf: *mut ngx_conf_t,
    above: *mut c_void,
    conf: *mut c_void,
) -> *mut c_char {
    let body = || {
        // SAFETY: both come from `create_loc_conf`, for two different levels, and nothing
        // else has a reference to them during this call.
        let (above, conf) = unsafe { (&*above.cast::<Location>(), &mut *conf.cast::<Location>()) };
        let Err(error) = conf.inherit(above) else {
            return NGX_CONF_OK;
        };
        // Not `conf_log`: nginx is at the end of the http block, and the text has the place.
        // SAFETY: nginx passes a live `cf`, and its log lives longer.
        ngx_log_error!(NGX_LOG_EMERG, unsafe { (*cf).log }, "waf: {error}");
        NGX_CONF_ERROR
    };
    // SAFETY: nginx passes a live `cf`.
    unsafe { configure(cf, body) }
}

/// The value of the directive that nginx is reading.
///
/// # Safety
///
/// `cf` is live, and nginx has checked that the directive has one argument. The result is
/// valid as long as the pool of the cycle.
unsafe fn argument(cf: *mut ngx_conf_t) -> ngx_str_t {
    // SAFETY: `args` is an array of `ngx_str_t`: the name, then the arguments.
    unsafe { (*(*cf).args).as_slice::<ngx_str_t>()[1] }
}

/// `waf on | off;`
unsafe extern "C" fn set_waf(
    cf: *mut ngx_conf_t,
    _: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let body = || {
        // SAFETY: `conf` comes from `create_loc_conf`, and nothing else has a reference to it
        // during this call. The command has NGX_CONF_FLAG, so there is one argument.
        let (conf, value) = unsafe { (&mut *conf.cast::<Location>(), argument(cf)) };
        if conf.switch.is_some() {
            return c"is duplicate".as_ptr().cast_mut();
        }
        let value = value.as_bytes();
        let on = value.eq_ignore_ascii_case(b"on");
        if !on && !value.eq_ignore_ascii_case(b"off") {
            let value = shown(&String::from_utf8_lossy(value), 80);
            let text =
                format!("invalid value \"{value}\" for \"waf\", it must be \"on\" or \"off\"");
            // SAFETY: nginx passes a live `cf`.
            unsafe { conf_log(cf, NGX_LOG_EMERG, &text) };
            return NGX_CONF_ERROR;
        }
        // SAFETY: a directive is read from a file, which is open during this call.
        let file = unsafe { &*(*cf).conf_file };
        let name = String::from_utf8_lossy(file.file.name.as_bytes());
        conf.switch = Some(Switch::new(on, &name, file.line));
        NGX_CONF_OK
    };
    // SAFETY: nginx passes a live `cf`.
    unsafe { configure(cf, body) }
}

/// `waf_rules_file <path>;`
unsafe extern "C" fn set_rules_file(
    cf: *mut ngx_conf_t,
    _: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let body = || {
        // SAFETY: `conf` comes from `create_loc_conf`, and nothing else has a reference to it
        // during this call. The command has NGX_CONF_TAKE1, so there is one argument.
        let (conf, mut path) = unsafe { (&mut *conf.cast::<Location>(), argument(cf)) };
        if conf.rules.is_some() {
            return c"is duplicate".as_ptr().cast_mut();
        }
        // Makes a relative path absolute, from the directory of nginx.conf.
        // SAFETY: `cf` and its cycle are live, and `path` is a copy of our own.
        if unsafe { ngx_conf_full_name((*cf).cycle, &mut path, 1) } != NGX_OK {
            return NGX_CONF_ERROR;
        }
        // SAFETY: `cf` is live, and while nginx reads an http block its context has the main
        // configuration of this module.
        let main = Module::main_conf_mut(unsafe { &*cf });
        // SAFETY: nginx passes a live `cf`, and the closure is not used after this call.
        let warn = |line: &str| unsafe { conf_log(cf, NGX_LOG_WARN, line) };
        let rules = match (main, path.to_str()) {
            (Some(main), Ok(path)) => main.files.get(path, warn),
            (Some(_), Err(_)) => Err("the path of the rules file is not valid UTF-8".into()),
            (None, _) => Err("no configuration of the http block".into()),
        };
        match rules {
            Ok(rules) => {
                conf.rules = Some(rules);
                NGX_CONF_OK
            }
            Err(error) => {
                // SAFETY: nginx passes a live `cf`.
                unsafe { conf_log(cf, NGX_LOG_EMERG, &error) };
                NGX_CONF_ERROR
            }
        }
    };
    // SAFETY: nginx passes a live `cf`.
    unsafe { configure(cf, body) }
}
