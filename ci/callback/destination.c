/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Test-only async content handler. Leave the client read handler alone so
 * nginx can dispatch pending body events after entering this location.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

typedef struct {
    ngx_http_request_t *request;
    ngx_event_t timer;
    ngx_msec_t deadline;
} destination_t;

extern ngx_module_t ngx_http_callback_destination_module;

static void
destination_cleanup(void *data)
{
    destination_t *state = data;

    if (state->timer.timer_set) {
        ngx_del_timer(&state->timer);
    }
    ngx_log_error(NGX_LOG_NOTICE, state->timer.log, 0, "callback destination cleanup");
}

static void
destination_complete(ngx_event_t *event)
{
    static ngx_str_t body = ngx_string("destination-complete\n");
    destination_t *state = event->data;
    ngx_http_request_t *r = state->request;
    ngx_buf_t *buf;
    ngx_chain_t out;
    ngx_int_t rc;

    if (r->internal && r->request_body && !r->request_body->last_saved) {
        if ((ngx_msec_int_t) (state->deadline - ngx_current_msec) > 0) {
            ngx_add_timer(event, 10);
            return;
        }
        ngx_log_error(NGX_LOG_ERR, event->log, 0, "callback destination body incomplete");
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    buf = ngx_calloc_buf(r->pool);
    if (buf == NULL) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    buf->pos = body.data;
    buf->last = body.data + body.len;
    buf->memory = 1;
    buf->last_buf = 1;
    out.buf = buf;
    out.next = NULL;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = body.len;
    rc = ngx_http_send_header(r);
    if (rc == NGX_OK) {
        rc = ngx_http_output_filter(r, &out);
    }
    ngx_log_error(NGX_LOG_NOTICE, event->log, 0, "callback destination complete");
    ngx_http_finalize_request(r, rc);
}

static ngx_int_t
destination(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cleanup;
    destination_t *state;

    if (ngx_http_get_module_ctx(r, ngx_http_callback_destination_module)) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "callback destination reentered");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    cleanup = ngx_pool_cleanup_add(r->pool, sizeof(destination_t));
    if (cleanup == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    state = cleanup->data;
    ngx_memzero(state, sizeof(*state));
    state->request = r;
    state->deadline = ngx_current_msec + 5000;
    state->timer.handler = destination_complete;
    state->timer.data = state;
    state->timer.log = r->connection->log;
    cleanup->handler = destination_cleanup;
    ngx_http_set_ctx(r, state, ngx_http_callback_destination_module);

    r->main->count++;
    ngx_add_timer(&state->timer, 10);
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "callback destination suspend method=%V", &r->method_name);
    return NGX_DONE;
}

static char *
set_destination(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t *clcf;

    (void) cmd;
    (void) conf;
    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = destination;
    return NGX_CONF_OK;
}

static ngx_command_t commands[] = {
    { ngx_string("callback_destination"), NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      set_destination, 0, 0, NULL },
    ngx_null_command
};

static ngx_http_module_t context = { 0 };

ngx_module_t ngx_http_callback_destination_module = {
    NGX_MODULE_V1,
    &context,
    commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

ngx_module_t *ngx_modules[] = { &ngx_http_callback_destination_module, NULL };
char *ngx_module_names[] = { "ngx_http_callback_destination_module", NULL };
char *ngx_module_order[] = { NULL };
