/* SPDX-License-Identifier: GPL-3.0-only */
/* CivetWeb request/session/form boundary for a regular-body, AF_UNIX fixture. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <civetweb.h>
#include "upload.h"
#include "webstatus.h"

struct mg_context {
    const char *uri;
    mg_request_handler callback;
    void *data;
};
struct mg_connection {
    struct mg_request_info request;
    FILE *body;
    int session_admitted, form_calls, status;
    char reply[640];
};
void mg_set_request_handler(struct mg_context *ctx, const char *uri, mg_request_handler cb, void *data)
{
    assert(!ctx->callback);
    ctx->uri = uri;
    ctx->callback = cb;
    ctx->data = data;
}
const struct mg_request_info *mg_get_request_info(const struct mg_connection *c) { return &c->request; }
const char *mg_get_response_code_text(const struct mg_connection *c, int status) { return "fixture"; }
const char *mg_get_header(const struct mg_connection *c, const char *key)
{
    if (!strcmp(key, "Content-Type")) return "multipart/form-data; boundary=fixture";
    if (!strcmp(key, "Host")) return "fixture.invalid";
    if (!strcmp(key, "Origin")) return "https://fixture.invalid";
    return NULL;
}
void mg_close_connection(struct mg_connection *c) {}
int mg_read(struct mg_connection *c, void *buf, size_t n) { return 0; }
int mg_printf(struct mg_connection *c, const char *fmt, ...)
{
    char header[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(header, sizeof header, fmt, ap);
    va_end(ap);
    assert(n > 0 && (size_t)n < sizeof header && sscanf(header, "HTTP/1.1 %d", &c->status) == 1);
    return n;
}
int mg_write(struct mg_connection *c, const void *buf, size_t n)
{
    assert(n < sizeof c->reply);
    memcpy(c->reply, buf, n);
    c->reply[n] = 0;
    return n;
}
int mg_handle_form_request(struct mg_connection *c, struct mg_form_data_handler *f)
{
    char buffer[65536];
    size_t n;
    assert(c->session_admitted && ++c->form_calls == 1);
    assert(f->field_found("file", "firmware.aup", NULL, 0, f->user_data) == MG_FORM_FIELD_STORAGE_GET);
    while ((n = fread(buffer, 1, sizeof buffer, c->body)) > 0) {
        if (f->field_get("file", buffer, n, f->user_data) != MG_FORM_FIELD_HANDLE_GET)
            return -1;
    }
    return ferror(c->body) ? -1 : 1;
}
static int web_upload_authed(const struct mg_connection *c, const char *config)
{
    assert(config == NULL);
    return c->session_admitted;
}
static const char *web_request_refused(const char *host, const char *origin, const char *ref, int post)
{
    assert(post && !strcmp(host, "fixture.invalid") && !strcmp(origin, "https://fixture.invalid"));
    return NULL;
}
#define web_log(...) ((void)0)
#define web_logf_noweb(...) ((void)0)
#include "registered_upload.inc"

int main(int argc, char **argv)
{
    assert(argc == 5);
    struct mg_context context = {0};
    struct mg_connection request = {0};
    web_upload_register(&context, argv[1], NULL);
    assert(context.callback && !strcmp(context.uri, "/api/v1/upgrade"));
    request.request.request_method = "POST";
    request.request.is_ssl = 1;
    request.request.local_uri = argv[3];
    request.body = fopen(argv[2], "rb");
    assert(request.body);
    struct stat st;
    assert(fstat(fileno(request.body), &st) == 0 && S_ISREG(st.st_mode));
    request.request.content_length = st.st_size;
    request.session_admitted = !strcmp(argv[4], "admitted");
    if (strcmp(context.uri, request.request.local_uri)) {
        puts("404 0");
        return 0;
    }
    int rc = context.callback(&request, context.data);
    assert(rc == request.status);
    printf("%d %d\n%s\n", rc, request.form_calls, request.reply);
    return 0;
}
