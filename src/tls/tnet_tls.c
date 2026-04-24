/*
* Copyright (C) 2010-2012 Mamadou Diop.
* Copyright (C) 2013 Doubango Telecom <http://www.doubango.org>
*
* This file is part of Open Source Doubango Framework.
*
* DOUBANGO is free software: you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation, either version 3 of the License, or
* (at your option) any later version.
*
* DOUBANGO is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with DOUBANGO.
*
*/

/**@file tnet_tls.c
 * @brief TLS utilitity functions, based on openssl.
 */
#include "tnet_tls.h"
#include "tnet_utils.h"

#include "tsk_object.h"
#include "tsk_string.h"
#include "tsk_memory.h"
#include "tsk_debug.h"
#include "tsk_safeobj.h"

#define TNET_TLS_TIMEOUT		2000
#define TNET_TLS_RETRY_COUNT	10

typedef struct tnet_tls_socket_s {
    TSK_DECLARE_OBJECT;

    tnet_fd_t fd; /* not owner: do not try to close */

#if HAVE_OPENSSL
    SSL *ssl;
#endif

    int last_error_code;
    char* last_error;
    tsk_bool_t handshake_started;
    tsk_bool_t handshake_completed;
    tsk_bool_t handshake_failed_notified;
    struct {
        const void* usrdata;
        tnet_tls_socket_cb_f func;
    } cb;

    TSK_DECLARE_SAFEOBJ;
}
tnet_tls_socket_t;

#define _tnet_tls_socket_raise_event(self, type) ((self) && (self)->cb.func ? (self)->cb.func((self)->cb.usrdata, (type), (self)) : 0)

tsk_bool_t tnet_tls_is_supported()
{
#if HAVE_OPENSSL
    return tsk_true;
#else
    return tsk_false;
#endif
}

static void _tnet_tls_socket_set_error(tnet_tls_socket_t* socket, int code, const char* detail)
{
    if (!socket) {
        return;
    }
    socket->last_error_code = code;
    tsk_strupdate(&socket->last_error, detail);
}

static void _tnet_tls_socket_set_error_from_openssl(tnet_tls_socket_t* socket, int code, const char* fallback)
{
#if !HAVE_OPENSSL
    (void)socket; (void)code; (void)fallback;
#else
    unsigned long err = ERR_get_error();
    const char* detail = fallback;
    if (socket && socket->ssl) {
        long verify_result = SSL_get_verify_result(socket->ssl);
        if (verify_result != X509_V_OK) {
            detail = X509_verify_cert_error_string(verify_result);
        }
    }
    if (err) {
        detail = ERR_error_string(err, tsk_null);
    }
    _tnet_tls_socket_set_error(socket, code, detail);
#endif
}

static void _tnet_tls_socket_signal_handshake_started(tnet_tls_socket_t* socket)
{
    if (!socket || socket->handshake_started || socket->handshake_completed || socket->handshake_failed_notified) {
        return;
    }
    socket->handshake_started = tsk_true;
    _tnet_tls_socket_raise_event(socket, tnet_tls_socket_event_type_handshake_started);
}

static void _tnet_tls_socket_signal_handshake_succeed(tnet_tls_socket_t* socket)
{
    if (!socket || socket->handshake_completed) {
        return;
    }
    socket->handshake_started = tsk_true;
    socket->handshake_completed = tsk_true;
    _tnet_tls_socket_raise_event(socket, tnet_tls_socket_event_type_handshake_succeed);
}

static void _tnet_tls_socket_signal_handshake_failed(tnet_tls_socket_t* socket)
{
    if (!socket || socket->handshake_completed || socket->handshake_failed_notified) {
        return;
    }
    socket->handshake_started = tsk_true;
    socket->handshake_failed_notified = tsk_true;
    _tnet_tls_socket_raise_event(socket, tnet_tls_socket_event_type_handshake_failed);
}

static void _tnet_tls_socket_sync_handshake_state(tnet_tls_socket_t* socket)
{
#if !HAVE_OPENSSL
    (void)socket;
#else
    if (socket && socket->ssl && SSL_is_init_finished(socket->ssl)) {
        _tnet_tls_socket_signal_handshake_succeed(socket);
    }
#endif
}

tnet_tls_socket_handle_t* tnet_tls_socket_create_ex(tnet_fd_t fd, struct ssl_ctx_st* ssl_ctx, const struct tnet_tls_options_s* options)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("OpenSSL not enabled");
    return tsk_null;
#else
    tnet_tls_socket_t* socket;
    if(fd <= 0 || !ssl_ctx) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return tsk_null;
    }
    if((socket = tsk_object_new(tnet_tls_socket_def_t))) {
        socket->fd = fd;
        if(!(socket->ssl = SSL_new(ssl_ctx))) {
            _tnet_tls_socket_set_error_from_openssl(socket, -1, "SSL_new failed");
            TSK_DEBUG_ERROR("SSL_new(CTX) failed [%s]", ERR_error_string(ERR_get_error(), tsk_null));
            TSK_OBJECT_SAFE_FREE(socket);
            return tsk_null;
        }
        if(SSL_set_fd(socket->ssl, socket->fd) != 1) {
            _tnet_tls_socket_set_error_from_openssl(socket, -2, "SSL_set_fd failed");
            TSK_DEBUG_ERROR("SSL_set_fd(%d) failed [%s]", socket->fd, ERR_error_string(ERR_get_error(), tsk_null));
            TSK_OBJECT_SAFE_FREE(socket);
            return tsk_null;
        }
        if (options) {
            if (!tsk_strnullORempty(options->server_name)) {
                if (SSL_set_tlsext_host_name(socket->ssl, options->server_name) != 1) {
                    _tnet_tls_socket_set_error_from_openssl(socket, -3, "SSL_set_tlsext_host_name failed");
                    TSK_OBJECT_SAFE_FREE(socket);
                    return tsk_null;
                }
            }
            if (options->verify_hostname) {
                X509_VERIFY_PARAM* param = SSL_get0_param(socket->ssl);
                if (tsk_strnullORempty(options->server_name)) {
                    _tnet_tls_socket_set_error(socket, -4, "server_name is required when verify_hostname is enabled");
                    TSK_OBJECT_SAFE_FREE(socket);
                    return tsk_null;
                }
                if (!param || X509_VERIFY_PARAM_set1_host(param, options->server_name, 0) != 1) {
                    _tnet_tls_socket_set_error_from_openssl(socket, -5, "X509_VERIFY_PARAM_set1_host failed");
                    TSK_OBJECT_SAFE_FREE(socket);
                    return tsk_null;
                }
            }
        }
    }
    return socket;
#endif
}

tnet_tls_socket_handle_t* tnet_tls_socket_create(tnet_fd_t fd, struct ssl_ctx_st* ssl_ctx)
{
    return tnet_tls_socket_create_ex(fd, ssl_ctx, tsk_null);
}

TINYNET_API int tnet_tls_socket_set_connect_state(tnet_tls_socket_handle_t* self)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    tnet_tls_socket_t* socket = self;
    if (!socket || !socket->ssl) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }
    SSL_set_connect_state(socket->ssl);
    return 0;
#endif
}

TINYNET_API int tnet_tls_socket_set_accept_state(tnet_tls_socket_handle_t* self)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    tnet_tls_socket_t* socket = self;
    if (!socket || !socket->ssl) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }
    SSL_set_accept_state(socket->ssl);
    return 0;
#endif
}

int tnet_tls_socket_connect(tnet_tls_socket_handle_t* self)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    int ret;
    tnet_tls_socket_t* socket = self;

    if(!self) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }

    tsk_safeobj_lock(socket);
    _tnet_tls_socket_signal_handshake_started(socket);
    if((ret = SSL_connect(socket->ssl)) != 1) {
        ret = SSL_get_error(socket->ssl, ret);
        if(ret == SSL_ERROR_WANT_WRITE || ret == SSL_ERROR_WANT_READ || ret == SSL_ERROR_SYSCALL) {
            _tnet_tls_socket_sync_handshake_state(socket);
            ret = 0; /* up to the caller to check that the socket is writable and valid */
        }
        else {
            _tnet_tls_socket_set_error_from_openssl(socket, ret, "SSL_connect failed");
            _tnet_tls_socket_signal_handshake_failed(socket);
            TSK_DEBUG_ERROR("SSL_connect failed [%d, %s]", ret, ERR_error_string(ERR_get_error(), tsk_null));
        }
    }
    else {
        _tnet_tls_socket_signal_handshake_succeed(socket);
        ret = 0;
    }
    tsk_safeobj_unlock(socket);

    return ret;
#endif
}

int tnet_tls_socket_accept(tnet_tls_socket_handle_t* self)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    int ret = -1;
    tnet_tls_socket_t* socket = self;

    if(!self) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }

    tsk_safeobj_lock(socket);
    _tnet_tls_socket_signal_handshake_started(socket);
    if((ret = SSL_accept(socket->ssl)) != 1) {
        ret = SSL_get_error(socket->ssl, ret);
        if(ret == SSL_ERROR_WANT_READ) {
            int retval;
            fd_set rfds;
            while (1) {
                FD_ZERO(&rfds);
                FD_SET(socket->fd, &rfds);
                retval = select(socket->fd + 1, &rfds, NULL, NULL, NULL);
                if (retval == -1) {
                    TNET_PRINT_LAST_ERROR("select() failed");
                }
                else if (retval) {
                    if (FD_ISSET(socket->fd, &rfds)) {
                        ret = SSL_accept(socket->ssl);
                        ret = SSL_get_error(socket->ssl, ret);
                        if (ret == SSL_ERROR_WANT_READ) {
                            continue;
                        }
                        else {
                            if(ret == SSL_ERROR_NONE) {
                                _tnet_tls_socket_signal_handshake_succeed(socket);
                                tsk_safeobj_unlock(socket);
                                return 0;
                            }
                            break;
                        }
                    }
                }
                else {
                    break;
                }
            }
        }
        _tnet_tls_socket_set_error_from_openssl(socket, ret, "SSL_accept failed");
        _tnet_tls_socket_signal_handshake_failed(socket);
        TSK_DEBUG_ERROR("SSL_accept() failed with error code [%d, %s]", ret, ERR_error_string(ERR_get_error(), tsk_null));
        tsk_safeobj_unlock(socket);
        return -3;
    }
    _tnet_tls_socket_signal_handshake_succeed(socket);
    tsk_safeobj_unlock(socket);

    return 0;
#endif
}

int tnet_tls_socket_write(tnet_tls_socket_handle_t* self, const void* data, tsk_size_t size)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    int ret = -1;
    tnet_tls_socket_t* socket = self;
    tsk_bool_t try_again = tsk_true, want_read, want_write;

    if(!self) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }

    /* Write */
    tsk_safeobj_lock(socket);
    if (!socket->handshake_completed) {
        _tnet_tls_socket_signal_handshake_started(socket);
    }
    while(((ret = SSL_write(socket->ssl, data, (int)size)) <= 0) && try_again) {
        ret = SSL_get_error(socket->ssl, ret);
        want_read = (ret == SSL_ERROR_WANT_READ);
        want_write = (ret == SSL_ERROR_WANT_WRITE);

        if(want_write || want_read) {
            if(!(ret = tnet_sockfd_waitUntil(socket->fd, TNET_TLS_TIMEOUT, want_write))) {
                continue;
            }
        }
        else {
            _tnet_tls_socket_set_error_from_openssl(socket, ret, "SSL_write failed");
            if (!socket->handshake_completed) {
                _tnet_tls_socket_signal_handshake_failed(socket);
            }
            TSK_DEBUG_ERROR("SSL_write failed [%d, %s]", ret, ERR_error_string(ERR_get_error(), tsk_null));
            ret = -3;
            try_again = tsk_false;
        }
    }
    if (ret > 0) {
        _tnet_tls_socket_sync_handshake_state(socket);
    }
    tsk_safeobj_unlock(socket);

    ret = (ret > 0) ? 0 : -3;
    return ret;
#endif
}

int tnet_tls_socket_recv(tnet_tls_socket_handle_t* self, void** data, tsk_size_t *size, tsk_bool_t *isEncrypted)
{
#if !HAVE_OPENSSL
    TSK_DEBUG_ERROR("You MUST enable OpenSSL");
    return -200;
#else
    int ret = -1;
    tsk_size_t read = 0;
    tsk_size_t to_read = *size;
    int rcount = TNET_TLS_RETRY_COUNT;
    tnet_tls_socket_t* socket = self;

    if(!self) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }

    tsk_safeobj_lock(socket);

    *isEncrypted = socket->handshake_completed ? tsk_false : tsk_true;

    /* SSL handshake has completed? */
    if(*isEncrypted) {
        char* buffer[1024];
        _tnet_tls_socket_signal_handshake_started(socket);
        if((ret = SSL_read(socket->ssl, buffer, sizeof(buffer))) <= 0) {
            ret = SSL_get_error(socket->ssl, ret);
            if(ret == SSL_ERROR_WANT_WRITE || ret == SSL_ERROR_WANT_READ) {
                _tnet_tls_socket_sync_handshake_state(socket);
                *isEncrypted = socket->handshake_completed ? tsk_false : tsk_true;
                ret = 0;
            }
            else {
                _tnet_tls_socket_set_error_from_openssl(socket, ret, "SSL_read failed");
                _tnet_tls_socket_signal_handshake_failed(socket);
                TSK_DEBUG_ERROR("SSL_read failed [%d, %s]", ret, ERR_error_string(ERR_get_error(), tsk_null));
                ret = -3;
            }
            *size = 0;
        }
        else {
            _tnet_tls_socket_sync_handshake_state(socket);
            *isEncrypted = socket->handshake_completed ? tsk_false : tsk_true;
            *size = ret;
            ret = 0;
        }

        goto bail;
    }

    /* Read Application data */
ssl_read:
    if(rcount && ((ret = SSL_read(socket->ssl, (((uint8_t*)*data)+read), (int)to_read)) <= 0)) {
        ret = SSL_get_error(socket->ssl, ret);
        if(ret == SSL_ERROR_WANT_WRITE || ret == SSL_ERROR_WANT_READ) {
            if(!(ret = tnet_sockfd_waitUntil(socket->fd, TNET_TLS_TIMEOUT, (ret == SSL_ERROR_WANT_WRITE)))) {
                rcount--;
                goto ssl_read;
            }
        }
        else if(ret == SSL_ERROR_ZERO_RETURN) { /* connection closed: do nothing, the transport layer will be alerted. */
            *size = 0;
            ret = 0;
            TSK_DEBUG_INFO("TLS connection closed.");
        }
        else {
            _tnet_tls_socket_set_error_from_openssl(socket, ret, "SSL_read failed");
            if (!socket->handshake_completed) {
                _tnet_tls_socket_signal_handshake_failed(socket);
                ret = -3;
            }
            TSK_DEBUG_ERROR("SSL_read failed [%d, %s]", ret, ERR_error_string(ERR_get_error(), tsk_null));
        }
    }
    else if(ret >=0) {
        read += (tsk_size_t)ret;
        _tnet_tls_socket_sync_handshake_state(socket);

        if((ret = SSL_pending(socket->ssl)) > 0) {
            void *ptr;
            to_read = ret;

            if((ptr = tsk_realloc(*data, (read + to_read)))) {
                *data = ptr;
                goto ssl_read;
            }
        }
    }

bail:
    tsk_safeobj_unlock(socket);

    if(read) {
        *size = read;
        return 0;
    }
    else {
        return ret;
    }
#endif
}

TINYNET_API tsk_bool_t tnet_tls_socket_is_handshake_finished(const tnet_tls_socket_handle_t* self)
{
#if !HAVE_OPENSSL
    (void)self;
    return tsk_false;
#else
    const tnet_tls_socket_t* socket = self;
    return socket ? socket->handshake_completed : tsk_false;
#endif
}

TINYNET_API int tnet_tls_socket_set_callback(tnet_tls_socket_handle_t* handle, const void* usrdata, tnet_tls_socket_cb_f func)
{
    tnet_tls_socket_t* socket = handle;
    if (!socket) {
        TSK_DEBUG_ERROR("Invalid parameter");
        return -1;
    }
    socket->cb.usrdata = usrdata;
    socket->cb.func = func;
    return 0;
}

TINYNET_API tnet_fd_t tnet_tls_socket_get_fd(const tnet_tls_socket_handle_t* self)
{
    const tnet_tls_socket_t* socket = self;
    return socket ? socket->fd : TNET_INVALID_FD;
}

TINYNET_API const char* tnet_tls_socket_get_last_error(const tnet_tls_socket_handle_t* self)
{
    const tnet_tls_socket_t* socket = self;
    return socket ? socket->last_error : tsk_null;
}

TINYNET_API int tnet_tls_socket_get_last_error_code(const tnet_tls_socket_handle_t* self)
{
    const tnet_tls_socket_t* socket = self;
    return socket ? socket->last_error_code : 0;
}


//=================================================================================================
//	TLS socket object definition
//
static tsk_object_t* tnet_tls_socket_ctor(tsk_object_t * self, va_list * app)
{
    tnet_tls_socket_t *socket = self;
    if(socket) {
        socket->last_error_code = 0;
        socket->last_error = tsk_null;
        socket->handshake_started = tsk_false;
        socket->handshake_completed = tsk_false;
        socket->handshake_failed_notified = tsk_false;
        socket->cb.usrdata = tsk_null;
        socket->cb.func = tsk_null;
        tsk_safeobj_init(socket);
    }
    return self;
}

static tsk_object_t* tnet_tls_socket_dtor(tsk_object_t * self)
{
    tnet_tls_socket_t *socket = self;
    if(socket) {
#if HAVE_OPENSSL
        if(socket->ssl) {
            SSL_shutdown(socket->ssl);
            SSL_free(socket->ssl);
        }
#endif
        TSK_FREE(socket->last_error);
        tsk_safeobj_deinit(socket);
    }
    return self;
}

static const tsk_object_def_t tnet_tls_socket_def_s = {
    sizeof(tnet_tls_socket_t),
    tnet_tls_socket_ctor,
    tnet_tls_socket_dtor,
    tsk_null,
};
const tsk_object_def_t *tnet_tls_socket_def_t = &tnet_tls_socket_def_s;
