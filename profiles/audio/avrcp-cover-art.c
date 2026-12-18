// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2026  Asbjørn Enge
 *
 */

/*
 * AVRCP Cover Art (target role): a BIP responder, as described in AVRCP
 * 1.6 section 5.14, serving the cover art of the local players over an
 * OBEX over L2CAP channel.
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <glib.h>

#include "bluetooth/bluetooth.h"
#include "bluetooth/uuid.h"

#include "btio/btio.h"
#include "gobex/gobex.h"

#include "src/adapter.h"
#include "src/device.h"
#include "src/service.h"
#include "src/log.h"
#include "src/shared/queue.h"
#include "src/shared/util.h"

#include "avrcp-cover-art.h"

#define COVER_ART_UUID \
	"\x71\x63\xDD\x54\x4A\x7E\x11\xE2\xB4\x7C\x00\x50\xC2\x49\x00\x48"
#define COVER_ART_UUID_LEN	16

#define HDR_IMG_HANDLE		0x30
#define HDR_IMG_DESCRIPTOR	0x71

#define TYPE_PROPERTIES		"x-bt/img-properties"
#define TYPE_IMAGE		"x-bt/img-img"
#define TYPE_THUMBNAIL		"x-bt/img-thm"

#define COVER_ART_MTU		32767
#define HANDLE_LEN		7
#define HANDLE_MAX		9999999
#define MAX_IMAGES		8
#define THUMBNAIL_PIXELS	200

struct cover_art_image {
	char handle[HANDLE_LEN + 1];
	char *path;
	dev_t dev;
	ino_t ino;
	off_t size;
	struct timespec mtime;
	uint16_t width;
	uint16_t height;
};

struct cover_art_session {
	struct avrcp_cover_art *ca;
	GIOChannel *io;
	GObex *obex;
	bdaddr_t dst;
	bool connected;

	/* Current GET operation */
	char *type;
	char *handle;
	char *descriptor;
	guint transfer;
	int fd;
	GString *body;
	gsize offset;
};

struct avrcp_cover_art {
	struct btd_adapter *adapter;
	GIOChannel *io;
	uint16_t psm;
	struct queue *sessions;
	struct queue *images;
	unsigned int next_handle;
};

static bool is_sof(uint8_t marker)
{
	switch (marker) {
	case 0xc4: /* DHT */
	case 0xc8: /* JPG */
	case 0xcc: /* DAC */
		return false;
	}

	return marker >= 0xc0 && marker <= 0xcf;
}

/*
 * Check that the file is a JPEG image and read its dimensions from its
 * Start Of Frame segment. The dimensions are left at 0 if not found.
 */
static bool jpeg_get_size(int fd, uint16_t *width, uint16_t *height)
{
	uint8_t buf[9];
	off_t pos;

	*width = 0;
	*height = 0;

	/* SOI */
	if (pread(fd, buf, 2, 0) != 2 || buf[0] != 0xff || buf[1] != 0xd8)
		return false;

	pos = 2;

	while (pread(fd, buf, 4, pos) == 4) {
		uint16_t len;

		if (buf[0] != 0xff)
			break;

		/* Fill bytes */
		if (buf[1] == 0xff) {
			pos++;
			continue;
		}

		/* SOS or EOI: no frame header before the image data */
		if (buf[1] == 0xda || buf[1] == 0xd9)
			break;

		len = get_be16(&buf[2]);
		if (len < 2)
			break;

		if (is_sof(buf[1])) {
			if (len >= 7 && pread(fd, buf, 9, pos) == 9) {
				*height = get_be16(&buf[5]);
				*width = get_be16(&buf[7]);
			}
			break;
		}

		pos += 2 + len;
	}

	return true;
}

static void image_free(void *data)
{
	struct cover_art_image *image = data;

	free(image->path);
	free(image);
}

static bool image_match_path(const void *data, const void *user_data)
{
	const struct cover_art_image *image = data;

	return !strcmp(image->path, user_data);
}

static bool image_match_handle(const void *data, const void *user_data)
{
	const struct cover_art_image *image = data;

	return !strcmp(image->handle, user_data);
}

static bool image_is_current(const struct cover_art_image *image,
						const struct stat *st)
{
	return image->dev == st->st_dev && image->ino == st->st_ino &&
			image->size == st->st_size &&
			image->mtime.tv_sec == st->st_mtim.tv_sec &&
			image->mtime.tv_nsec == st->st_mtim.tv_nsec;
}

static struct cover_art_image *image_new(struct avrcp_cover_art *ca,
						const char *path, int fd,
						const struct stat *st)
{
	struct cover_art_image *image;
	uint16_t width, height;

	if (!jpeg_get_size(fd, &width, &height)) {
		DBG("%s is not a JPEG image", path);
		return NULL;
	}

	image = new0(struct cover_art_image, 1);
	snprintf(image->handle, sizeof(image->handle), "%07u",
							ca->next_handle);
	image->path = strdup(path);
	image->dev = st->st_dev;
	image->ino = st->st_ino;
	image->size = st->st_size;
	image->mtime = st->st_mtim;
	image->width = width;
	image->height = height;

	if (++ca->next_handle > HANDLE_MAX)
		ca->next_handle = 1;

	DBG("%s handle %s %ux%u", path, image->handle, width, height);

	return image;
}

const char *avrcp_cover_art_get_handle(struct avrcp_cover_art *ca,
							const char *path)
{
	struct cover_art_image *image;
	struct stat st;
	int fd;

	if (!ca || !path)
		return NULL;

	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return NULL;

	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return NULL;
	}

	image = queue_find(ca->images, image_match_path, path);
	if (image) {
		if (image_is_current(image, &st)) {
			close(fd);
			return image->handle;
		}

		/* The file has changed: give it a new handle */
		queue_remove(ca->images, image);
		image_free(image);
	}

	image = image_new(ca, path, fd, &st);
	close(fd);

	if (!image)
		return NULL;

	queue_push_tail(ca->images, image);

	while (queue_length(ca->images) > MAX_IMAGES)
		image_free(queue_pop_head(ca->images));

	return image->handle;
}

static bool session_match_dst(const void *data, const void *user_data)
{
	const struct cover_art_session *session = data;

	return session->connected && !bacmp(&session->dst, user_data);
}

bool avrcp_cover_art_is_connected(struct avrcp_cover_art *ca,
						const bdaddr_t *dst)
{
	if (!ca)
		return false;

	return queue_find(ca->sessions, session_match_dst, dst);
}

uint16_t avrcp_cover_art_get_psm(struct avrcp_cover_art *ca)
{
	return ca ? ca->psm : 0;
}

static void get_reset(struct cover_art_session *session)
{
	free(session->type);
	session->type = NULL;

	free(session->handle);
	session->handle = NULL;

	free(session->descriptor);
	session->descriptor = NULL;

	if (session->fd >= 0) {
		close(session->fd);
		session->fd = -1;
	}

	if (session->body) {
		g_string_free(session->body, TRUE);
		session->body = NULL;
	}

	session->offset = 0;
}

static void session_free(void *data)
{
	struct cover_art_session *session = data;

	if (session->transfer)
		g_obex_cancel_transfer(session->transfer, NULL, NULL);

	get_reset(session);

	g_io_channel_shutdown(session->io, TRUE, NULL);
	g_io_channel_unref(session->io);
	g_obex_unref(session->obex);
	free(session);
}

static gssize get_data(void *buf, gsize len, gpointer user_data)
{
	struct cover_art_session *session = user_data;
	gssize ret;

	if (session->body) {
		ret = MIN(len, session->body->len - session->offset);
		memcpy(buf, session->body->str + session->offset, ret);
		session->offset += ret;
		return ret;
	}

	ret = read(session->fd, buf, len);
	if (ret < 0)
		return -errno;

	return ret;
}

static void transfer_complete(GObex *obex, GError *err, gpointer user_data)
{
	struct cover_art_session *session = user_data;

	if (err)
		DBG("transfer failed: %s", err->message);
	else
		DBG("transfer complete");

	session->transfer = 0;
	get_reset(session);
}

static uint8_t send_properties(struct cover_art_session *session,
					const struct cover_art_image *image)
{
	GString *xml;

	xml = g_string_new("<image-properties version=\"1.0\" handle=\"");
	g_string_append_printf(xml, "%s\">\n", image->handle);

	/* The native image only: variants are not generated. A native
	 * image of 200*200 is its own thumbnail.
	 */
	g_string_append_printf(xml, "<native encoding=\"JPEG\" "
				"pixel=\"%u*%u\" size=\"%llu\"/>\n",
				image->width, image->height,
				(unsigned long long) image->size);

	g_string_append(xml, "</image-properties>\n");

	session->body = xml;
	session->offset = 0;

	session->transfer = g_obex_get_rsp(session->obex, get_data,
						transfer_complete, session,
						NULL, G_OBEX_HDR_INVALID);
	if (!session->transfer)
		return G_OBEX_RSP_INTERNAL_SERVER_ERROR;

	return G_OBEX_RSP_SUCCESS;
}

/* The native JPEG, as the image, or as its linked thumbnail when it is
 * 200*200 (handle_get).
 */
static uint8_t send_image(struct cover_art_session *session,
					const struct cover_art_image *image)
{
	struct stat st;

	session->fd = open(image->path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (session->fd < 0)
		return G_OBEX_RSP_NOT_FOUND;

	if (fstat(session->fd, &st) < 0 || !image_is_current(image, &st)) {
		DBG("%s has changed", image->path);
		return G_OBEX_RSP_NOT_FOUND;
	}

	session->transfer = g_obex_get_rsp(session->obex, get_data,
						transfer_complete, session,
						NULL, G_OBEX_HDR_LENGTH,
						(guint32) st.st_size,
						G_OBEX_HDR_INVALID);
	if (!session->transfer)
		return G_OBEX_RSP_INTERNAL_SERVER_ERROR;

	return G_OBEX_RSP_SUCCESS;
}

static bool attr_value(const char *xml, const char *name, char *value,
								size_t len)
{
	char key[32];
	const char *start, *end;

	snprintf(key, sizeof(key), "%s=\"", name);
	start = strstr(xml, key);
	if (!start)
		return false;
	start += strlen(key);
	end = strchr(start, '"');
	if (!end || (size_t) (end - start) >= len)
		return false;
	memcpy(value, start, end - start);
	value[end - start] = '\0';
	return true;
}

/* An Image Descriptor asks for an encoding and a size (or a range of
 * sizes): only the native JPEG can be served, as nothing is converted.
 */
static bool descriptor_matches(const char *descriptor,
					const struct cover_art_image *image)
{
	char value[64];
	unsigned int w1, h1, w2, h2;

	if (attr_value(descriptor, "encoding", value, sizeof(value)) &&
					strcasecmp(value, "JPEG"))
		return false;

	if (!attr_value(descriptor, "pixel", value, sizeof(value)) ||
							!value[0])
		return true;

	if (sscanf(value, "%u*%u-%u*%u", &w1, &h1, &w2, &h2) == 4)
		return image->width >= w1 && image->width <= w2 &&
			image->height >= h1 && image->height <= h2;

	if (sscanf(value, "%u*%u", &w1, &h1) == 2)
		return image->width == w1 && image->height == h1;

	return false;
}

static uint8_t handle_get(struct cover_art_session *session)
{
	struct avrcp_cover_art *ca = session->ca;
	struct cover_art_image *image;

	DBG("type %s handle %s", session->type, session->handle);

	if (!session->type || !session->handle)
		return G_OBEX_RSP_BAD_REQUEST;

	image = queue_find(ca->images, image_match_handle, session->handle);
	if (!image)
		return G_OBEX_RSP_NOT_FOUND;

	if (!strcmp(session->type, TYPE_PROPERTIES))
		return send_properties(session, image);

	if (!strcmp(session->type, TYPE_THUMBNAIL)) {
		/* The thumbnail is 200*200 JPEG: not a larger image sent
		 * as it is
		 */
		if (image->width != THUMBNAIL_PIXELS ||
					image->height != THUMBNAIL_PIXELS) {
			DBG("%s is %ux%u: no thumbnail", image->handle,
						image->width, image->height);
			return G_OBEX_RSP_NOT_FOUND;
		}
		return send_image(session, image);
	}

	if (!strcmp(session->type, TYPE_IMAGE)) {
		if (session->descriptor &&
			!descriptor_matches(session->descriptor, image)) {
			DBG("%s: descriptor not the native image",
							image->handle);
			return G_OBEX_RSP_NOT_ACCEPTABLE;
		}
		return send_image(session, image);
	}

	return G_OBEX_RSP_BAD_REQUEST;
}

static void parse_get_headers(struct cover_art_session *session,
							GObexPacket *req)
{
	GObexHeader *hdr;
	const guint8 *type;
	const char *handle;
	gsize len;

	hdr = g_obex_packet_get_header(req, G_OBEX_HDR_TYPE);
	if (hdr && g_obex_header_get_bytes(hdr, &type, &len) && len > 0 &&
						type[len - 1] == '\0') {
		free(session->type);
		session->type = strdup((const char *) type);
	}

	hdr = g_obex_packet_get_header(req, HDR_IMG_DESCRIPTOR);
	if (hdr && g_obex_header_get_bytes(hdr, &type, &len) && len > 0) {
		free(session->descriptor);
		session->descriptor = strndup((const char *) type, len);
	}

	hdr = g_obex_packet_get_header(req, HDR_IMG_HANDLE);
	if (hdr && g_obex_header_get_unicode(hdr, &handle)) {
		free(session->handle);
		session->handle = strdup(handle);
	}
}

static void cmd_get(GObex *obex, GObexPacket *req, gpointer user_data)
{
	struct cover_art_session *session = user_data;
	gboolean final;
	uint8_t rsp;

	if (!session->connected) {
		g_obex_send_rsp(obex, G_OBEX_RSP_FORBIDDEN, NULL,
							G_OBEX_HDR_INVALID);
		return;
	}

	parse_get_headers(session, req);

	/* Request headers continue in another packet */
	g_obex_packet_get_operation(req, &final);
	if (!final) {
		g_obex_send_rsp(obex, G_OBEX_RSP_CONTINUE, NULL,
							G_OBEX_HDR_INVALID);
		return;
	}

	rsp = handle_get(session);
	if (rsp == G_OBEX_RSP_SUCCESS)
		return;

	get_reset(session);
	g_obex_send_rsp(obex, rsp, NULL, G_OBEX_HDR_INVALID);
}

static void cmd_connect(GObex *obex, GObexPacket *req, gpointer user_data)
{
	struct cover_art_session *session = user_data;
	GObexHeader *hdr;
	const guint8 *target;
	gsize len;

	hdr = g_obex_packet_get_header(req, G_OBEX_HDR_TARGET);
	if (!hdr || !g_obex_header_get_bytes(hdr, &target, &len) ||
				len != COVER_ART_UUID_LEN ||
				memcmp(target, COVER_ART_UUID, len)) {
		DBG("unsupported target");
		g_obex_send_rsp(obex, G_OBEX_RSP_NOT_ACCEPTABLE, NULL,
							G_OBEX_HDR_INVALID);
		return;
	}

	DBG("connected");

	session->connected = true;

	g_obex_send_rsp(obex, G_OBEX_RSP_SUCCESS, NULL,
				G_OBEX_HDR_WHO, COVER_ART_UUID,
				(gsize) COVER_ART_UUID_LEN,
				G_OBEX_HDR_INVALID);
}

static void cmd_disconnect(GObex *obex, GObexPacket *req,
							gpointer user_data)
{
	struct cover_art_session *session = user_data;

	DBG("");

	session->connected = false;

	g_obex_send_rsp(obex, G_OBEX_RSP_SUCCESS, NULL, G_OBEX_HDR_INVALID);
}

static void cmd_abort(GObex *obex, GObexPacket *req, gpointer user_data)
{
	struct cover_art_session *session = user_data;

	get_reset(session);

	g_obex_send_rsp(obex, G_OBEX_RSP_SUCCESS, NULL, G_OBEX_HDR_INVALID);
}

static void disconnect_cb(GObex *obex, GError *err, gpointer user_data)
{
	struct cover_art_session *session = user_data;

	DBG("%s", err ? err->message : "");

	queue_remove(session->ca->sessions, session);
	session_free(session);
}

static void connect_cb(GIOChannel *io, GError *err, gpointer user_data)
{
	struct avrcp_cover_art *ca = user_data;
	struct cover_art_session *session;
	GError *gerr = NULL;
	uint16_t imtu, omtu;
	bdaddr_t dst;
	char address[18];
	GObex *obex;
	struct btd_device *device;
	struct btd_service *service;

	if (err) {
		error("Cover art: %s", err->message);
		return;
	}

	if (!bt_io_get(io, &gerr, BT_IO_OPT_DEST_BDADDR, &dst,
					BT_IO_OPT_IMTU, &imtu,
					BT_IO_OPT_OMTU, &omtu,
					BT_IO_OPT_INVALID)) {
		error("Cover art: %s", gerr->message);
		g_error_free(gerr);
		goto drop;
	}

	ba2str(&dst, address);

	device = btd_adapter_find_device(ca->adapter, &dst, BDADDR_BREDR);
	if (!device) {
		DBG("rejecting unknown device %s", address);
		goto drop;
	}

	/* Cover art is part of the AVRCP connection: only a device whose
	 * AVRCP control connection was accepted (and authorized) gets it.
	 */
	service = btd_device_get_service(device, AVRCP_REMOTE_UUID);
	if (!service ||
		btd_service_get_state(service) != BTD_SERVICE_STATE_CONNECTED) {
		DBG("rejecting %s: no AVRCP connection", address);
		goto drop;
	}

	obex = g_obex_new(io, G_OBEX_TRANSPORT_PACKET, imtu, omtu);
	if (!obex)
		goto drop;

	DBG("%s imtu %u omtu %u", address, imtu, omtu);

	session = new0(struct cover_art_session, 1);
	session->ca = ca;
	session->io = g_io_channel_ref(io);
	session->obex = obex;
	session->fd = -1;
	bacpy(&session->dst, &dst);

	g_obex_set_disconnect_function(obex, disconnect_cb, session);
	g_obex_add_request_function(obex, G_OBEX_OP_CONNECT, cmd_connect,
								session);
	g_obex_add_request_function(obex, G_OBEX_OP_DISCONNECT,
						cmd_disconnect, session);
	g_obex_add_request_function(obex, G_OBEX_OP_GET, cmd_get, session);
	g_obex_add_request_function(obex, G_OBEX_OP_ABORT, cmd_abort,
								session);

	queue_push_tail(ca->sessions, session);

	return;

drop:
	g_io_channel_shutdown(io, TRUE, NULL);
}

struct avrcp_cover_art *avrcp_cover_art_new(struct btd_adapter *adapter)
{
	struct avrcp_cover_art *ca;
	GError *err = NULL;

	ca = new0(struct avrcp_cover_art, 1);

	ca->io = bt_io_listen(connect_cb, NULL, ca, NULL, &err,
				BT_IO_OPT_SOURCE_BDADDR,
				btd_adapter_get_address(adapter),
				BT_IO_OPT_PSM, 0,
				BT_IO_OPT_MODE, BT_IO_MODE_ERTM,
				BT_IO_OPT_IMTU, COVER_ART_MTU,
				BT_IO_OPT_SEC_LEVEL, BT_IO_SEC_MEDIUM,
				BT_IO_OPT_INVALID);
	if (!ca->io) {
		error("Cover art: %s", err->message);
		g_error_free(err);
		free(ca);
		return NULL;
	}

	if (!bt_io_get(ca->io, &err, BT_IO_OPT_PSM, &ca->psm,
						BT_IO_OPT_INVALID)) {
		error("Cover art: %s", err->message);
		g_error_free(err);
		g_io_channel_shutdown(ca->io, TRUE, NULL);
		g_io_channel_unref(ca->io);
		free(ca);
		return NULL;
	}

	ca->adapter = btd_adapter_ref(adapter);
	ca->sessions = queue_new();
	ca->images = queue_new();
	ca->next_handle = 1;

	DBG("listening on PSM 0x%04x", ca->psm);

	return ca;
}

void avrcp_cover_art_free(struct avrcp_cover_art *ca)
{
	if (!ca)
		return;

	queue_destroy(ca->sessions, session_free);
	queue_destroy(ca->images, image_free);

	g_io_channel_shutdown(ca->io, TRUE, NULL);
	g_io_channel_unref(ca->io);

	btd_adapter_unref(ca->adapter);
	free(ca);
}
