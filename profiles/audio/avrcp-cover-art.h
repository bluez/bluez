/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2026  Asbjørn Enge
 *
 */

struct avrcp_cover_art;

struct avrcp_cover_art *avrcp_cover_art_new(struct btd_adapter *adapter);
void avrcp_cover_art_free(struct avrcp_cover_art *ca);

uint16_t avrcp_cover_art_get_psm(struct avrcp_cover_art *ca);
const char *avrcp_cover_art_get_handle(struct avrcp_cover_art *ca,
							const char *path);
bool avrcp_cover_art_is_connected(struct avrcp_cover_art *ca,
						const bdaddr_t *dst);
