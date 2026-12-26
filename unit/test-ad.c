// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2026  Jason Lewis <jason@dickson.st>
 *
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include <glib.h>

#include "src/shared/ad.h"
#include "src/shared/queue.h"
#include "src/shared/tester.h"

struct test_data {
	const uint8_t *ad;
	size_t ad_len;
	struct bt_ad_pattern pattern;
	bool match;
};

/* QN-Scale bathroom scales: complete name, flags, complete UUID16 list */
static const uint8_t scale_ad[] = {
	0x09, 0x09, 'Q', 'N', '-', 'S', 'c', 'a', 'l', 'e',
	0x02, 0x01, 0x06,
	0x03, 0x03, 0xe0, 0xff,
};

/* Short name, incomplete UUID lists of every size */
static const uint8_t uuids_ad[] = {
	0x03, 0x08, 'Q', 'N',
	0x05, 0x02, 0x0f, 0x18, 0x0a, 0x18,
	0x05, 0x04, 0x78, 0x56, 0x34, 0x12,
	0x11, 0x06, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

/* BTHome v2 service data, UUID32 and UUID128 service data */
static const uint8_t service_ad[] = {
	0x06, 0x16, 0xd2, 0xfc, 0x40, 0x01, 0x64,
	0x06, 0x20, 0x78, 0x56, 0x34, 0x12, 0xaa,
	0x12, 0x21, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0xbb,
};

/* Two fields of the same type */
static const uint8_t manufacturer_ad[] = {
	0x05, 0xff, 0x4c, 0x00, 0x12, 0x02,
	0x04, 0xff, 0xa8, 0x01, 0x55,
};

/* Length of the last field exceeds the data */
static const uint8_t truncated_ad[] = {
	0x02, 0x01, 0x06,
	0x05, 0x09, 'Q', 'N',
};

/* Zero length terminates the data early, whatever follows it */
static const uint8_t terminated_ad[] = {
	0x02, 0x01, 0x06,
	0x00,
	0x09, 0x03, 'Q', 'N',
	0x03, 0x09, 'Q', 'N',
};

/* Field without data, followed by a name */
static const uint8_t empty_field_ad[] = {
	0x01, 0x0a,
	0x03, 0x09, 'Q', 'N',
};

#define PATTERN(_type, _offset, _bytes...) \
	{ \
		.type = _type, \
		.offset = _offset, \
		.len = sizeof((uint8_t []) { _bytes }), \
		.data = { _bytes }, \
	}

#define define_test(name, _ad, _match, _type, _offset, _bytes...) \
	do { \
		static const struct test_data data = { \
			.ad = _ad, \
			.ad_len = sizeof(_ad), \
			.pattern = PATTERN(_type, _offset, _bytes), \
			.match = _match, \
		}; \
		tester_add(name, &data, NULL, test_pattern, NULL); \
	} while (0)

static void test_pattern(const void *user_data)
{
	const struct test_data *test = user_data;
	const struct bt_ad_pattern *p = &test->pattern;
	struct bt_ad_pattern *other, *pattern, *match;
	struct queue *patterns;

	/* Patterns are ORed: put one that never matches first */
	other = bt_ad_pattern_new(BT_AD_URI, 0, p->len, p->data);
	g_assert(other);

	pattern = bt_ad_pattern_new(p->type, p->offset, p->len, p->data);
	g_assert(pattern);

	patterns = queue_new();
	queue_push_tail(patterns, other);
	queue_push_tail(patterns, pattern);

	match = bt_ad_pattern_match(test->ad, test->ad_len, patterns);
	g_assert(match == (test->match ? pattern : NULL));

	queue_destroy(patterns, free);

	tester_test_passed();
}

int main(int argc, char *argv[])
{
	tester_init(&argc, &argv);

	define_test("/ad/pattern/flags", scale_ad, true,
			BT_AD_FLAGS, 0, 0x06);
	define_test("/ad/pattern/flags-mismatch", scale_ad, false,
			BT_AD_FLAGS, 0, 0x04);
	define_test("/ad/pattern/type-absent", scale_ad, false,
			BT_AD_TX_POWER, 0, 0x06);

	define_test("/ad/pattern/name-complete", scale_ad, true,
			BT_AD_NAME_COMPLETE, 0,
			'Q', 'N', '-', 'S', 'c', 'a', 'l', 'e');
	define_test("/ad/pattern/name-offset", scale_ad, true,
			BT_AD_NAME_COMPLETE, 3, 'S', 'c', 'a', 'l', 'e');
	define_test("/ad/pattern/name-too-long", scale_ad, false,
			BT_AD_NAME_COMPLETE, 3, 'S', 'c', 'a', 'l', 'e', 's');
	define_test("/ad/pattern/name-next-field", scale_ad, false,
			BT_AD_NAME_COMPLETE, 3, 'S', 'c', 'a', 'l', 'e', 0x02);
	define_test("/ad/pattern/name-wrong-type", scale_ad, false,
			BT_AD_NAME_SHORT, 0, 'Q', 'N');
	define_test("/ad/pattern/name-short", uuids_ad, true,
			BT_AD_NAME_SHORT, 0, 'Q', 'N');

	define_test("/ad/pattern/uuid16-all", scale_ad, true,
			BT_AD_UUID16_ALL, 0, 0xe0, 0xff);
	define_test("/ad/pattern/uuid16-wrong-type", scale_ad, false,
			BT_AD_UUID16_SOME, 0, 0xe0, 0xff);
	define_test("/ad/pattern/uuid16-second", uuids_ad, true,
			BT_AD_UUID16_SOME, 2, 0x0a, 0x18);
	define_test("/ad/pattern/uuid32", uuids_ad, true,
			BT_AD_UUID32_SOME, 0, 0x78, 0x56, 0x34, 0x12);
	define_test("/ad/pattern/uuid128", uuids_ad, true,
			BT_AD_UUID128_SOME, 0,
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
			0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f);

	define_test("/ad/pattern/service-data16-uuid", service_ad, true,
			BT_AD_SERVICE_DATA16, 0, 0xd2, 0xfc);
	define_test("/ad/pattern/service-data16-payload", service_ad, true,
			BT_AD_SERVICE_DATA16, 2, 0x40, 0x01);
	define_test("/ad/pattern/service-data16-no-uuid", service_ad, false,
			BT_AD_SERVICE_DATA16, 0, 0x40, 0x01);
	define_test("/ad/pattern/service-data32", service_ad, true,
			BT_AD_SERVICE_DATA32, 0, 0x78, 0x56, 0x34, 0x12, 0xaa);
	define_test("/ad/pattern/service-data128", service_ad, true,
			BT_AD_SERVICE_DATA128, 14, 0x0e, 0x0f, 0xbb);

	define_test("/ad/pattern/manufacturer-data", manufacturer_ad, true,
			BT_AD_MANUFACTURER_DATA, 0, 0x4c, 0x00, 0x12);
	define_test("/ad/pattern/manufacturer-data-second", manufacturer_ad,
			true, BT_AD_MANUFACTURER_DATA, 0, 0xa8, 0x01, 0x55);

	define_test("/ad/pattern/truncated", truncated_ad, false,
			BT_AD_NAME_COMPLETE, 0, 'Q', 'N');
	define_test("/ad/pattern/terminated", terminated_ad, false,
			BT_AD_NAME_COMPLETE, 0, 'Q', 'N');
	define_test("/ad/pattern/empty-field", empty_field_ad, true,
			BT_AD_NAME_COMPLETE, 0, 'Q', 'N');

	return tester_run();
}
