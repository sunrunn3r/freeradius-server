/*
 *   This library is free software; you can redistribute it and/or
 *   modify it under the terms of the GNU Lesser General Public
 *   License as published by the Free Software Foundation; either
 *   version 2.1 of the License, or (at your option) any later version.
 *
 *   This library is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 *   Lesser General Public License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public
 *   License along with this library; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/** Tests for the certificate identities which a client definition can require
 *
 * @file src/lib/tls/test/tls_cert_identity_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/tls/cert.h>

#include "tls_test_certs.h"

static EVP_PKEY	*key;
static X509	*cert;		//!< CN=nas1, with DNS, IP and email names.
static X509	*bare;		//!< CN=bare, with no subjectAltName.
static X509	*multi_cn;	//!< CN=first, then CN=last.

static void certs_free(void)
{
	X509_free(cert);
	X509_free(bare);
	X509_free(multi_cn);
	EVP_PKEY_free(key);
}

/** Make the certificates once per process
 *
 * They are self-signed, as these tests only look at the names in them.  Verifying the chain is
 * OpenSSL's job, and happens before any identity is checked.
 */
static void certs_init(void)
{
	X509_NAME *name;

	if (cert) return;

	TEST_ASSERT((key = tls_test_key_alloc()) != NULL);

	cert = tls_test_cert_alloc(key, "nas1", NULL, NULL, false,
				   "DNS:nas1.example.org,DNS:*.wild.example.org,IP:192.0.2.10,IP:2001:db8::1,"
				   "email:Nas.Admin@Example.org", "clientAuth", 1);
	TEST_ASSERT(cert != NULL);

	bare = tls_test_cert_alloc(key, "bare", NULL, NULL, false, NULL, "clientAuth", 1);
	TEST_ASSERT(bare != NULL);

	multi_cn = tls_test_cert_alloc(key, "first", NULL, NULL, false, NULL, "clientAuth", 1);
	TEST_ASSERT(multi_cn != NULL);

	/*
	 *	Add a second CN.  The certificate is not signed again, which doesn't matter here.
	 */
	name = X509_NAME_dup(X509_get_subject_name(multi_cn));
	TEST_ASSERT(name != NULL);
	TEST_ASSERT(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char const *) "last", -1, -1, 0) == 1);
	TEST_ASSERT(X509_set_subject_name(multi_cn, name) == 1);
	X509_NAME_free(name);

	atexit(certs_free);
}

/** The hex of the SHA-256 hash of a certificate, with a separator between the octets, or none
 *
 */
static void fingerprint(char *out, size_t outlen, X509 *x, char const *sep, bool upper)
{
	uint8_t		md[EVP_MAX_MD_SIZE];
	unsigned int	md_len = 0;
	unsigned int	i;
	char		*p = out;

	TEST_ASSERT(X509_digest(x, EVP_sha256(), md, &md_len) == 1);
	TEST_ASSERT(md_len == 32);

	p += snprintf(p, outlen, "sha256:");
	for (i = 0; i < md_len; i++) {
		p += snprintf(p, outlen - (p - out), upper ? "%s%02X" : "%s%02x", (i > 0) ? sep : "", md[i]);
	}
}

static void test_check_syntax(void)
{
	TEST_CASE("Valid identities");
	TEST_CHECK(fr_tls_cert_identity_check("dns:nas1.example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("DNS:nas1.example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("ip:192.0.2.10") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("ip:2001:db8::1") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("email:nas@example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("cn:Example user") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("sha256:000102030405060708090a0b0c0d0e0f"
					      "101112131415161718191a1b1c1d1e1f") == 0);
	TEST_CHECK(fr_tls_cert_identity_check("sha256:00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:"
					      "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F") == 0);

	TEST_CASE("Invalid identities");
	TEST_CHECK(fr_tls_cert_identity_check("nas1.example.org") < 0);	/* no type */
	TEST_CHECK(fr_tls_cert_identity_check("uri:https://example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("dns:") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("dns:*.example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("ip:") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("ip:192.0.2") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("ip:nas1.example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("email:nas.example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("cn:") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("sha256:") < 0);
	TEST_CHECK(fr_tls_cert_identity_check("sha256:0001") < 0);			/* too short */
	TEST_CHECK(fr_tls_cert_identity_check("sha256:000102030405060708090a0b0c0d0e0f"
					      "101112131415161718191a1b1c1d1e1f20") < 0);	/* too long */
	TEST_CHECK(fr_tls_cert_identity_check("sha256:000102030405060708090a0b0c0d0e0f"
					      "101112131415161718191a1b1c1d1e1g") < 0);	/* not hex */
	TEST_CHECK(fr_tls_cert_identity_check("sha256::00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f"
					      ":10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f") < 0);
	TEST_CHECK(fr_strerror_peek() != NULL);
}

static void test_match_dns(void)
{
	certs_init();

	TEST_CASE("A DNS name in the subjectAltName matches, in any case");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:nas1.example.org") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:NAS1.Example.ORG") == 1);

	TEST_CASE("Other names do not");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:nas2.example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:nas1.example.org.evil") == 0);

	TEST_CASE("A wildcard in the certificate is not expanded");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:a.wild.example.org") == 0);

	TEST_CASE("The CN is not a DNS name");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:nas1") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(bare, "dns:bare") == 0);
}

static void test_match_ip(void)
{
	certs_init();

	TEST_CASE("IP addresses in the subjectAltName match");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:192.0.2.10") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:2001:db8::1") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:2001:0db8:0:0:0:0:0:1") == 1);

	TEST_CASE("Other addresses do not");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:192.0.2.11") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:2001:db8::2") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:::ffff:192.0.2.10") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(bare, "ip:192.0.2.10") == 0);
}

static void test_match_email(void)
{
	certs_init();

	TEST_CASE("The domain of an email address matches in any case, the local part exactly");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "email:Nas.Admin@Example.org") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "email:Nas.Admin@example.ORG") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "email:nas.admin@Example.org") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "email:Nas.Admin@Example.org.evil") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(bare, "email:Nas.Admin@Example.org") == 0);
}

static void test_match_cn(void)
{
	certs_init();

	TEST_CASE("The CN matches exactly");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "cn:nas1") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(bare, "cn:bare") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "cn:NAS1") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "cn:nas") == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "cn:nas1.example.org") == 0);

	TEST_CASE("Only the last CN counts");
	TEST_CHECK(fr_tls_cert_identity_match(multi_cn, "cn:last") == 1);
	TEST_CHECK(fr_tls_cert_identity_match(multi_cn, "cn:first") == 0);
}

static void test_match_sha256(void)
{
	char fp[128];

	certs_init();

	TEST_CASE("The fingerprint matches, in any case, with or without separators");
	fingerprint(fp, sizeof(fp), cert, "", false);
	TEST_CHECK(fr_tls_cert_identity_match(cert, fp) == 1);
	TEST_MSG("fingerprint %s", fp);

	fingerprint(fp, sizeof(fp), cert, ":", true);
	TEST_CHECK(fr_tls_cert_identity_match(cert, fp) == 1);
	TEST_MSG("fingerprint %s", fp);

	TEST_CASE("The fingerprint of another certificate does not");
	TEST_CHECK(fr_tls_cert_identity_match(bare, fp) == 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "sha256:000102030405060708090a0b0c0d0e0f"
					      "101112131415161718191a1b1c1d1e1f") == 0);
}

static void test_match_invalid(void)
{
	certs_init();

	TEST_CASE("An invalid identity is an error, not a match");
	TEST_CHECK(fr_tls_cert_identity_match(cert, "nas1.example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "dns:*.wild.example.org") < 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "ip:not-an-address") < 0);
	TEST_CHECK(fr_tls_cert_identity_match(cert, "sha256:00") < 0);
}

static void test_match_any(void)
{
	TALLOC_CTX	*ctx = talloc_init_const("test");
	char const	**ids;
	char const	*matched = (char const *) &matched;

	certs_init();

	TEST_CASE("No identities, no match");
	TEST_CHECK(fr_tls_cert_identity_match_any(&matched, cert, NULL) == 0);
	TEST_CHECK(matched == NULL);

	ids = talloc_zero_array(ctx, char const *, 0);
	TEST_CHECK(fr_tls_cert_identity_match_any(&matched, cert, ids) == 0);

	TEST_CASE("Any one identity is enough, and we are told which");
	ids = talloc_zero_array(ctx, char const *, 3);
	ids[0] = "dns:nas2.example.org";
	ids[1] = "ip:192.0.2.10";
	ids[2] = "cn:nas1";
	TEST_CHECK(fr_tls_cert_identity_match_any(&matched, cert, ids) == 1);
	TEST_CHECK(matched && (strcmp(matched, "ip:192.0.2.10") == 0));

	TEST_CASE("None of them");
	TEST_CHECK(fr_tls_cert_identity_match_any(&matched, bare, ids) == 0);
	TEST_CHECK(matched == NULL);

	TEST_CASE("An invalid identity does not stop a later one matching");
	ids[0] = "bogus";
	TEST_CHECK(fr_tls_cert_identity_match_any(NULL, cert, ids) == 1);

	TEST_CASE("An invalid identity and no match is an error");
	TEST_CHECK(fr_tls_cert_identity_match_any(NULL, bare, ids) < 0);

	talloc_free(ctx);
}

TEST_LIST = {
	{ "check_syntax",	test_check_syntax },
	{ "match_dns",		test_match_dns },
	{ "match_ip",		test_match_ip },
	{ "match_email",	test_match_email },
	{ "match_cn",		test_match_cn },
	{ "match_sha256",	test_match_sha256 },
	{ "match_invalid",	test_match_invalid },
	{ "match_any",		test_match_any },
	TEST_TERMINATOR
};
